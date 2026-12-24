//! Bounded XLSX reader for the explicit C01 support profile.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use roxmltree::Node;
use zip::ZipArchive;

use super::{
    is_canonical_worksheet_part, is_theme_part, resolve_target, APP_PART, CONTENT_TYPES_PART,
    CONTENT_TYPE_WORKBOOK, CORE_PART, REL_TYPE_CORE_PROPERTIES, REL_TYPE_EXTENDED_PROPERTIES,
    REL_TYPE_OFFICE_DOCUMENT, REL_TYPE_SHARED_STRINGS, REL_TYPE_STYLES, REL_TYPE_THEME,
    REL_TYPE_WORKSHEET, ROOT_RELS_PART, SHARED_STRINGS_PART, STYLES_PART, WORKBOOK_PART,
    WORKBOOK_RELS_PART,
};
use crate::address::CellAddr;
use crate::date::ExcelDate;
use crate::error::{Error, Result};
use crate::formula::{normalize_formula, scan_sheet_references, sheet_names_equal};
use crate::limits::Limits;
use crate::model::{
    Cell, ExtraPart, Row, Sheet, SheetLayout, Workbook, WorkbookMeta, MAX_FORMULA_CHARS,
};
use crate::styles::StyleTable;
use crate::value::{is_supported_error, validate_text, CellValue};
use crate::xml::{
    attr_value, has_relationship_attr, leaf_text, parse_xml, rel_id, remove_attr, start_tag_slice,
    unexpected_unqualified_attr, CONTENT_TYPES_NS, MAIN_NS, OFFICE_REL_NS, REL_NS, XML_NS,
};

const MAX_CELLS_ERROR: &str = "cell count";

fn is_element(node: Node<'_, '_>) -> bool {
    node.is_element()
}

fn element_children<'a, 'input>(node: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    node.children().filter(|child| is_element(*child)).collect()
}

fn raw_of(xml: &str, node: Node<'_, '_>) -> String {
    xml[node.range()].to_owned()
}

fn parse_u32_text(value: &str, context: &str) -> Result<u32> {
    value
        .trim()
        .parse::<u32>()
        .map_err(|_| Error::Invalid(format!("{context}: invalid unsigned integer {value:?}")))
}

fn parse_bool_cell(value: &str, context: &str) -> Result<bool> {
    match value.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        other => Err(Error::Invalid(format!(
            "{context}: boolean cell value {other:?} is not 0 or 1"
        ))),
    }
}

fn parse_bool_attr(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

fn require_main_element(node: Node<'_, '_>, part: &str) -> Result<()> {
    if node.tag_name().namespace() != Some(MAIN_NS) {
        return Err(Error::Unsupported(format!(
            "{part}: element <{}> is in an unsupported namespace",
            node.tag_name().name()
        )));
    }
    Ok(())
}

fn ensure_unprefixed_root(xml: &str, root: Node<'_, '_>, expected: &str, part: &str) -> Result<()> {
    let start_tag = start_tag_slice(xml, root.range().start)
        .ok_or_else(|| Error::Invalid(format!("{part}: invalid root tag")))?;
    let name: String = start_tag
        .trim_start_matches('<')
        .chars()
        .take_while(|character| {
            !character.is_whitespace() && *character != '>' && *character != '/'
        })
        .collect();
    if name != expected {
        return Err(Error::Unsupported(format!(
            "{part}: prefixed or non-canonical root <{name}> is not supported"
        )));
    }
    Ok(())
}

/// Preserve the root start tag's namespace declarations and namespaced
/// attributes (for example `mc:Ignorable`) in a form the writer can emit.
fn preserve_root_attrs(node: Node<'_, '_>, context: &str) -> Result<Vec<(String, String)>> {
    let mut attrs: Vec<(String, String)> = Vec::new();
    for namespace in node.namespaces() {
        let name = match namespace.name() {
            Some(prefix) => format!("xmlns:{prefix}"),
            None => "xmlns".to_owned(),
        };
        attrs.push((name, namespace.uri().to_owned()));
    }
    for attribute in node.attributes() {
        let Some(namespace) = attribute.namespace() else {
            return Err(Error::Unsupported(format!(
                "{context}: unexpected unprefixed root attribute {:?}",
                attribute.name()
            )));
        };
        let prefix = if namespace == XML_NS {
            Some("xml".to_owned())
        } else {
            node.lookup_prefix(namespace).map(str::to_owned)
        };
        let Some(prefix) = prefix else {
            return Err(Error::Unsupported(format!(
                "{context}: root attribute {:?} uses an undeclared namespace",
                attribute.name()
            )));
        };
        attrs.push((
            format!("{prefix}:{}", attribute.name()),
            attribute.value().to_owned(),
        ));
    }
    Ok(attrs)
}

fn read_part_utf8<'a>(entries: &'a BTreeMap<String, Vec<u8>>, name: &str) -> Result<&'a str> {
    let bytes = entries
        .get(name)
        .ok_or_else(|| Error::Invalid(format!("missing required package part {name}")))?;
    std::str::from_utf8(bytes)
        .map_err(|_| Error::Invalid(format!("package part {name} is not valid UTF-8")))
}

fn has_relationship_attr_deep(node: Node<'_, '_>) -> bool {
    node.descendants()
        .any(|descendant| descendant.is_element() && has_relationship_attr(descendant))
}

fn check_no_unqualified_attrs(node: Node<'_, '_>, context: &str) -> Result<()> {
    if let Some(name) = unexpected_unqualified_attr(node, &[]) {
        return Err(Error::Unsupported(format!(
            "{context}: unexpected attribute {name:?}"
        )));
    }
    Ok(())
}

fn check_no_attrs(node: Node<'_, '_>, context: &str) -> Result<()> {
    if let Some(attribute) = node.attributes().next() {
        return Err(Error::Unsupported(format!(
            "{context}: unexpected attribute {:?}",
            attribute.name()
        )));
    }
    Ok(())
}

struct RawSheet {
    name: String,
    sheet_id: u32,
    rel_id: String,
    part: String,
}

struct WorkbookRels {
    worksheets: BTreeMap<String, String>,
    styles: Option<(String, String)>,
    shared_strings: Option<(String, String)>,
    themes: Vec<(String, String)>,
}

/// Parse `xl/_rels/workbook.xml.rels`.
fn parse_workbook_rels(xml: &str) -> Result<WorkbookRels> {
    let document = parse_xml(xml, WORKBOOK_RELS_PART)?;
    let root = document.root_element();
    if root.tag_name().name() != "Relationships" || root.tag_name().namespace() != Some(REL_NS) {
        return Err(Error::Invalid(format!(
            "{WORKBOOK_RELS_PART}: root must be a package Relationships element"
        )));
    }
    let mut worksheets: BTreeMap<String, String> = BTreeMap::new();
    let mut worksheet_paths: BTreeSet<String> = BTreeSet::new();
    let mut styles: Option<(String, String)> = None;
    let mut shared_strings: Option<(String, String)> = None;
    let mut themes: Vec<(String, String)> = Vec::new();
    let mut theme_paths: BTreeSet<String> = BTreeSet::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    for child in element_children(root) {
        if child.tag_name().namespace() != Some(REL_NS) || child.tag_name().name() != "Relationship"
        {
            return Err(Error::Unsupported(format!(
                "{WORKBOOK_RELS_PART}: unexpected relationship child <{}>",
                child.tag_name().name()
            )));
        }
        let id = attr_value(child, "Id")
            .ok_or_else(|| {
                Error::Invalid(format!("{WORKBOOK_RELS_PART}: Relationship without Id"))
            })?
            .to_owned();
        if !seen_ids.insert(id.clone()) {
            return Err(Error::Invalid(format!(
                "{WORKBOOK_RELS_PART}: duplicate relationship id {id:?}"
            )));
        }
        let rel_type = attr_value(child, "Type").ok_or_else(|| {
            Error::Invalid(format!("{WORKBOOK_RELS_PART}: Relationship without Type"))
        })?;
        let target = attr_value(child, "Target").ok_or_else(|| {
            Error::Invalid(format!("{WORKBOOK_RELS_PART}: Relationship without Target"))
        })?;
        if let Some(mode) = attr_value(child, "TargetMode") {
            if mode != "Internal" {
                return Err(Error::Unsupported(format!(
                    "{WORKBOOK_RELS_PART}: external relationship {id:?} is not supported"
                )));
            }
        }
        let resolved = resolve_target("xl", target)?;
        match rel_type {
            REL_TYPE_WORKSHEET => {
                if !is_canonical_worksheet_part(&resolved) {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_RELS_PART}: non-canonical worksheet part {resolved:?} is not supported"
                    )));
                }
                if !worksheet_paths.insert(resolved.clone()) {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_RELS_PART}: worksheet part {resolved:?} is referenced twice"
                    )));
                }
                worksheets.insert(id, resolved);
            }
            REL_TYPE_STYLES => {
                if resolved != STYLES_PART {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_RELS_PART}: non-canonical styles part {resolved:?}"
                    )));
                }
                if styles.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_RELS_PART}: duplicate styles relationship"
                    )));
                }
                styles = Some((id, resolved));
            }
            REL_TYPE_SHARED_STRINGS => {
                if resolved != SHARED_STRINGS_PART {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_RELS_PART}: non-canonical sharedStrings part {resolved:?}"
                    )));
                }
                if shared_strings.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_RELS_PART}: duplicate sharedStrings relationship"
                    )));
                }
                shared_strings = Some((id, resolved));
            }
            REL_TYPE_THEME => {
                if !is_theme_part(&resolved) {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_RELS_PART}: non-canonical theme part {resolved:?}"
                    )));
                }
                if !theme_paths.insert(resolved.clone()) {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_RELS_PART}: duplicate theme part {resolved:?}"
                    )));
                }
                themes.push((id, resolved));
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{WORKBOOK_RELS_PART}: workbook relationship type {other:?} is outside the supported profile"
                )));
            }
        }
    }
    Ok(WorkbookRels {
        worksheets,
        styles,
        shared_strings,
        themes,
    })
}

struct RootRels {
    core: bool,
    app: bool,
}

/// Parse `_rels/.rels`.
fn parse_root_rels(xml: &str) -> Result<RootRels> {
    let document = parse_xml(xml, ROOT_RELS_PART)?;
    let root = document.root_element();
    if root.tag_name().name() != "Relationships" || root.tag_name().namespace() != Some(REL_NS) {
        return Err(Error::Invalid(format!(
            "{ROOT_RELS_PART}: root must be a package Relationships element"
        )));
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut office_document = false;
    let mut core = false;
    let mut app = false;
    for child in element_children(root) {
        if child.tag_name().namespace() != Some(REL_NS) || child.tag_name().name() != "Relationship"
        {
            return Err(Error::Unsupported(format!(
                "{ROOT_RELS_PART}: unexpected relationship child <{}>",
                child.tag_name().name()
            )));
        }
        let id = attr_value(child, "Id")
            .ok_or_else(|| Error::Invalid(format!("{ROOT_RELS_PART}: Relationship without Id")))?;
        if !seen.insert(id.to_owned()) {
            return Err(Error::Invalid(format!(
                "{ROOT_RELS_PART}: duplicate relationship id {id:?}"
            )));
        }
        let rel_type = attr_value(child, "Type").ok_or_else(|| {
            Error::Invalid(format!("{ROOT_RELS_PART}: Relationship without Type"))
        })?;
        let target = attr_value(child, "Target").ok_or_else(|| {
            Error::Invalid(format!("{ROOT_RELS_PART}: Relationship without Target"))
        })?;
        if let Some(mode) = attr_value(child, "TargetMode") {
            if mode != "Internal" {
                return Err(Error::Unsupported(format!(
                    "{ROOT_RELS_PART}: external relationship {id:?} is not supported"
                )));
            }
        }
        let resolved = resolve_target("", target)?;
        match rel_type {
            REL_TYPE_OFFICE_DOCUMENT => {
                if resolved != WORKBOOK_PART {
                    return Err(Error::Unsupported(format!(
                        "{ROOT_RELS_PART}: workbook part {resolved:?} is not the canonical {WORKBOOK_PART:?}"
                    )));
                }
                if office_document {
                    return Err(Error::Invalid(format!(
                        "{ROOT_RELS_PART}: duplicate officeDocument relationship"
                    )));
                }
                office_document = true;
            }
            REL_TYPE_CORE_PROPERTIES => {
                if resolved != CORE_PART {
                    return Err(Error::Unsupported(format!(
                        "{ROOT_RELS_PART}: non-canonical core-properties part {resolved:?}"
                    )));
                }
                core = true;
            }
            REL_TYPE_EXTENDED_PROPERTIES => {
                if resolved != APP_PART {
                    return Err(Error::Unsupported(format!(
                        "{ROOT_RELS_PART}: non-canonical extended-properties part {resolved:?}"
                    )));
                }
                app = true;
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{ROOT_RELS_PART}: package relationship type {other:?} is not supported"
                )));
            }
        }
    }
    if !office_document {
        return Err(Error::Invalid(format!(
            "{ROOT_RELS_PART}: missing officeDocument relationship"
        )));
    }
    Ok(RootRels { core, app })
}

/// Validate `[Content_Types].xml` and require the plain XLSX main part type.
fn validate_content_types(xml: &str) -> Result<()> {
    let document = parse_xml(xml, CONTENT_TYPES_PART)?;
    let root = document.root_element();
    if root.tag_name().name() != "Types" || root.tag_name().namespace() != Some(CONTENT_TYPES_NS) {
        return Err(Error::Invalid(format!(
            "{CONTENT_TYPES_PART}: root must be a content-types Types element"
        )));
    }
    let mut workbook_type: Option<String> = None;
    for child in element_children(root) {
        if child.tag_name().namespace() != Some(CONTENT_TYPES_NS) {
            return Err(Error::Unsupported(format!(
                "{CONTENT_TYPES_PART}: element <{}> is in an unsupported namespace",
                child.tag_name().name()
            )));
        }
        match child.tag_name().name() {
            "Override" => {
                let part_name = attr_value(child, "PartName").ok_or_else(|| {
                    Error::Invalid(format!("{CONTENT_TYPES_PART}: Override without PartName"))
                })?;
                let content_type = attr_value(child, "ContentType").ok_or_else(|| {
                    Error::Invalid(format!(
                        "{CONTENT_TYPES_PART}: Override without ContentType"
                    ))
                })?;
                if content_type.contains("macroEnabled") || content_type.contains("vbaProject") {
                    return Err(Error::Unsupported(
                        "macro-enabled workbook content types are not supported".to_owned(),
                    ));
                }
                if part_name == "/xl/workbook.xml" {
                    if workbook_type.is_some() {
                        return Err(Error::Invalid(format!(
                            "{CONTENT_TYPES_PART}: duplicate workbook Override"
                        )));
                    }
                    workbook_type = Some(content_type.to_owned());
                }
            }
            "Default" => {
                let content_type = attr_value(child, "ContentType").ok_or_else(|| {
                    Error::Invalid(format!("{CONTENT_TYPES_PART}: Default without ContentType"))
                })?;
                if content_type.contains("macroEnabled") || content_type.contains("vbaProject") {
                    return Err(Error::Unsupported(
                        "macro-enabled workbook content types are not supported".to_owned(),
                    ));
                }
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{CONTENT_TYPES_PART}: element <{other}> is outside the supported content-types profile"
                )));
            }
        }
    }
    match workbook_type.as_deref() {
        Some(CONTENT_TYPE_WORKBOOK) => Ok(()),
        Some(other) if other.contains("macroEnabled") => Err(Error::Unsupported(
            "macro-enabled workbook content types are not supported".to_owned(),
        )),
        Some(other) => Err(Error::Unsupported(format!(
            "workbook content type {other:?} is not a plain XLSX workbook"
        ))),
        None => Err(Error::Invalid(format!(
            "{CONTENT_TYPES_PART}: missing /xl/workbook.xml Override"
        ))),
    }
}

/// Parse `xl/sharedStrings.xml`; rich-text runs are outside the profile.
fn parse_shared_strings(xml: &str, limits: &Limits) -> Result<Vec<String>> {
    let document = parse_xml(xml, SHARED_STRINGS_PART)?;
    let root = document.root_element();
    if root.tag_name().name() != "sst" || root.tag_name().namespace() != Some(MAIN_NS) {
        return Err(Error::Invalid(format!(
            "{SHARED_STRINGS_PART}: root must be a SpreadsheetML sst element"
        )));
    }
    let mut strings = Vec::new();
    for child in element_children(root) {
        require_main_element(child, SHARED_STRINGS_PART)?;
        if child.tag_name().name() != "si" {
            return Err(Error::Unsupported(format!(
                "{SHARED_STRINGS_PART}: element <{}> is outside the supported profile",
                child.tag_name().name()
            )));
        }
        check_no_attrs(child, SHARED_STRINGS_PART)?;
        if strings.len() >= limits.max_cells {
            return Err(Error::LimitExceeded(
                "shared strings table exceeds the cell bound".to_owned(),
            ));
        }
        let mut text: Option<String> = None;
        for item in element_children(child) {
            require_main_element(item, SHARED_STRINGS_PART)?;
            match item.tag_name().name() {
                "t" => {
                    if text.is_some() {
                        return Err(Error::Invalid(format!(
                            "{SHARED_STRINGS_PART}: shared string has two <t> elements"
                        )));
                    }
                    text = Some(read_t_element(item, SHARED_STRINGS_PART)?);
                }
                "r" | "phoneticPr" => {
                    return Err(Error::Unsupported(format!(
                        "{SHARED_STRINGS_PART}: rich-text or phonetic shared strings are not supported"
                    )));
                }
                other => {
                    return Err(Error::Unsupported(format!(
                        "{SHARED_STRINGS_PART}: shared string child <{other}> is not supported"
                    )));
                }
            }
        }
        strings.push(text.unwrap_or_default());
    }
    Ok(strings)
}

fn read_t_element(node: Node<'_, '_>, context: &str) -> Result<String> {
    for attribute in node.attributes() {
        let is_xml_space = attribute.namespace() == Some(XML_NS) && attribute.name() == "space";
        if !is_xml_space {
            return Err(Error::Unsupported(format!(
                "{context}: <t> attribute {:?} is not supported",
                attribute.name()
            )));
        }
    }
    let text = leaf_text(node, context)?;
    validate_text(&text)?;
    Ok(text)
}

fn parse_inline_string(node: Node<'_, '_>, context: &str) -> Result<String> {
    check_no_attrs(node, context)?;
    let mut text: Option<String> = None;
    for child in element_children(node) {
        require_main_element(child, context)?;
        match child.tag_name().name() {
            "t" => {
                if text.is_some() {
                    return Err(Error::Invalid(format!(
                        "{context}: inline string has two <t> elements"
                    )));
                }
                text = Some(read_t_element(child, context)?);
            }
            "r" | "phoneticPr" => {
                return Err(Error::Unsupported(format!(
                    "{context}: rich-text inline strings are not supported"
                )));
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{context}: inline string child <{other}> is not supported"
                )));
            }
        }
    }
    Ok(text.unwrap_or_default())
}

fn validate_merge_cells(node: Node<'_, '_>, styles: &StyleTable, context: &str) -> Result<()> {
    let _ = styles;
    for child in element_children(node) {
        require_main_element(child, context)?;
        if child.tag_name().name() != "mergeCell" {
            return Err(Error::Unsupported(format!(
                "{context}: mergeCells child <{}> is not supported",
                child.tag_name().name()
            )));
        }
        let reference = attr_value(child, "ref")
            .ok_or_else(|| Error::Invalid(format!("{context}: mergeCell without ref")))?;
        let Some((start, end)) = reference.split_once(':') else {
            return Err(Error::Invalid(format!(
                "{context}: mergeCell ref {reference:?} is not a range"
            )));
        };
        let start = CellAddr::from_a1(start).map_err(|_| {
            Error::Invalid(format!("{context}: invalid mergeCell ref {reference:?}"))
        })?;
        let end = CellAddr::from_a1(end).map_err(|_| {
            Error::Invalid(format!("{context}: invalid mergeCell ref {reference:?}"))
        })?;
        if start.row() > end.row() || start.column() > end.column() {
            return Err(Error::Invalid(format!(
                "{context}: mergeCell ref {reference:?} is reversed"
            )));
        }
    }
    Ok(())
}

fn validate_cols(node: Node<'_, '_>, styles: &StyleTable, context: &str) -> Result<()> {
    for child in element_children(node) {
        require_main_element(child, context)?;
        if child.tag_name().name() != "col" {
            return Err(Error::Unsupported(format!(
                "{context}: cols child <{}> is not supported",
                child.tag_name().name()
            )));
        }
        if let Some(style) = attr_value(child, "style") {
            let style = parse_u32_text(style, context)?;
            if style as usize >= styles.len() {
                return Err(Error::Invalid(format!(
                    "{context}: col style index {style} does not exist"
                )));
            }
        }
    }
    Ok(())
}

fn parse_sheet(
    part: &str,
    xml: &str,
    sheet_names: &[String],
    shared_strings: &[String],
    styles: &StyleTable,
    limits: &Limits,
    total_cells: &mut usize,
) -> Result<(BTreeMap<u32, Row>, SheetLayout)> {
    let document = parse_xml(xml, part)?;
    let root = document.root_element();
    if root.tag_name().name() != "worksheet" || root.tag_name().namespace() != Some(MAIN_NS) {
        return Err(Error::Invalid(format!(
            "{part}: root must be a SpreadsheetML worksheet"
        )));
    }
    ensure_unprefixed_root(xml, root, "worksheet", part)?;
    let mut layout = SheetLayout {
        root_attrs: preserve_root_attrs(root, part)?,
        before_data: Vec::new(),
        after_data: Vec::new(),
    };
    let mut sheet_data: Option<Node<'_, '_>> = None;
    let mut seen_layout: BTreeSet<&str> = BTreeSet::new();
    for child in element_children(root) {
        require_main_element(child, part)?;
        let name = child.tag_name().name();
        match name {
            // Derived metadata: regenerated from the explicit cells on write.
            "dimension" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
            }
            "sheetPr" | "sheetViews" | "sheetFormatPr" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                if has_relationship_attr_deep(child) {
                    return Err(Error::Unsupported(format!(
                        "{part}: <{name}> contains a relationship reference that would dangle"
                    )));
                }
                layout
                    .before_data
                    .push((name.to_owned(), raw_of(xml, child)));
            }
            "cols" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                if has_relationship_attr_deep(child) {
                    return Err(Error::Unsupported(format!(
                        "{part}: <cols> contains a relationship reference that would dangle"
                    )));
                }
                validate_cols(child, styles, part)?;
                layout
                    .before_data
                    .push((name.to_owned(), raw_of(xml, child)));
            }
            "sheetData" => {
                if sheet_data.is_some() {
                    return Err(Error::Invalid(format!("{part}: duplicate <sheetData>")));
                }
                sheet_data = Some(child);
            }
            "mergeCells" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                validate_merge_cells(child, styles, part)?;
                layout
                    .after_data
                    .push((name.to_owned(), raw_of(xml, child)));
            }
            "printOptions" | "pageMargins" | "pageSetup" | "headerFooter" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                if has_relationship_attr_deep(child) {
                    return Err(Error::Unsupported(format!(
                        "{part}: <{name}> contains a relationship reference that would dangle"
                    )));
                }
                layout
                    .after_data
                    .push((name.to_owned(), raw_of(xml, child)));
            }
            "sheetProtection" => {
                return Err(Error::Unsupported(format!(
                    "{part}: protected worksheets are not supported for editing"
                )));
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{part}: worksheet element <{other}> is outside the supported profile"
                )));
            }
        }
    }
    let sheet_data =
        sheet_data.ok_or_else(|| Error::Invalid(format!("{part}: missing <sheetData>")))?;
    let rows = parse_sheet_data(
        sheet_data,
        xml,
        part,
        sheet_names,
        shared_strings,
        styles,
        limits,
        total_cells,
    )?;
    Ok((rows, layout))
}

#[allow(clippy::too_many_arguments)]
fn parse_sheet_data(
    node: Node<'_, '_>,
    xml: &str,
    part: &str,
    sheet_names: &[String],
    shared_strings: &[String],
    styles: &StyleTable,
    limits: &Limits,
    total_cells: &mut usize,
) -> Result<BTreeMap<u32, Row>> {
    check_no_unqualified_attrs(node, part)?;
    let mut rows: BTreeMap<u32, Row> = BTreeMap::new();
    let mut previous_row = 0u32;
    for row_node in element_children(node) {
        require_main_element(row_node, part)?;
        if row_node.tag_name().name() != "row" {
            return Err(Error::Unsupported(format!(
                "{part}: sheetData child <{}> is not supported",
                row_node.tag_name().name()
            )));
        }
        let row_index = match attr_value(row_node, "r") {
            Some(value) => {
                let parsed = parse_u32_text(value, part)?;
                if parsed == 0 || parsed > CellAddr::MAX_ROW {
                    return Err(Error::Invalid(format!(
                        "{part}: row {parsed} is outside the Excel grid"
                    )));
                }
                parsed
            }
            None => previous_row
                .checked_add(1)
                .filter(|candidate| *candidate <= CellAddr::MAX_ROW)
                .ok_or_else(|| Error::Invalid(format!("{part}: row index overflow")))?,
        };
        if row_index <= previous_row {
            return Err(Error::Invalid(format!(
                "{part}: rows must be strictly ascending (row {} after {previous_row})",
                row_index
            )));
        }
        previous_row = row_index;
        if let Some(style) = attr_value(row_node, "s") {
            let style = parse_u32_text(style, part)?;
            if style as usize >= styles.len() {
                return Err(Error::Invalid(format!(
                    "{part}: row style index {style} does not exist"
                )));
            }
        }
        let start_tag = start_tag_slice(xml, row_node.range().start)
            .ok_or_else(|| Error::Invalid(format!("{part}: invalid <row> start tag")))?;
        let row_name: String = start_tag
            .trim_start_matches('<')
            .chars()
            .take_while(|character| {
                !character.is_whitespace() && *character != '>' && *character != '/'
            })
            .collect();
        if row_name != "row" {
            return Err(Error::Unsupported(format!(
                "{part}: prefixed or non-canonical row tag <{row_name}> is not supported"
            )));
        }
        let open = remove_attr(&remove_attr(start_tag, "r"), "spans");
        let mut row = Row {
            open,
            cells: BTreeMap::new(),
        };
        let mut previous_column = 0u32;
        for cell_node in element_children(row_node) {
            require_main_element(cell_node, part)?;
            if cell_node.tag_name().name() != "c" {
                return Err(Error::Unsupported(format!(
                    "{part}: row child <{}> is not supported",
                    cell_node.tag_name().name()
                )));
            }
            *total_cells = total_cells
                .checked_add(1)
                .ok_or_else(|| Error::LimitExceeded(format!("{MAX_CELLS_ERROR} overflow")))?;
            if *total_cells > limits.max_cells {
                return Err(Error::LimitExceeded(format!(
                    "workbook exceeds {} explicit cells",
                    limits.max_cells
                )));
            }
            let (column, cell) = parse_cell(
                cell_node,
                row_index,
                &mut previous_column,
                part,
                sheet_names,
                shared_strings,
                styles,
            )?;
            if row.cells.insert(column, cell).is_some() {
                return Err(Error::Invalid(format!(
                    "{part}: duplicate cell in row {row_index}, column {column}"
                )));
            }
        }
        rows.insert(row_index, row);
    }
    let _ = xml;
    Ok(rows)
}

fn parse_cell(
    cell_node: Node<'_, '_>,
    row_index: u32,
    previous_column: &mut u32,
    part: &str,
    sheet_names: &[String],
    shared_strings: &[String],
    styles: &StyleTable,
) -> Result<(u32, Cell)> {
    if let Some(name) = unexpected_unqualified_attr(cell_node, &["r", "s", "t"]) {
        return Err(Error::Unsupported(format!(
            "{part}: cell attribute {name:?} is outside the supported profile"
        )));
    }
    if cell_node
        .attributes()
        .any(|attribute| attribute.namespace().is_some())
    {
        return Err(Error::Unsupported(format!(
            "{part}: namespaced cell attributes are outside the supported profile"
        )));
    }
    let column = match attr_value(cell_node, "r") {
        Some(reference) => {
            let address = CellAddr::from_a1(reference).map_err(|_| {
                Error::Invalid(format!("{part}: invalid cell reference {reference:?}"))
            })?;
            if address.row() != row_index {
                return Err(Error::Invalid(format!(
                    "{part}: cell {reference:?} is inside row {row_index}"
                )));
            }
            address.column()
        }
        None => previous_column
            .checked_add(1)
            .filter(|candidate| *candidate <= CellAddr::MAX_COLUMN)
            .ok_or_else(|| Error::Invalid(format!("{part}: column index overflow")))?,
    };
    *previous_column = column;

    let style = match attr_value(cell_node, "s") {
        Some(value) => {
            let style = parse_u32_text(value, part)?;
            if style as usize >= styles.len() {
                return Err(Error::Invalid(format!(
                    "{part}: cell style index {style} does not exist"
                )));
            }
            Some(style)
        }
        None => None,
    };
    let cell_type = attr_value(cell_node, "t");

    let mut formula_node: Option<Node<'_, '_>> = None;
    let mut value_node: Option<Node<'_, '_>> = None;
    let mut inline_node: Option<Node<'_, '_>> = None;
    for child in element_children(cell_node) {
        require_main_element(child, part)?;
        match child.tag_name().name() {
            "f" => {
                if formula_node.replace(child).is_some() {
                    return Err(Error::Invalid(format!("{part}: cell has two <f> elements")));
                }
            }
            "v" => {
                if value_node.replace(child).is_some() {
                    return Err(Error::Invalid(format!("{part}: cell has two <v> elements")));
                }
            }
            "is" => {
                if inline_node.replace(child).is_some() {
                    return Err(Error::Invalid(format!(
                        "{part}: cell has two <is> elements"
                    )));
                }
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{part}: cell child <{other}> is not supported"
                )));
            }
        }
    }

    if let Some(formula_node) = formula_node {
        if inline_node.is_some() {
            return Err(Error::Unsupported(format!(
                "{part}: formula cells with inline strings are not supported"
            )));
        }
        if let Some(name) = unexpected_unqualified_attr(formula_node, &["t"]) {
            return Err(Error::Unsupported(format!(
                "{part}: formula attribute {name:?} is not supported"
            )));
        }
        if formula_node
            .attributes()
            .any(|attribute| attribute.namespace().is_some())
        {
            return Err(Error::Unsupported(format!(
                "{part}: namespaced formula attributes are not supported"
            )));
        }
        if let Some(kind) = attr_value(formula_node, "t") {
            if kind != "normal" {
                return Err(Error::Unsupported(format!(
                    "{part}: formula type {kind:?} (shared/array/dataTable) is not supported"
                )));
            }
        }
        match cell_type {
            None | Some("n") | Some("str") | Some("b") | Some("e") => {}
            Some(other) => {
                return Err(Error::Unsupported(format!(
                    "{part}: formula cell type {other:?} is not supported"
                )));
            }
        }
        let raw_formula = leaf_text(formula_node, part)?;
        let formula = normalize_formula(&raw_formula);
        if formula.is_empty() {
            return Err(Error::Invalid(format!("{part}: empty formula cell")));
        }
        if formula.chars().count() > MAX_FORMULA_CHARS {
            return Err(Error::Unsupported(format!(
                "{part}: formula exceeds {MAX_FORMULA_CHARS} characters"
            )));
        }
        for reference in scan_sheet_references(formula)? {
            if !sheet_names
                .iter()
                .any(|name| sheet_names_equal(name, &reference.sheet))
            {
                return Err(Error::Unsupported(format!(
                    "{part}: formula references unknown worksheet {:?}",
                    reference.sheet
                )));
            }
        }
        let cached = match value_node {
            Some(value_node) => parse_formula_cache(value_node, cell_type, part)?,
            None => None,
        };
        return Ok((
            column,
            Cell {
                value: CellValue::Empty,
                formula: Some(formula.to_owned()),
                cached,
                style,
            },
        ));
    }

    if let Some(inline_node) = inline_node {
        if !matches!(cell_type, None | Some("inlineStr")) {
            return Err(Error::Unsupported(format!(
                "{part}: inline string cell has type {cell_type:?}"
            )));
        }
        let value = parse_inline_string(inline_node, part)?;
        return Ok((
            column,
            Cell {
                value: CellValue::Text(value),
                formula: None,
                cached: None,
                style,
            },
        ));
    }

    if let Some(value_node) = value_node {
        check_no_attrs(value_node, part)?;
        let text = leaf_text(value_node, part)?;
        let value = match cell_type {
            None | Some("n") => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    CellValue::Empty
                } else {
                    let number: f64 = trimmed.parse().map_err(|_| {
                        Error::Invalid(format!("{part}: invalid numeric cell value {trimmed:?}"))
                    })?;
                    if !number.is_finite() {
                        return Err(Error::Invalid(format!(
                            "{part}: numeric cell value must be finite"
                        )));
                    }
                    if styles.is_date_style(style) {
                        CellValue::Date(ExcelDate::from_serial(number)?)
                    } else {
                        CellValue::Number(number)
                    }
                }
            }
            Some("s") => {
                let index: usize = text.trim().parse().map_err(|_| {
                    Error::Invalid(format!(
                        "{part}: invalid shared-string index {:?}",
                        text.trim()
                    ))
                })?;
                let string = shared_strings.get(index).ok_or_else(|| {
                    Error::Invalid(format!(
                        "{part}: shared-string index {index} is out of range"
                    ))
                })?;
                CellValue::Text(string.clone())
            }
            Some("str") => {
                validate_text(&text)?;
                CellValue::Text(text)
            }
            Some("b") => CellValue::Boolean(parse_bool_cell(&text, part)?),
            Some("e") => {
                let literal = text.trim();
                if !is_supported_error(literal) {
                    return Err(Error::Unsupported(format!(
                        "{part}: error literal {literal:?} is outside the supported set"
                    )));
                }
                CellValue::Error(literal.to_owned())
            }
            Some("d") => {
                return Err(Error::Unsupported(format!(
                    "{part}: ISO 8601 date cells (t=\"d\") are not supported"
                )));
            }
            Some("inlineStr") => {
                return Err(Error::Invalid(format!(
                    "{part}: inlineStr cell without <is>"
                )));
            }
            Some(other) => {
                return Err(Error::Unsupported(format!(
                    "{part}: cell type t={other:?} is outside the supported profile"
                )));
            }
        };
        return Ok((
            column,
            Cell {
                value,
                formula: None,
                cached: None,
                style,
            },
        ));
    }

    Ok((
        column,
        Cell {
            value: CellValue::Empty,
            formula: None,
            cached: None,
            style,
        },
    ))
}

fn parse_formula_cache(
    value_node: Node<'_, '_>,
    cell_type: Option<&str>,
    part: &str,
) -> Result<Option<CellValue>> {
    check_no_attrs(value_node, part)?;
    let text = leaf_text(value_node, part)?;
    match cell_type {
        None | Some("n") => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let number: f64 = trimmed.parse().map_err(|_| {
                Error::Invalid(format!("{part}: invalid cached numeric value {trimmed:?}"))
            })?;
            if !number.is_finite() {
                return Err(Error::Invalid(format!(
                    "{part}: cached numeric value must be finite"
                )));
            }
            Ok(Some(CellValue::Number(number)))
        }
        Some("str") => {
            validate_text(&text)?;
            Ok(Some(CellValue::Text(text)))
        }
        Some("b") => Ok(Some(CellValue::Boolean(parse_bool_cell(&text, part)?))),
        Some("e") => {
            let literal = text.trim();
            if !is_supported_error(literal) {
                return Err(Error::Unsupported(format!(
                    "{part}: cached error literal {literal:?} is outside the supported set"
                )));
            }
            Ok(Some(CellValue::Error(literal.to_owned())))
        }
        Some(other) => Err(Error::Unsupported(format!(
            "{part}: cached formula value type {other:?} is not supported"
        ))),
    }
}

/// Parse `xl/workbook.xml` into metadata, sheet descriptors and the active index.
fn parse_workbook_xml(
    xml: &str,
    worksheet_rels: &BTreeMap<String, String>,
    limits: &Limits,
) -> Result<(WorkbookMeta, Vec<RawSheet>, usize)> {
    let document = parse_xml(xml, WORKBOOK_PART)?;
    let root = document.root_element();
    if root.tag_name().name() != "workbook" || root.tag_name().namespace() != Some(MAIN_NS) {
        return Err(Error::Invalid(format!(
            "{WORKBOOK_PART}: root must be a SpreadsheetML workbook"
        )));
    }
    ensure_unprefixed_root(xml, root, "workbook", WORKBOOK_PART)?;
    let mut meta = WorkbookMeta {
        root_attrs: preserve_root_attrs(root, WORKBOOK_PART)?,
        ..WorkbookMeta::default()
    };
    let mut sheets: Option<Vec<RawSheet>> = None;
    let mut active_tab: Option<u32> = None;
    let mut book_views: Option<Vec<(String, String)>> = None;

    for child in element_children(root) {
        require_main_element(child, WORKBOOK_PART)?;
        let name = child.tag_name().name();
        match name {
            "fileVersion" => {
                if meta.file_version.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <fileVersion>"
                    )));
                }
                meta.file_version = Some(raw_of(xml, child));
            }
            "workbookPr" => {
                if meta.workbook_pr.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <workbookPr>"
                    )));
                }
                for attribute in child.attributes() {
                    if attribute.name() == "date1904" && attribute.namespace().is_none() {
                        match parse_bool_attr(attribute.value()) {
                            Some(true) => {
                                return Err(Error::Unsupported(
                                    "the 1904 date system is not supported".to_owned(),
                                ));
                            }
                            Some(false) => {}
                            None => {
                                return Err(Error::Invalid(format!(
                                    "{WORKBOOK_PART}: invalid date1904 value {:?}",
                                    attribute.value()
                                )));
                            }
                        }
                    }
                }
                if !element_children(child).is_empty() {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_PART}: <workbookPr> child elements are not supported"
                    )));
                }
                meta.workbook_pr = Some(raw_of(xml, child));
            }
            "workbookProtection" => {
                if meta.workbook_protection.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <workbookProtection>"
                    )));
                }
                if child.attributes().next().is_some() || !element_children(child).is_empty() {
                    return Err(Error::Unsupported(
                        "workbook protection is not supported for editing".to_owned(),
                    ));
                }
                meta.workbook_protection = Some(raw_of(xml, child));
            }
            "bookViews" => {
                if book_views.is_some() || active_tab.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <bookViews>"
                    )));
                }
                let views = element_children(child);
                if views.len() != 1 {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_PART}: expected exactly one <workbookView>, found {}",
                        views.len()
                    )));
                }
                let view = views[0];
                require_main_element(view, WORKBOOK_PART)?;
                if view.tag_name().name() != "workbookView" {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_PART}: <bookViews> child <{}> is not supported",
                        view.tag_name().name()
                    )));
                }
                if !element_children(view).is_empty() {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_PART}: <workbookView> child elements are not supported"
                    )));
                }
                let mut attrs = Vec::new();
                for attribute in view.attributes() {
                    if attribute.namespace().is_some() {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: namespaced workbookView attribute {:?} is not supported",
                            attribute.name()
                        )));
                    }
                    if attribute.name() == "activeTab" {
                        let value = parse_u32_text(attribute.value(), WORKBOOK_PART)?;
                        active_tab = Some(value);
                    } else {
                        attrs.push((attribute.name().to_owned(), attribute.value().to_owned()));
                    }
                }
                book_views = Some(attrs);
            }
            "sheets" => {
                if sheets.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <sheets>"
                    )));
                }
                let mut raw_sheets: Vec<RawSheet> = Vec::new();
                let mut seen_names: Vec<String> = Vec::new();
                let mut seen_ids: BTreeSet<u32> = BTreeSet::new();
                let mut seen_parts: BTreeSet<String> = BTreeSet::new();
                for sheet_node in element_children(child) {
                    require_main_element(sheet_node, WORKBOOK_PART)?;
                    if sheet_node.tag_name().name() != "sheet" {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: <sheets> child <{}> is not supported",
                            sheet_node.tag_name().name()
                        )));
                    }
                    if let Some(attribute) =
                        unexpected_unqualified_attr(sheet_node, &["name", "sheetId", "state"])
                    {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: sheet attribute {attribute:?} is not supported"
                        )));
                    }
                    for attribute in sheet_node.attributes() {
                        if attribute.namespace().is_some()
                            && !(attribute.namespace() == Some(OFFICE_REL_NS)
                                && attribute.name() == "id")
                        {
                            return Err(Error::Unsupported(format!(
                                "{WORKBOOK_PART}: sheet attribute {:?} is not supported",
                                attribute.name()
                            )));
                        }
                    }
                    let sheet_name = attr_value(sheet_node, "name").ok_or_else(|| {
                        Error::Invalid(format!("{WORKBOOK_PART}: sheet without a name"))
                    })?;
                    crate::model::validate_sheet_name(sheet_name)?;
                    if seen_names
                        .iter()
                        .any(|existing| sheet_names_equal(existing, sheet_name))
                    {
                        return Err(Error::Invalid(format!(
                            "{WORKBOOK_PART}: duplicate worksheet name {sheet_name:?}"
                        )));
                    }
                    if let Some(state) = attr_value(sheet_node, "state") {
                        if state != "visible" {
                            return Err(Error::Unsupported(format!(
                                "worksheet {sheet_name:?} has state {state:?}; hidden sheets are not supported"
                            )));
                        }
                    }
                    let sheet_id = attr_value(sheet_node, "sheetId")
                        .ok_or_else(|| {
                            Error::Invalid(format!(
                                "{WORKBOOK_PART}: sheet {sheet_name:?} has no sheetId"
                            ))
                        })
                        .and_then(|value| parse_u32_text(value, WORKBOOK_PART))?;
                    if sheet_id == 0 {
                        return Err(Error::Invalid(format!(
                            "{WORKBOOK_PART}: sheet {sheet_name:?} has sheetId 0"
                        )));
                    }
                    if !seen_ids.insert(sheet_id) {
                        return Err(Error::Invalid(format!(
                            "{WORKBOOK_PART}: duplicate sheetId {sheet_id}"
                        )));
                    }
                    let relationship = rel_id(sheet_node).ok_or_else(|| {
                        Error::Invalid(format!("{WORKBOOK_PART}: sheet {sheet_name:?} has no r:id"))
                    })?;
                    let part = worksheet_rels.get(relationship).ok_or_else(|| {
                        Error::Invalid(format!(
                            "{WORKBOOK_PART}: sheet {sheet_name:?} references missing connection {relationship:?}"
                        ))
                    })?;
                    if !seen_parts.insert(part.clone()) {
                        return Err(Error::Invalid(format!(
                            "{WORKBOOK_PART}: worksheet part {part:?} is used by two sheets"
                        )));
                    }
                    seen_names.push(sheet_name.to_owned());
                    raw_sheets.push(RawSheet {
                        name: sheet_name.to_owned(),
                        sheet_id,
                        rel_id: relationship.to_owned(),
                        part: part.clone(),
                    });
                }
                sheets = Some(raw_sheets);
            }
            "definedNames" => {
                if meta.defined_names.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <definedNames>"
                    )));
                }
                for entry in element_children(child) {
                    require_main_element(entry, WORKBOOK_PART)?;
                    if entry.tag_name().name() != "definedName" {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: definedNames child <{}> is not supported",
                            entry.tag_name().name()
                        )));
                    }
                    if attr_value(entry, "localSheetId").is_some() {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: sheet-scoped defined names are not supported"
                        )));
                    }
                }
                meta.defined_names = Some(raw_of(xml, child));
            }
            "calcPr" => {
                if meta.calc_pr.is_some() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: duplicate <calcPr>"
                    )));
                }
                if !element_children(child).is_empty() {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_PART}: <calcPr> child elements are not supported"
                    )));
                }
                let mut attrs = Vec::new();
                for attribute in child.attributes() {
                    if attribute.namespace().is_some() {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: namespaced calcPr attribute {:?} is not supported",
                            attribute.name()
                        )));
                    }
                    attrs.push((attribute.name().to_owned(), attribute.value().to_owned()));
                }
                meta.calc_pr = Some(attrs);
            }
            "externalReferences" => {
                return Err(Error::Unsupported(
                    "external workbook references are not supported".to_owned(),
                ));
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{WORKBOOK_PART}: workbook element <{other}> is outside the supported profile"
                )));
            }
        }
    }

    let sheets =
        sheets.ok_or_else(|| Error::Invalid(format!("{WORKBOOK_PART}: missing <sheets>")))?;
    if sheets.is_empty() {
        return Err(Error::Invalid(format!(
            "{WORKBOOK_PART}: workbook must contain at least one worksheet"
        )));
    }
    if sheets.len() > limits.max_sheets {
        return Err(Error::LimitExceeded(format!(
            "workbook has {} sheets; limit is {}",
            sheets.len(),
            limits.max_sheets
        )));
    }
    let active = active_tab.unwrap_or(0) as usize;
    if active >= sheets.len() {
        return Err(Error::Invalid(format!(
            "{WORKBOOK_PART}: activeTab {active} is outside 0..{}",
            sheets.len()
        )));
    }
    meta.book_view_attrs = book_views;
    Ok((meta, sheets, active))
}

fn app_has_sheet_indexed_metadata(xml: &str) -> Result<bool> {
    let document = parse_xml(xml, APP_PART)?;
    Ok(document.descendants().any(|node| {
        node.is_element() && matches!(node.tag_name().name(), "TitlesOfParts" | "HeadingPairs")
    }))
}

/// Read and validate an XLSX package.
pub(crate) fn read_workbook(bytes: &[u8], limits: &Limits) -> Result<Workbook> {
    if bytes.len() > limits.max_package_bytes {
        return Err(Error::LimitExceeded(format!(
            "package is {} bytes; limit is {}",
            bytes.len(),
            limits.max_package_bytes
        )));
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| Error::Invalid(format!("not a readable XLSX/ZIP package: {error}")))?;
    let entry_count = archive.len();
    if entry_count > limits.max_entries {
        return Err(Error::LimitExceeded(format!(
            "package has {entry_count} ZIP entries; limit is {}",
            limits.max_entries
        )));
    }
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: usize = 0;
    for index in 0..entry_count {
        let mut file = archive
            .by_index(index)
            .map_err(|error| Error::Invalid(format!("cannot read ZIP entry {index}: {error}")))?;
        let name = file
            .name()
            .map_err(|error| Error::Invalid(format!("invalid ZIP entry name: {error}")))?
            .into_owned();
        if file.encrypted() {
            return Err(Error::Unsupported(format!(
                "encrypted ZIP entry {name:?} is not supported"
            )));
        }
        if name.ends_with('/') {
            continue;
        }
        if entries.contains_key(&name) {
            return Err(Error::Invalid(format!(
                "package contains duplicate ZIP entry {name:?}"
            )));
        }
        let declared = file.size();
        if declared > limits.max_part_bytes as u64 {
            return Err(Error::LimitExceeded(format!(
                "part {name:?} is {declared} bytes; limit is {}",
                limits.max_part_bytes
            )));
        }
        let remaining = limits
            .max_uncompressed_bytes
            .saturating_sub(total_uncompressed);
        let part_limit = remaining.min(limits.max_part_bytes);
        let mut data = Vec::new();
        let read_result = {
            let mut limited = (&mut file).take((part_limit as u64).saturating_add(1));
            limited.read_to_end(&mut data)
        };
        read_result.map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData
                && error
                    .to_string()
                    .contains("larger than its declared uncompressed size")
            {
                Error::LimitExceeded(format!(
                    "part {name:?} decompresses beyond its declared uncompressed size"
                ))
            } else {
                Error::Invalid(format!(
                    "cannot decompress/verify ZIP entry {name:?}: {error}"
                ))
            }
        })?;
        if data.len() > part_limit {
            if part_limit == limits.max_part_bytes {
                return Err(Error::LimitExceeded(format!(
                    "part {name:?} exceeds {} uncompressed bytes",
                    limits.max_part_bytes
                )));
            }
            return Err(Error::LimitExceeded(format!(
                "uncompressed parts exceed {} bytes",
                limits.max_uncompressed_bytes
            )));
        }
        total_uncompressed = total_uncompressed
            .checked_add(data.len())
            .ok_or_else(|| Error::LimitExceeded("uncompressed size overflow".to_owned()))?;
        if total_uncompressed > limits.max_uncompressed_bytes {
            return Err(Error::LimitExceeded(format!(
                "uncompressed parts exceed {} bytes",
                limits.max_uncompressed_bytes
            )));
        }
        entries.insert(name, data);
    }

    for required in [
        CONTENT_TYPES_PART,
        ROOT_RELS_PART,
        WORKBOOK_PART,
        WORKBOOK_RELS_PART,
    ] {
        if !entries.contains_key(required) {
            return Err(Error::Invalid(format!(
                "missing required package part {required}"
            )));
        }
    }

    validate_content_types(read_part_utf8(&entries, CONTENT_TYPES_PART)?)?;
    let root_rels = parse_root_rels(read_part_utf8(&entries, ROOT_RELS_PART)?)?;
    let workbook_rels = parse_workbook_rels(read_part_utf8(&entries, WORKBOOK_RELS_PART)?)?;
    let (meta, raw_sheets, active) = parse_workbook_xml(
        read_part_utf8(&entries, WORKBOOK_PART)?,
        &workbook_rels.worksheets,
        limits,
    )?;

    // Reject dangling worksheet relationships and compute the exact set of
    // parts the supported profile may contain.
    let used_rel_ids: BTreeSet<&str> = raw_sheets
        .iter()
        .map(|sheet| sheet.rel_id.as_str())
        .collect();
    for rel_id in workbook_rels.worksheets.keys() {
        if !used_rel_ids.contains(rel_id.as_str()) {
            return Err(Error::Unsupported(format!(
                "unreferenced worksheet relationship {rel_id:?} points at {:?}",
                workbook_rels.worksheets.get(rel_id)
            )));
        }
    }
    let mut expected: BTreeSet<String> = [
        CONTENT_TYPES_PART.to_owned(),
        ROOT_RELS_PART.to_owned(),
        WORKBOOK_PART.to_owned(),
        WORKBOOK_RELS_PART.to_owned(),
    ]
    .into_iter()
    .collect();
    for sheet in &raw_sheets {
        expected.insert(sheet.part.clone());
    }
    if let Some((_, path)) = &workbook_rels.styles {
        expected.insert(path.clone());
    }
    if let Some((_, path)) = &workbook_rels.shared_strings {
        expected.insert(path.clone());
    }
    for (_, path) in &workbook_rels.themes {
        expected.insert(path.clone());
    }
    if root_rels.core {
        expected.insert(CORE_PART.to_owned());
    }
    if root_rels.app {
        expected.insert(APP_PART.to_owned());
    }
    for name in entries.keys() {
        if !expected.contains(name) {
            return Err(Error::Unsupported(format!(
                "package part {name:?} is outside the supported profile"
            )));
        }
    }
    for name in &expected {
        if !entries.contains_key(name) {
            return Err(Error::Invalid(format!(
                "package part {name:?} is referenced but missing"
            )));
        }
    }

    // Validate preserved opaque metadata parts before agreeing to rewrite them.
    for (_, path) in &workbook_rels.themes {
        if let Ok(text) = std::str::from_utf8(&entries[path]) {
            parse_xml(text, path)?;
        } else {
            return Err(Error::Invalid(format!("theme part {path:?} is not UTF-8")));
        }
    }
    let mut sheet_indexed_metadata = false;
    if root_rels.app {
        let text = read_part_utf8(&entries, APP_PART)?;
        parse_xml(text, APP_PART)?;
        sheet_indexed_metadata = app_has_sheet_indexed_metadata(text)?;
    }
    if root_rels.core {
        let text = read_part_utf8(&entries, CORE_PART)?;
        parse_xml(text, CORE_PART)?;
    }

    let styles = match entries.get(STYLES_PART) {
        Some(_) => StyleTable::parse(Some(read_part_utf8(&entries, STYLES_PART)?))?,
        None => StyleTable::parse(None)?,
    };
    let shared_strings = match entries.get(SHARED_STRINGS_PART) {
        Some(_) => parse_shared_strings(read_part_utf8(&entries, SHARED_STRINGS_PART)?, limits)?,
        None => Vec::new(),
    };

    let sheet_names: Vec<String> = raw_sheets.iter().map(|sheet| sheet.name.clone()).collect();
    let mut sheets: Vec<Sheet> = Vec::new();
    let mut total_cells: usize = 0;
    for raw in raw_sheets {
        let xml = read_part_utf8(&entries, &raw.part)?;
        let (rows, layout) = parse_sheet(
            &raw.part,
            xml,
            &sheet_names,
            &shared_strings,
            &styles,
            limits,
            &mut total_cells,
        )?;
        sheets.push(Sheet {
            name: raw.name,
            sheet_id: raw.sheet_id,
            rel_id: raw.rel_id,
            part: raw.part,
            rows,
            layout,
        });
    }

    let mut extras: Vec<ExtraPart> = Vec::new();
    if root_rels.core {
        extras.push(ExtraPart {
            name: CORE_PART.to_owned(),
            data: entries[CORE_PART].clone(),
        });
    }
    if root_rels.app {
        extras.push(ExtraPart {
            name: APP_PART.to_owned(),
            data: entries[APP_PART].clone(),
        });
    }
    let theme_rels: Vec<(String, String)> = workbook_rels.themes.clone();
    for (_, path) in &theme_rels {
        extras.push(ExtraPart {
            name: path.clone(),
            data: entries[path].clone(),
        });
    }
    if let Some((_, path)) = &workbook_rels.styles {
        debug_assert_eq!(path, STYLES_PART);
    }
    let style_rel_id = workbook_rels.styles.map(|(id, _)| id);
    let shared_rel_id = workbook_rels.shared_strings.map(|(id, _)| id);
    // A source package that asks for recalculation on open keeps that request
    // across a clean save; otherwise a re-open followed by save would silently
    // drop `fullCalcOnLoad` while formula caches are still absent.
    let full_calc_on_load = meta.calc_pr.as_ref().is_some_and(|attributes| {
        attributes.iter().any(|(name, value)| {
            name == "fullCalcOnLoad"
                && (value.trim() == "1" || value.trim().eq_ignore_ascii_case("true"))
        })
    });

    Ok(Workbook {
        sheets,
        active,
        meta,
        styles,
        extras,
        style_rel_id,
        shared_rel_id,
        theme_rels,
        sheet_indexed_metadata,
        drop_caches_on_save: false,
        full_calc_on_load,
    })
}
