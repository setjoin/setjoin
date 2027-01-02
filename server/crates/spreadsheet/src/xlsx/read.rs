//! Bounded XLSX reader for the explicit C01 support profile.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use roxmltree::Node;
use zip::ZipArchive;

use super::{
    is_canonical_worksheet_part, is_table_part, is_theme_part, resolve_target, sheet_rels_part,
    APP_PART, CONTENT_TYPES_PART, CONTENT_TYPE_WORKBOOK, CORE_PART, REL_TYPE_CORE_PROPERTIES,
    REL_TYPE_EXTENDED_PROPERTIES, REL_TYPE_OFFICE_DOCUMENT, REL_TYPE_SHARED_STRINGS,
    REL_TYPE_STYLES, REL_TYPE_TABLE, REL_TYPE_THEME, REL_TYPE_WORKSHEET, ROOT_RELS_PART,
    SHARED_STRINGS_PART, STYLES_PART, WORKBOOK_PART, WORKBOOK_RELS_PART,
};
use crate::address::CellAddr;
use crate::charts::package as charts;
use crate::collab::package as annotations;
use crate::conditional_format::{parse_conditional_formatting, ConditionalFormatRule};
use crate::data_model::Feature;
use crate::date::ExcelDate;
use crate::error::{Error, Result};
use crate::formula::{
    normalize_formula, scan_sheet_references, sheet_names_equal, shift_formula_references,
};
use crate::limits::Limits;
use crate::model::{
    Cell, ExtraPart, Row, Sheet, SheetLayout, Workbook, WorkbookMeta, MAX_FORMULA_CHARS,
};
use crate::pivot::package as pivots;
use crate::spill::{SpillRange, SpillState, MAX_SPILL_CELLS};
use crate::styles::StyleTable;
use crate::table::{parse_table_xml, validate_tables, TableDef};
use crate::validation::{parse_data_validations, DataValidationRule};
use crate::value::{is_supported_error, validate_text, CellValue, MAX_TEXT_UNITS};
use crate::xml::{
    attr_value, has_relationship_attr, leaf_text, parse_xml, rel_id, remove_attr, start_tag_slice,
    unexpected_unqualified_attr, CONTENT_TYPES_NS, MAIN_NS, OFFICE_REL_NS, REL_NS, XML_NS,
};

const MAX_CELLS_ERROR: &str = "cell count";
const METADATA_PART: &str = "xl/metadata.xml";
const REL_TYPE_METADATA: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sheetMetadata";
const CONTENT_TYPE_METADATA: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheetMetadata+xml";
const DYNAMIC_ARRAY_NS: &str =
    "http://schemas.microsoft.com/office/spreadsheetml/2017/dynamicarray";
const DYNAMIC_ARRAY_EXT: &str = "{bdbb8cdc-fa1e-496e-a857-3c3f30c029c3}";

type ArrayAnchorMap = BTreeMap<CellAddr, Option<CellAddr>>;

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
    metadata: bool,
    annotations: BTreeSet<String>,
    caches: BTreeMap<String, String>,
    worksheets: BTreeMap<String, String>,
    styles: Option<(String, String)>,
    shared_strings: Option<(String, String)>,
    themes: Vec<(String, String)>,
}

fn relationship_id<'a>(node: Node<'a, '_>, part: &str) -> Result<&'a str> {
    let id = attr_value(node, "Id")
        .ok_or_else(|| Error::Invalid(format!("{part}: Relationship without Id")))?;
    if id.is_empty() || id.contains(char::is_whitespace) {
        return Err(Error::Invalid(format!("{part}: invalid relationship Id")));
    }
    Ok(id)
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
    let mut caches = BTreeMap::new();
    let mut annotations = BTreeSet::new();
    let mut worksheet_paths: BTreeSet<String> = BTreeSet::new();
    let mut styles: Option<(String, String)> = None;
    let mut shared_strings: Option<(String, String)> = None;
    let mut metadata = false;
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
        let id = relationship_id(child, WORKBOOK_RELS_PART)?.to_owned();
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
            kind if annotations::is_people(&id, kind, &resolved)
                && annotations.insert(resolved.clone()) => {}
            pivots::CACHE_REL => {
                caches.insert(id, resolved);
            }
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
            REL_TYPE_METADATA => {
                if resolved != METADATA_PART {
                    return Err(Error::Unsupported(format!(
                        "{WORKBOOK_RELS_PART}: non-canonical sheetMetadata relationship"
                    )));
                }
                if metadata {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_RELS_PART}: duplicate sheetMetadata relationship"
                    )));
                }
                metadata = true;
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
        metadata,
        annotations,
        caches,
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
        let id = relationship_id(child, ROOT_RELS_PART)?;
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

fn reject_macro_content_type(content_type: &str) -> Result<()> {
    let lower = content_type.to_ascii_lowercase();
    if lower.contains("macroenabled") || lower.contains("vbaproject") {
        return Err(Error::Unsupported(
            "macro-enabled workbook content types are not supported".to_owned(),
        ));
    }
    Ok(())
}

/// Require a plain XLSX workbook and report whether sheet metadata is declared.
fn validate_content_types(xml: &str) -> Result<bool> {
    let document = parse_xml(xml, CONTENT_TYPES_PART)?;
    let root = document.root_element();
    if root.tag_name().name() != "Types" || root.tag_name().namespace() != Some(CONTENT_TYPES_NS) {
        return Err(Error::Invalid(format!(
            "{CONTENT_TYPES_PART}: root must be a content-types Types element"
        )));
    }
    let mut workbook_type: Option<String> = None;
    let mut metadata = false;
    let mut overrides = BTreeSet::new();
    let mut defaults = BTreeSet::new();
    for child in element_children(root) {
        if child.tag_name().namespace() != Some(CONTENT_TYPES_NS) {
            return Err(Error::Unsupported(format!(
                "{CONTENT_TYPES_PART}: element <{}> is in an unsupported namespace",
                child.tag_name().name()
            )));
        }
        match child.tag_name().name() {
            "Override" => {
                let part_name = attr_value(child, "PartName")
                    .filter(|name| !name.trim().is_empty())
                    .ok_or_else(|| {
                        Error::Invalid(format!("{CONTENT_TYPES_PART}: Override without PartName"))
                    })?;
                let content_type = attr_value(child, "ContentType").ok_or_else(|| {
                    Error::Invalid(format!(
                        "{CONTENT_TYPES_PART}: Override without ContentType"
                    ))
                })?;
                reject_macro_content_type(content_type)?;
                if part_name == "/xl/workbook.xml" {
                    if workbook_type.is_some() {
                        return Err(Error::Invalid(format!(
                            "{CONTENT_TYPES_PART}: duplicate workbook Override"
                        )));
                    }
                    workbook_type = Some(content_type.to_owned());
                } else if part_name == "/xl/metadata.xml" {
                    if metadata || content_type != CONTENT_TYPE_METADATA {
                        return Err(Error::Unsupported(format!(
                            "{CONTENT_TYPES_PART}: duplicate or unsupported sheetMetadata Override"
                        )));
                    }
                    metadata = true;
                }
                if !overrides.insert(part_name.to_ascii_lowercase()) {
                    return Err(Error::Invalid(format!(
                        "{CONTENT_TYPES_PART}: duplicate Override for {part_name:?}"
                    )));
                }
            }
            "Default" => {
                let content_type = attr_value(child, "ContentType").ok_or_else(|| {
                    Error::Invalid(format!("{CONTENT_TYPES_PART}: Default without ContentType"))
                })?;
                reject_macro_content_type(content_type)?;
                let extension = attr_value(child, "Extension")
                    .filter(|ext| !ext.trim().is_empty())
                    .ok_or_else(|| {
                        Error::Invalid(format!("{CONTENT_TYPES_PART}: Default without Extension"))
                    })?;
                if !defaults.insert(extension.to_ascii_lowercase()) {
                    return Err(Error::Invalid(format!(
                        "{CONTENT_TYPES_PART}: duplicate Default for {extension:?}"
                    )));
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
        Some(CONTENT_TYPE_WORKBOOK) => Ok(metadata),
        Some(other) => Err(Error::Unsupported(format!(
            "workbook content type {other:?} is not a plain XLSX workbook"
        ))),
        None => Err(Error::Invalid(format!(
            "{CONTENT_TYPES_PART}: missing /xl/workbook.xml Override"
        ))),
    }
}

fn unsupported_metadata() -> Error {
    Error::Unsupported(format!(
        "{METADATA_PART}: expected dynamic array metadata only"
    ))
}

/// Match the entire child sequence. Unknown metadata cannot be discarded on save.
fn metadata_children<'a, 'input, const N: usize>(
    parent: Node<'a, 'input>,
    names: [&str; N],
) -> Result<[Node<'a, 'input>; N]> {
    let mut children = parent.children().filter(Node::is_element);
    let mut matched = [parent; N];
    for (slot, name) in matched.iter_mut().zip(names) {
        let child = children.next().ok_or_else(unsupported_metadata)?;
        let ns = if name == "dynamicArrayProperties" {
            DYNAMIC_ARRAY_NS
        } else {
            MAIN_NS
        };
        if !child.has_tag_name((ns, name)) {
            return Err(unsupported_metadata());
        }
        *slot = child;
    }
    if children.next().is_some() {
        return Err(unsupported_metadata());
    }
    Ok(matched)
}

/// Excel's cm=1 selects the first cell block. Its t=1 selects XLDAPR and
/// v=0 selects the first future block. Normalize this specific mapping to the
/// engine's array anchors. The writer emits the array ref without the cm index.
fn validate_dynamic_metadata(xml: &str) -> Result<()> {
    let document = parse_xml(xml, METADATA_PART)?;
    let root = document.root_element();
    if !root.has_tag_name((MAIN_NS, "metadata"))
        || root.descendants().any(|node| {
            (node.is_text() && !node.text().unwrap_or_default().trim().is_empty())
                || (node.is_element() && node.attributes().any(|a| a.namespace().is_some()))
        })
    {
        return Err(unsupported_metadata());
    }
    check_no_attrs(root, METADATA_PART)?;
    let [types, future, cells] =
        metadata_children(root, ["metadataTypes", "futureMetadata", "cellMetadata"])?;
    for container in [types, future, cells] {
        if container.attribute("count") != Some("1") {
            return Err(unsupported_metadata());
        }
    }
    if types.attributes().len() != 1
        || cells.attributes().len() != 1
        || future.attributes().len() != 2
        || future.attribute("name") != Some("XLDAPR")
    {
        return Err(unsupported_metadata());
    }
    let [kind] = metadata_children(types, ["metadataType"])?;
    metadata_children(kind, [])?;
    if kind.attribute("name") != Some("XLDAPR")
        || kind.attribute("cellMeta").and_then(parse_bool_attr) != Some(true)
    {
        return Err(unsupported_metadata());
    }
    for attr in kind.attributes() {
        match attr.name() {
            "name" | "cellMeta" => {}
            "minSupportedVersion" if attr.value() == "120000" => {}
            "copy" | "pasteAll" | "pasteValues" | "merge" | "splitFirst" | "rowColShift"
            | "clearFormats" | "clearComments" | "assign" | "coerce"
                if parse_bool_attr(attr.value()) == Some(true) => {}
            _ => return Err(unsupported_metadata()),
        }
    }

    let [block] = metadata_children(future, ["bk"])?;
    let [list] = metadata_children(block, ["extLst"])?;
    let [ext] = metadata_children(list, ["ext"])?;
    let [properties] = metadata_children(ext, ["dynamicArrayProperties"])?;
    metadata_children(properties, [])?;
    let [cell] = metadata_children(cells, ["bk"])?;
    let [record] = metadata_children(cell, ["rc"])?;
    metadata_children(record, [])?;
    for node in [block, list, cell] {
        check_no_attrs(node, METADATA_PART)?;
    }
    if ext.attributes().len() != 1
        || !ext
            .attribute("uri")
            .is_some_and(|uri| uri.eq_ignore_ascii_case(DYNAMIC_ARRAY_EXT))
        || unexpected_unqualified_attr(properties, &["fDynamic", "fCollapsed"]).is_some()
        || properties.attribute("fDynamic").and_then(parse_bool_attr) != Some(true)
        || parse_bool_attr(properties.attribute("fCollapsed").unwrap_or("0")) != Some(false)
        || record.attributes().len() != 2
        || record.attribute("t") != Some("1")
        || record.attribute("v") != Some("0")
    {
        return Err(unsupported_metadata());
    }
    Ok(())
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

/// Decode only tokens in the XML text. In particular, the underscore from
/// _x005F_x0041_ must not start a second escape in the decoded value.
fn decode_cell_text(text: String) -> Result<String> {
    // Even a fully escaped value uses at most seven bytes per UTF-16 unit.
    // Bound the temporary buffer before expanding a large XML leaf.
    if text.len() > 7 * MAX_TEXT_UNITS {
        return Err(Error::Unsupported(format!(
            "cell text exceeds {MAX_TEXT_UNITS} UTF-16 code units"
        )));
    }
    let mut units = Vec::new();
    let mut start = 0;
    for (index, _) in text.match_indices('_') {
        if index < start {
            continue;
        }
        let Some([b'_', b'x' | b'X', digits @ .., b'_']) = text.as_bytes().get(index..index + 7)
        else {
            continue;
        };
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            continue;
        }
        let unit = u16::from_str_radix(&text[index + 2..index + 6], 16)
            .map_err(|_| Error::Invalid("invalid SpreadsheetML escape".into()))?;
        units.extend(text[start..index].encode_utf16());
        units.push(unit);
        start = index + 7;
    }
    let decoded = if start == 0 {
        text
    } else {
        units.extend(text[start..].encode_utf16());
        String::from_utf16(&units)
            .map_err(|_| Error::Invalid("unpaired surrogate in cell text".into()))?
    };
    validate_text(&decoded)?;
    Ok(decoded)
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
    decode_cell_text(leaf_text(node, context)?)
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
    for child in node.children().filter(Node::is_element) {
        crate::grid::merge_cell_range(child, context)?;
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

struct ParsedSheet {
    note_drawing: bool,
    rows: BTreeMap<u32, Row>,
    layout: SheetLayout,
    array_anchors: ArrayAnchorMap,
    data_validations: Vec<DataValidationRule>,
    conditional_formats: Vec<ConditionalFormatRule>,
    table_part_rel_ids: Vec<String>,
    drawing_id: Option<String>,
}

fn parse_sheet_rels(
    xml: &str,
    part: &str,
    sheet_id: u32,
    annotations: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, String>> {
    let document = parse_xml(xml, part)?;
    let root = document.root_element();
    if root.tag_name().name() != "Relationships" || root.tag_name().namespace() != Some(REL_NS) {
        return Err(Error::Invalid(format!(
            "{part}: root must be a package Relationships element"
        )));
    }
    let mut tables = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_targets = BTreeSet::new();
    for child in element_children(root) {
        if child.tag_name().namespace() != Some(REL_NS) || child.tag_name().name() != "Relationship"
        {
            return Err(Error::Unsupported(format!(
                "{part}: unexpected relationship child <{}>",
                child.tag_name().name()
            )));
        }
        let id = relationship_id(child, part)?.to_owned();
        if !seen_ids.insert(id.clone()) {
            return Err(Error::Invalid(format!(
                "{part}: duplicate relationship id {id:?}"
            )));
        }
        let rel_type = attr_value(child, "Type")
            .ok_or_else(|| Error::Invalid(format!("{part}: Relationship without Type")))?;
        let target = attr_value(child, "Target")
            .ok_or_else(|| Error::Invalid(format!("{part}: Relationship without Target")))?;
        if let Some(mode) = attr_value(child, "TargetMode") {
            if mode != "Internal" {
                return Err(Error::Unsupported(format!(
                    "{part}: external worksheet relationship {id:?} is not supported"
                )));
            }
        }
        let resolved = resolve_target("xl/worksheets", target)?;
        if annotations::is_annotation(sheet_id, &id, rel_type, &resolved) {
            annotations.insert(resolved);
            continue;
        }
        if !matches!(
            rel_type,
            REL_TYPE_TABLE | pivots::TABLE_REL | charts::DRAWING_REL
        ) {
            return Err(Error::Unsupported(format!(
                "{part}: worksheet relationship type {rel_type:?} is outside the supported profile"
            )));
        }
        if (rel_type == REL_TYPE_TABLE && !is_table_part(&resolved))
            || (rel_type == charts::DRAWING_REL && !charts::drawing_path(&resolved))
            || (rel_type == pivots::TABLE_REL && !pivots::table_path(&resolved))
        {
            return Err(Error::Unsupported(format!(
                "{part}: non-canonical table part {resolved:?} is not supported"
            )));
        }
        if !seen_targets.insert(resolved.clone()) {
            return Err(Error::Invalid(format!(
                "{part}: table part {resolved:?} is referenced twice"
            )));
        }
        tables.insert(id, resolved);
    }
    Ok(tables)
}

struct ImportState {
    total_cells: usize,
    dynamic_metadata: bool,
    expansion_left: usize,
    sheet_index: usize,
    manual_spill: Option<SpillState>,
}

impl ImportState {
    fn retain_followers(
        &mut self,
        anchor: CellAddr,
        end: CellAddr,
        followers: Vec<(CellAddr, CellValue)>,
        limits: &Limits,
    ) -> Result<()> {
        let Some(spill) = &mut self.manual_spill else {
            return Ok(());
        };
        if followers.iter().all(|(_, value)| value.is_empty()) {
            return Ok(());
        }
        // The writer needs a complete rectangle. Bound it before allocating
        // and charge any missing cells in a sparse ref across all sheets.
        let rows = end.row() - anchor.row() + 1;
        let cols = end.column() - anchor.column() + 1;
        let area = (rows as usize)
            .checked_mul(cols as usize)
            .filter(|&n| n <= MAX_SPILL_CELLS)
            .ok_or_else(|| Error::LimitExceeded("array spill cells".into()))?;
        self.total_cells = area
            .checked_sub(1 + followers.len())
            .and_then(|missing| self.total_cells.checked_add(missing))
            .filter(|&n| n <= limits.max_cells)
            .ok_or_else(|| Error::LimitExceeded("workbook spill cells".into()))?;
        let range = SpillRange::new(self.sheet_index, anchor, rows, cols)
            .ok_or_else(|| Error::Invalid("invalid spill extent".into()))?;
        let mut values = vec![CellValue::Empty; area];
        for (addr, value) in followers {
            let offset = (addr.row() - anchor.row()) * cols + (addr.column() - anchor.column());
            values[offset as usize] = match value {
                CellValue::Date(date) => CellValue::Number(date.serial()),
                other => other,
            };
        }
        spill.record_range(range, values);
        Ok(())
    }
}

fn parse_sheet(
    part: &str,
    xml: &str,
    sheet_names: &[String],
    shared_strings: &[String],
    styles: &StyleTable,
    limits: &Limits,
    import: &mut ImportState,
) -> Result<ParsedSheet> {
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
        ..SheetLayout::default()
    };
    let mut sheet_data: Option<Node<'_, '_>> = None;
    let mut seen_layout: BTreeSet<&str> = BTreeSet::new();
    let mut data_validations: Vec<DataValidationRule> = Vec::new();
    let mut conditional_formats: Vec<ConditionalFormatRule> = Vec::new();
    let mut next_cf_id: u32 = 1;
    let mut total_cf_sqref: usize = 0;
    let mut table_part_rel_ids: Vec<String> = Vec::new();
    let mut drawing_id = None;
    for child in element_children(root) {
        require_main_element(child, part)?;
        let name = child.tag_name().name();
        if matches!(
            name,
            "dimension" | "dataValidations" | "conditionalFormatting"
        ) && has_relationship_attr_deep(child)
        {
            return Err(Error::Unsupported(format!(
                "{part}: unexpected relationship reference in <{name}>"
            )));
        }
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
                // Rows retain their raw attributes. Keep local prefix bindings
                // on this container so they cannot change sibling elements.
                for ns in child.namespaces() {
                    let Some(prefix) = ns.name() else { continue };
                    if root.lookup_namespace_uri(Some(prefix)) != Some(ns.uri()) {
                        layout
                            .sheet_data_namespaces
                            .push((format!("xmlns:{prefix}"), ns.uri().to_owned()));
                    }
                }
                sheet_data = Some(child);
            }
            "mergeCells" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                if has_relationship_attr_deep(child) {
                    return Err(Error::Unsupported(format!(
                        "{part}: <{name}> contains a relationship reference that would dangle"
                    )));
                }
                validate_merge_cells(child, styles, part)?;
                layout
                    .after_data
                    .push((name.to_owned(), raw_of(xml, child)));
            }
            "dataValidations" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                data_validations = parse_data_validations(child, part)?;
            }
            "conditionalFormatting" => {
                let mut parsed = parse_conditional_formatting(
                    child,
                    part,
                    &mut next_cf_id,
                    conditional_formats.len(),
                    &mut total_cf_sqref,
                )?;
                conditional_formats.append(&mut parsed);
            }
            "drawing" => {
                if drawing_id.is_some() || child.attributes().len() != 1 || child.has_children() {
                    return Err(Error::Unsupported("non-canonical worksheet drawing".into()));
                }
                drawing_id = Some(
                    rel_id(child)
                        .ok_or_else(|| Error::Invalid("missing drawing r:id".into()))?
                        .to_owned(),
                );
            }
            "tableParts" => {
                if !seen_layout.insert(name) {
                    return Err(Error::Invalid(format!("{part}: duplicate <{name}>")));
                }
                if has_relationship_attr(child) {
                    return Err(Error::Unsupported(format!(
                        "{part}: unexpected relationship reference on <tableParts>"
                    )));
                }
                for tp in element_children(child) {
                    require_main_element(tp, part)?;
                    if tp.tag_name().name() != "tablePart" {
                        return Err(Error::Unsupported(format!(
                            "{part}: unexpected tableParts child <{}>",
                            tp.tag_name().name()
                        )));
                    }
                    let rid = rel_id(tp)
                        .ok_or_else(|| Error::Invalid(format!("{part}: tablePart missing r:id")))?;
                    if tp.attributes().len() != 1 || tp.children().any(|node| node.is_element()) {
                        return Err(Error::Unsupported(format!(
                            "{part}: unsupported tablePart content"
                        )));
                    }
                    table_part_rel_ids.push(rid.to_owned());
                }
                crate::table::validate_table_count(child, table_part_rel_ids.len(), part)?;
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
            "legacyDrawing"
                if raw_of(xml, child) == annotations::DRAWING
                    && rel_id(child) == Some("sjNotesDrawing")
                    && seen_layout.insert(name) => {}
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
    if has_relationship_attr(root) || has_relationship_attr(sheet_data) {
        return Err(Error::Unsupported(format!(
            "{part}: unexpected relationship reference on worksheet or sheetData"
        )));
    }
    let (rows, array_anchors) = parse_sheet_data(
        sheet_data,
        xml,
        part,
        sheet_names,
        shared_strings,
        styles,
        limits,
        import,
    )?;
    Ok(ParsedSheet {
        note_drawing: seen_layout.contains("legacyDrawing"),
        rows,
        layout,
        array_anchors,
        data_validations,
        conditional_formats,
        table_part_rel_ids,
        drawing_id,
    })
}

struct SharedFormula {
    anchor: CellAddr,
    end: CellAddr,
    formula: String,
}

struct SheetFormulas<'a> {
    sheet_names: &'a [String],
    shared: BTreeMap<u32, SharedFormula>,
    dynamic_metadata: bool,
    expansion_left: usize,
}

fn check_formula_text(formula: &str, part: &str) -> Result<()> {
    if formula.is_empty() {
        return Err(Error::Invalid(format!("{part}: empty formula cell")));
    }
    if formula.chars().nth(MAX_FORMULA_CHARS).is_some() {
        return Err(Error::Unsupported(format!(
            "{part}: formula exceeds {MAX_FORMULA_CHARS} characters"
        )));
    }
    Ok(())
}

impl SheetFormulas<'_> {
    /// Only explicit followers inherit the master. A ref alone never creates
    /// cells or overwrites other values in the rectangle.
    fn expand_shared(
        &mut self,
        node: Node<'_, '_>,
        addr: CellAddr,
        raw: &str,
        part: &str,
    ) -> Result<String> {
        let index = attr_value(node, "si")
            .ok_or_else(|| Error::Invalid(format!("{part}: shared formula without si")))?;
        let index = parse_u32_text(index, part)?;
        if let Some(reference) = attr_value(node, "ref") {
            let (anchor, end) = crate::table::parse_a1_range(reference, part)?;
            if anchor != addr || anchor == end {
                return Err(Error::Unsupported(format!(
                    "{part}: shared formula must start a multi-cell range at {addr}"
                )));
            }
            let formula = normalize_formula(raw);
            check_formula_text(formula, part)?;
            if self.shared.contains_key(&index) {
                return Err(Error::Invalid(format!(
                    "{part}: duplicate shared formula master {index}"
                )));
            }
            self.shared.insert(
                index,
                SharedFormula {
                    anchor,
                    end,
                    formula: formula.to_owned(),
                },
            );
            return Ok(formula.to_owned());
        }
        let master = self.shared.get(&index).ok_or_else(|| {
            Error::Invalid(format!("{part}: missing shared formula master {index}"))
        })?;
        if !raw.trim().is_empty()
            || !(master.anchor.row()..=master.end.row()).contains(&addr.row())
            || !(master.anchor.column()..=master.end.column()).contains(&addr.column())
        {
            return Err(Error::Invalid(format!(
                "{part}: invalid shared formula follower {index} at {addr}"
            )));
        }
        let formula = shift_formula_references(
            &master.formula,
            i64::from(addr.row()) - i64::from(master.anchor.row()),
            i64::from(addr.column()) - i64::from(master.anchor.column()),
        )?;
        check_formula_text(&formula, part)?;
        self.expansion_left = self
            .expansion_left
            .checked_sub(formula.len().max(master.formula.len()))
            .ok_or_else(|| Error::LimitExceeded(format!("{part}: shared formula expansion")))?;
        Ok(formula)
    }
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
    import: &mut ImportState,
) -> Result<(BTreeMap<u32, Row>, ArrayAnchorMap)> {
    check_no_unqualified_attrs(node, part)?;
    // Charge generated text against both the worksheet and workbook budgets.
    let expansion_budget = import
        .expansion_left
        .min(limits.max_part_bytes.saturating_sub(xml.len()));
    let mut formulas = SheetFormulas {
        sheet_names,
        shared: BTreeMap::new(),
        dynamic_metadata: import.dynamic_metadata,
        expansion_left: expansion_budget,
    };
    let mut rows: BTreeMap<u32, Row> = BTreeMap::new();
    let mut array_anchors: BTreeMap<CellAddr, Option<CellAddr>> = BTreeMap::new();
    let mut previous_row = 0u32;
    for row_node in element_children(node) {
        require_main_element(row_node, part)?;
        if row_node.tag_name().name() != "row" {
            return Err(Error::Unsupported(format!(
                "{part}: sheetData child <{}> is not supported",
                row_node.tag_name().name()
            )));
        }
        if has_relationship_attr(row_node) {
            return Err(Error::Unsupported(format!(
                "{part}: unexpected relationship reference on row"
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
            hidden: parse_bool_attr(row_node.attribute("hidden").unwrap_or("0"))
                .ok_or_else(|| Error::Invalid("invalid row visibility".into()))?,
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
            import.total_cells = import
                .total_cells
                .checked_add(1)
                .ok_or_else(|| Error::LimitExceeded(format!("{MAX_CELLS_ERROR} overflow")))?;
            if import.total_cells > limits.max_cells {
                return Err(Error::LimitExceeded(format!(
                    "workbook exceeds {} explicit cells",
                    limits.max_cells
                )));
            }
            let (column, cell, array_ref_end) = parse_cell(
                cell_node,
                row_index,
                &mut previous_column,
                part,
                &mut formulas,
                shared_strings,
                styles,
            )?;
            if let Some(end_opt) = array_ref_end {
                if let Ok(addr) = CellAddr::new(row_index, column) {
                    array_anchors.insert(addr, end_opt);
                }
            }
            if row.cells.insert(column, cell).is_some() {
                return Err(Error::Invalid(format!(
                    "{part}: duplicate cell in row {row_index}, column {column}"
                )));
            }
        }
        rows.insert(row_index, row);
    }
    import.expansion_left -= expansion_budget - formulas.expansion_left;
    // Reject overlapping imported `t="array" ref="..."` ranges fail-closed so
    // follower-cache clearing cannot silently drop authored values or conflict.
    let imported_rects: Vec<(CellAddr, CellAddr)> = array_anchors
        .iter()
        .filter_map(|(anchor, end_opt)| end_opt.map(|end| (*anchor, end)))
        .collect();
    let mut inspection_work: usize = 0;
    for i in 0..imported_rects.len() {
        let (a_start, a_end) = imported_rects[i];
        for &(b_start, b_end) in &imported_rects[i + 1..] {
            inspection_work = inspection_work.saturating_add(1);
            if inspection_work > limits.max_cells {
                return Err(Error::LimitExceeded(format!(
                    "{part}: array formula range validation exceeded {} work units",
                    limits.max_cells
                )));
            }
            if b_start.row() > a_end.row() {
                break;
            }
            let overlaps = a_start.row() <= b_end.row()
                && a_end.row() >= b_start.row()
                && a_start.column() <= b_end.column()
                && a_end.column() >= b_start.column();
            if overlaps {
                return Err(Error::Unsupported(format!(
                    "{part}: overlapping array formula ranges {}:{} and {}:{} are not supported",
                    a_start.to_a1(),
                    a_end.to_a1(),
                    b_start.to_a1(),
                    b_end.to_a1()
                )));
            }
        }
    }
    // Follower cells inside an imported `t="array" ref="..."` range that carry
    // no formula of their own are Excel's cached display outputs for the array
    // formula, not user-authored blockers. Clear their literal values so
    // recalculating reproduces the live spill instead of a false `#SPILL!`.
    for (anchor, end_opt) in &array_anchors {
        let Some(end) = end_opt else {
            continue;
        };
        if *end == *anchor {
            continue;
        }
        let mut followers = Vec::new();
        let mut keep_display = import.manual_spill.is_some();
        let mut empty_rows = Vec::new();
        for (&row_index, row) in rows.range_mut(anchor.row()..=end.row()) {
            inspection_work = inspection_work.saturating_add(1);
            if inspection_work > limits.max_cells {
                return Err(Error::LimitExceeded(format!(
                    "{part}: array formula follower cleanup exceeded {} work units",
                    limits.max_cells
                )));
            }
            let mut to_remove = Vec::new();
            for (&column, cell) in row.cells.range_mut(anchor.column()..=end.column()) {
                inspection_work = inspection_work.saturating_add(1);
                if inspection_work > limits.max_cells {
                    return Err(Error::LimitExceeded(format!(
                        "{part}: array formula follower cleanup exceeded {} work units",
                        limits.max_cells
                    )));
                }
                if row_index == anchor.row() && column == anchor.column() {
                    // Directly blocked calls cannot supply a successful display.
                    if let Some(formula) = &cell.formula {
                        keep_display = keep_display
                            && crate::eval::guard_imported_cache(formula, CellValue::Empty)
                                .is_empty();
                    }
                    continue;
                }
                if cell.formula.is_some() {
                    keep_display = false;
                    continue;
                }
                let value = std::mem::replace(&mut cell.value, CellValue::Empty);
                if keep_display {
                    followers.push((CellAddr::new(row_index, column)?, value));
                }
                if cell.style.is_none() {
                    to_remove.push(column);
                }
            }
            for column in to_remove {
                row.cells.remove(&column);
            }
            if row.cells.is_empty() && row.open == "<row>" {
                empty_rows.push(row_index);
            }
        }
        for row_index in empty_rows {
            rows.remove(&row_index);
        }
        if keep_display {
            import.retain_followers(*anchor, *end, followers, limits)?;
        }
    }
    Ok((rows, array_anchors))
}

fn parse_cell(
    cell_node: Node<'_, '_>,
    row_index: u32,
    previous_column: &mut u32,
    part: &str,
    formulas: &mut SheetFormulas<'_>,
    shared_strings: &[String],
    styles: &StyleTable,
) -> Result<(u32, Cell, Option<Option<CellAddr>>)> {
    if let Some(name) = unexpected_unqualified_attr(cell_node, &["r", "s", "t", "cm"]) {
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

    if let Some(index) = attr_value(cell_node, "cm") {
        if !formulas.dynamic_metadata
            || index != "1"
            || !formula_node.is_some_and(|f| {
                attr_value(f, "t") == Some("array") && attr_value(f, "ref").is_some()
            })
        {
            return Err(Error::Unsupported(format!(
                "{part}: cell metadata must reference a dynamic array anchor"
            )));
        }
    }
    if let Some(formula_node) = formula_node {
        if inline_node.is_some() {
            return Err(Error::Unsupported(format!(
                "{part}: formula cells with inline strings are not supported"
            )));
        }
        let kind = attr_value(formula_node, "t");
        let allowed: &[&str] = if kind == Some("shared") {
            &["t", "ref", "si"]
        } else {
            &["t", "ref"]
        };
        if let Some(name) = unexpected_unqualified_attr(formula_node, allowed) {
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
        let array_ref_attr = attr_value(formula_node, "ref");
        let array_anchor_info: Option<Option<CellAddr>> = match kind {
            Some("shared") => None,
            None | Some("normal") => {
                if array_ref_attr.is_some() {
                    return Err(Error::Unsupported(format!(
                        "{part}: normal formulas cannot have a ref"
                    )));
                }
                None
            }
            Some("array") => {
                let anchor_addr = CellAddr::new(row_index, column)?;
                let end_opt = match array_ref_attr {
                    None => None,
                    Some(reference) => {
                        let (start_text, end_text) = match reference.split_once(':') {
                            Some((s, e)) => (s, e),
                            None => (reference, reference),
                        };
                        let start = CellAddr::from_a1(start_text).map_err(|_| {
                            Error::Invalid(format!(
                                "{part}: invalid array formula ref {reference:?}"
                            ))
                        })?;
                        let end = CellAddr::from_a1(end_text).map_err(|_| {
                            Error::Invalid(format!(
                                "{part}: invalid array formula ref {reference:?}"
                            ))
                        })?;
                        if start.row() > end.row() || start.column() > end.column() {
                            return Err(Error::Invalid(format!(
                                "{part}: array formula ref {reference:?} is reversed"
                            )));
                        }
                        if start != anchor_addr {
                            return Err(Error::Unsupported(format!(
                                "{part}: array formula ref {reference:?} does not start at anchor {}",
                                anchor_addr.to_a1()
                            )));
                        }
                        Some(end)
                    }
                };
                Some(end_opt)
            }
            Some(other) => {
                return Err(Error::Unsupported(format!(
                    "{part}: formula type {other:?} is not supported"
                )));
            }
        };
        match cell_type {
            None | Some("n") | Some("str") | Some("b") | Some("e") => {}
            Some(other) => {
                return Err(Error::Unsupported(format!(
                    "{part}: formula cell type {other:?} is not supported"
                )));
            }
        }
        let raw_formula = leaf_text(formula_node, part)?;
        let formula = if kind == Some("shared") {
            formulas.expand_shared(
                formula_node,
                CellAddr::new(row_index, column)?,
                &raw_formula,
                part,
            )?
        } else {
            let formula = normalize_formula(&raw_formula);
            check_formula_text(formula, part)?;
            formula.to_owned()
        };
        for reference in scan_sheet_references(&formula)? {
            if !formulas
                .sheet_names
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
            Some(value_node) => parse_formula_cache(value_node, cell_type, part)?
                .map(|value| crate::eval::guard_imported_cache(&formula, value)),
            None => None,
        };
        return Ok((
            column,
            Cell {
                value: CellValue::Empty,
                formula: Some(formula),
                cached,
                style,
            },
            array_anchor_info,
        ));
    }

    if let Some(inline_node) = inline_node {
        if value_node.is_some() {
            return Err(Error::Invalid(format!(
                "{part}: cell has both <v> and <is> elements"
            )));
        }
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
            None,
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
                formulas.expansion_left = formulas
                    .expansion_left
                    .checked_sub(string.len())
                    .ok_or_else(|| {
                        Error::LimitExceeded(format!("{part}: shared string expansion"))
                    })?;
                CellValue::Text(string.clone())
            }
            Some("str") => CellValue::Text(decode_cell_text(text)?),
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
            None,
        ));
    }

    if let Some(kind) = cell_type {
        if !matches!(kind, "n" | "s" | "str" | "inlineStr" | "b" | "e") {
            return Err(Error::Unsupported(format!(
                "{part}: blank cell type t={kind:?} is outside the supported profile"
            )));
        }
    }
    Ok((
        column,
        Cell {
            value: CellValue::Empty,
            formula: None,
            cached: None,
            style,
        },
        None,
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
        Some("str") => Ok(Some(CellValue::Text(decode_cell_text(text)?))),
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

/// Decode calculation settings before exposing the workbook for editing.
fn calculation_settings(
    meta: &WorkbookMeta,
) -> Result<(
    Option<crate::CalcMode>,
    Option<crate::IterationSettings>,
    bool,
)> {
    let mut mode = None;
    let mut iteration = None;
    let mut full = false;
    for (name, value) in meta.calc_pr.iter().flatten() {
        let invalid = || Error::Invalid(format!("invalid calcPr {name}"));
        match name.as_str() {
            "calcMode" => {
                mode = Some(match value.as_str() {
                    "auto" => crate::CalcMode::Automatic,
                    "manual" => crate::CalcMode::Manual,
                    "autoNoTable" => crate::CalcMode::AutomaticExceptTables,
                    _ => return Err(invalid()),
                })
            }
            "fullCalcOnLoad" => full = parse_bool_attr(value).ok_or_else(invalid)?,
            "fullPrecision" => {
                // Rounding cached values here would still feed unrounded results
                // to dependent formulas on the next recalculation.
                if !parse_bool_attr(value).ok_or_else(invalid)? {
                    return Err(Error::Unsupported(
                        "calcPr fullPrecision=false requires precision as displayed".into(),
                    ));
                }
            }
            "iterate" | "iterateCount" | "iterateDelta" => {
                let settings = iteration.get_or_insert_with(crate::IterationSettings::default);
                match name.as_str() {
                    "iterate" => settings.iterate = parse_bool_attr(value).ok_or_else(invalid)?,
                    "iterateCount" => {
                        settings.max_iterations = value.trim().parse().map_err(|_| invalid())?
                    }
                    _ => settings.max_change = value.trim().parse().map_err(|_| invalid())?,
                }
                settings.validate()?;
            }
            _ => {}
        }
    }
    Ok((mode, iteration, full))
}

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
    if has_relationship_attr(root) {
        return Err(Error::Unsupported(format!(
            "{WORKBOOK_PART}: unexpected relationship reference on <workbook>"
        )));
    }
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
        let unexpected_relationship = match name {
            "fileVersion" | "workbookPr" | "definedNames" | "calcPr" => {
                has_relationship_attr_deep(child)
            }
            "bookViews" | "sheets" => has_relationship_attr(child),
            _ => false,
        };
        if unexpected_relationship {
            return Err(Error::Unsupported(format!(
                "{WORKBOOK_PART}: unexpected relationship reference in <{name}>"
            )));
        }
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
                    if attribute.name() == "date1904" {
                        if attribute.namespace().is_some() {
                            return Err(Error::Unsupported(format!(
                                "{WORKBOOK_PART}: date1904 must be unqualified"
                            )));
                        }
                        match parse_bool_attr(attribute.value()) {
                            Some(enabled) => meta.date_1904 = enabled,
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
                let sheet_count = child.children().filter(Node::is_element).count();
                if sheet_count > limits.max_sheets {
                    return Err(Error::LimitExceeded(format!(
                        "workbook has {sheet_count} sheets; limit is {}",
                        limits.max_sheets
                    )));
                }
                let mut raw_sheets: Vec<RawSheet> = Vec::new();
                let mut seen_names = BTreeSet::new();
                let mut seen_ids: BTreeSet<u32> = BTreeSet::new();
                let mut seen_parts: BTreeSet<String> = BTreeSet::new();
                for sheet_node in child.children().filter(Node::is_element) {
                    require_main_element(sheet_node, WORKBOOK_PART)?;
                    if sheet_node.tag_name().name() != "sheet" {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: <sheets> child <{}> is not supported",
                            sheet_node.tag_name().name()
                        )));
                    }
                    if sheet_node.children().any(|node| node.is_element()) {
                        return Err(Error::Unsupported(format!(
                            "{WORKBOOK_PART}: <sheet> child elements are not supported"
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
                    if !seen_names.insert(sheet_name.to_lowercase()) {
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
                    if let Some(raw_scope) = attr_value(entry, "localSheetId") {
                        raw_scope.trim().parse::<usize>().map_err(|_| {
                            Error::Invalid(format!(
                                "{WORKBOOK_PART}: invalid definedName localSheetId {raw_scope:?}"
                            ))
                        })?;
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
                if child.range().len() > crate::calc_mode::MAX_CALC_PR_BYTES {
                    return Err(Error::LimitExceeded("calcPr exceeds XML byte limit".into()));
                }
                let mut attrs = Vec::new();
                let mut prefixes = BTreeSet::new();
                let mut namespace_bytes = 0usize;
                for attribute in child.attributes() {
                    let name = &xml[attribute.range_qname()];
                    if let (Some(uri), Some((prefix, _))) =
                        (attribute.namespace(), name.split_once(':'))
                    {
                        if prefix != "xml" && prefixes.insert(prefix) {
                            namespace_bytes = namespace_bytes.saturating_add(uri.len());
                            if namespace_bytes > crate::calc_mode::MAX_CALC_PR_BYTES {
                                return Err(Error::LimitExceeded(
                                    "calcPr namespace byte limit".into(),
                                ));
                            }
                            attrs.push((format!("xmlns:{prefix}"), uri.to_owned()));
                        }
                    }
                    attrs.push((name.to_owned(), attribute.value().to_owned()));
                }
                meta.calc_pr = Some(attrs);
            }
            "pivotCaches" => {} // Resolved with the package relationships below.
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
    read_checked(bytes, limits).map_err(|feature| match feature {
        Feature::Package(error) => error,
        other => Error::Unsupported(format!("read-only model source: {other:?}")),
    })
}

pub(crate) fn read_checked(
    bytes: &[u8],
    limits: &Limits,
) -> std::result::Result<Workbook, Feature> {
    let archive = open_archive(bytes, limits).map_err(Feature::Package)?;
    // Refuse model streams before decompressing them or considering any cached cells.
    for name in archive.file_names() {
        let part = name.map_err(|e| {
            Feature::Package(Error::Invalid(format!("invalid ZIP entry name: {e}")))
        })?;
        let lower = part.trim_start_matches('/').to_ascii_lowercase();
        if lower.starts_with("xl/model/") && !lower.ends_with('/') {
            return Err(Feature::BinaryModel {
                part: part.into_owned(),
            });
        }
        if lower.starts_with("customxml/") && !lower.ends_with('/') {
            return Err(Feature::CustomXml {
                part: part.into_owned(),
            });
        }
    }
    read_archive(archive, limits).map_err(Feature::Package)
}

fn open_archive<'a>(bytes: &'a [u8], limits: &Limits) -> Result<ZipArchive<Cursor<&'a [u8]>>> {
    if bytes.len() > limits.max_package_bytes {
        return Err(Error::LimitExceeded(format!(
            "package is {} bytes; limit is {}",
            bytes.len(),
            limits.max_package_bytes
        )));
    }
    let archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| Error::Invalid(format!("not a readable XLSX/ZIP package: {error}")))?;
    let entry_count = archive.len();
    if entry_count > limits.max_entries {
        return Err(Error::LimitExceeded(format!(
            "package has {entry_count} ZIP entries; limit is {}",
            limits.max_entries
        )));
    }
    Ok(archive)
}

fn read_archive(mut archive: ZipArchive<Cursor<&[u8]>>, limits: &Limits) -> Result<Workbook> {
    let entry_count = archive.len();
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: usize = 0;
    let mut chart_bytes = 0;
    for index in 0..entry_count {
        let file = archive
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
        let chart_part = name.starts_with("xl/charts/") || name.starts_with("xl/drawings/");
        if chart_part {
            let chart_limit = remaining
                .min(crate::charts::MAX_XML_BYTES)
                .min(crate::charts::MAX_BOOK_XML.saturating_sub(chart_bytes));
            if declared > chart_limit as u64 {
                return Err(Error::LimitExceeded(
                    "chart XML exceeds remaining budget".into(),
                ));
            }
        } else if declared > remaining as u64 {
            return Err(Error::LimitExceeded(format!(
                "uncompressed parts exceed {} bytes",
                limits.max_uncompressed_bytes
            )));
        }
        // Directory entries must be empty. Still probe a declared zero and
        // verify its CRC, just as for any other entry.
        if name.ends_with('/') && declared != 0 {
            return Err(Error::Invalid(format!(
                "ZIP directory {name:?} contains data"
            )));
        }
        // The declaration now fits every applicable budget. Probe one byte
        // past it so an understated size cannot consume the remaining budget.
        let mut data = Vec::new();
        let read_result = file.take(declared.saturating_add(1)).read_to_end(&mut data);
        let actual = data.len();
        let exceeded = read_result.as_ref().is_err_and(|error| {
            error.kind() == std::io::ErrorKind::InvalidData
                && error
                    .to_string()
                    .contains("larger than its declared uncompressed size")
        });
        if exceeded || actual as u64 > declared {
            return Err(Error::LimitExceeded(format!(
                "part {name:?} decompresses beyond its declared uncompressed size"
            )));
        }
        read_result.map_err(|error| {
            Error::Invalid(format!(
                "cannot decompress/verify ZIP entry {name:?}: {error}"
            ))
        })?;
        if (actual as u64) < declared {
            return Err(Error::Invalid(format!(
                "part {name:?} is shorter than its declared uncompressed size"
            )));
        }
        total_uncompressed = total_uncompressed
            .checked_add(actual)
            .ok_or_else(|| Error::LimitExceeded("uncompressed size overflow".to_owned()))?;
        if total_uncompressed > limits.max_uncompressed_bytes {
            return Err(Error::LimitExceeded(format!(
                "uncompressed parts exceed {} bytes",
                limits.max_uncompressed_bytes
            )));
        }
        if chart_part {
            chart_bytes += actual;
        }
        entries.insert(name, data);
    }
    entries.retain(|name, _| !name.ends_with('/'));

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

    let metadata = validate_content_types(read_part_utf8(&entries, CONTENT_TYPES_PART)?)?;
    let root_rels = parse_root_rels(read_part_utf8(&entries, ROOT_RELS_PART)?)?;
    let mut workbook_rels = parse_workbook_rels(read_part_utf8(&entries, WORKBOOK_RELS_PART)?)?;
    if workbook_rels.metadata != metadata {
        return Err(Error::Invalid(
            "sheetMetadata relationship and content type do not match".into(),
        ));
    }
    let (mut meta, raw_sheets, active) = parse_workbook_xml(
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
    let mut sheet_table_rels: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut reports = Vec::new();
    let mut drawings = BTreeMap::new();
    let mut seen_table_parts: BTreeSet<String> = BTreeSet::new();
    for sheet in &raw_sheets {
        expected.insert(sheet.part.clone());
        if let Some(rels_path) = sheet_rels_part(&sheet.part) {
            if entries.contains_key(&rels_path) {
                let rels_xml = read_part_utf8(&entries, &rels_path)?;
                let mut table_rels = parse_sheet_rels(
                    rels_xml,
                    &rels_path,
                    sheet.sheet_id,
                    &mut workbook_rels.annotations,
                )?;
                table_rels.retain(|id, path| {
                    if charts::drawing_path(path) {
                        drawings
                            .entry(sheet.name.clone())
                            .or_insert_with(Vec::new)
                            .push((id.clone(), path.clone()));
                        false
                    } else if pivots::table_path(path) {
                        reports.push((sheet.name.clone(), path.clone()));
                        false
                    } else {
                        true
                    }
                });
                expected.insert(rels_path);
                for table_path in table_rels.values() {
                    if !seen_table_parts.insert(table_path.clone()) {
                        return Err(Error::Invalid(format!(
                            "table part {table_path:?} is referenced by more than one worksheet"
                        )));
                    }
                    expected.insert(table_path.clone());
                }
                sheet_table_rels.insert(sheet.part.clone(), table_rels);
            }
        }
    }
    expected.extend(workbook_rels.annotations.iter().cloned());
    meta.pivots = pivots::read(
        &entries,
        &mut expected,
        &workbook_rels.caches,
        reports,
        meta.date_1904,
    )?;
    let chart_defs = charts::read(&entries, &mut expected, &drawings, &meta)?;
    if let Some((_, path)) = &workbook_rels.styles {
        expected.insert(path.clone());
    }
    if let Some((_, path)) = &workbook_rels.shared_strings {
        expected.insert(path.clone());
    }
    if metadata {
        expected.insert(METADATA_PART.to_owned());
        validate_dynamic_metadata(read_part_utf8(&entries, METADATA_PART)?)?;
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
    let mut array_anchors: BTreeMap<(usize, CellAddr), Option<CellAddr>> = BTreeMap::new();
    let mut tables: Vec<TableDef> = Vec::new();
    let mut data_validations: Vec<Vec<DataValidationRule>> = Vec::new();
    let mut conditional_formats: Vec<Vec<ConditionalFormatRule>> = Vec::new();
    let (mode, iteration, full_calc_on_load) = calculation_settings(&meta)?;
    let mut import = ImportState {
        total_cells: 0,
        dynamic_metadata: metadata,
        sheet_index: 0,
        manual_spill: (mode == Some(crate::CalcMode::Manual)).then(SpillState::default),
        expansion_left: limits
            .max_uncompressed_bytes
            .saturating_sub(total_uncompressed),
    };
    for (sheet_index, raw) in raw_sheets.into_iter().enumerate() {
        import.sheet_index = sheet_index;
        let xml = read_part_utf8(&entries, &raw.part)?;
        let mut parsed = parse_sheet(
            &raw.part,
            xml,
            &sheet_names,
            &shared_strings,
            &styles,
            limits,
            &mut import,
        )?;
        if parsed.drawing_id.as_ref()
            != drawings
                .get(&raw.name)
                .and_then(|v| v.first())
                .map(|(id, _)| id)
        {
            return Err(Error::Invalid("unmatched worksheet drawing".into()));
        }
        for row in parsed.rows.values_mut() {
            for cell in row.cells.values_mut() {
                if let CellValue::Date(date) = &mut cell.value {
                    *date = date.in_system(meta.date_1904);
                }
            }
        }
        if parsed.note_drawing != annotations::has_drawing(&workbook_rels.annotations, raw.sheet_id)
        {
            return Err(Error::Invalid("legacy note drawing link mismatch".into()));
        }
        for rule in &mut parsed.conditional_formats {
            if let Some(dxf_id) = rule.dxf_id {
                let style = styles.dxf(dxf_id).ok_or_else(|| {
                    Error::Invalid(format!("{}: cfRule has missing dxfId {dxf_id}", raw.part))
                })?;
                rule.style = style.clone();
            }
        }
        for (addr, end_opt) in parsed.array_anchors {
            array_anchors.insert((sheet_index, addr), end_opt);
        }
        let table_rels = sheet_table_rels.get(&raw.part);
        let mut used_table_rids: BTreeSet<&str> = BTreeSet::new();
        for rid in &parsed.table_part_rel_ids {
            let rel_map = table_rels.ok_or_else(|| {
                Error::Invalid(format!(
                    "{}: tablePart {rid:?} has no worksheet relationships part",
                    raw.part
                ))
            })?;
            let table_path = rel_map.get(rid).ok_or_else(|| {
                Error::Invalid(format!(
                    "{}: tablePart references missing relationship {rid:?}",
                    raw.part
                ))
            })?;
            if !used_table_rids.insert(rid.as_str()) {
                return Err(Error::Invalid(format!(
                    "{}: duplicate tablePart relationship {rid:?}",
                    raw.part
                )));
            }
            if tables.len() >= crate::table::MAX_TABLES {
                return Err(Error::LimitExceeded(format!(
                    "workbook exceeds {} structured tables",
                    crate::table::MAX_TABLES
                )));
            }
            let table_xml = read_part_utf8(&entries, table_path)?;
            tables.push(parse_table_xml(table_xml, table_path, sheet_index, rid)?);
        }
        if let Some(rel_map) = table_rels {
            for rid in rel_map.keys() {
                if !used_table_rids.contains(rid.as_str()) {
                    return Err(Error::Unsupported(format!(
                        "{}: unreferenced table relationship {rid:?}",
                        raw.part
                    )));
                }
            }
        }
        data_validations.push(parsed.data_validations);
        conditional_formats.push(parsed.conditional_formats);
        sheets.push(Sheet {
            annotations: Default::default(),
            name: raw.name,
            sheet_id: raw.sheet_id,
            rel_id: raw.rel_id,
            part: raw.part,
            rows: parsed.rows,
            layout: parsed.layout,
        });
    }
    validate_tables(&tables, sheets.len())?;
    // Use the same parsed scope and Unicode key as public lookup and recalculation.
    if let Some(raw_names) = meta.defined_names.as_deref() {
        let mut seen_names = BTreeSet::new();
        for entry in crate::names::parse_defined_names(Some(raw_names))? {
            if !seen_names.insert((entry.local_sheet_id, entry.name.to_lowercase())) {
                return Err(Error::Invalid(format!(
                    "{WORKBOOK_PART}: duplicate definedName {:?} in the same scope",
                    entry.name
                )));
            }
            if let Some(scope) = entry.local_sheet_id {
                if scope >= sheets.len() {
                    return Err(Error::Invalid(format!(
                        "{WORKBOOK_PART}: definedName {:?} localSheetId {scope} is outside 0..{}",
                        entry.name,
                        sheets.len()
                    )));
                }
            }
        }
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
    let mut book = Workbook {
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
        calc: crate::recalc::CalcState {
            mode,
            iteration,
            array_anchors,
            // Keep has_calculated false. Manual displays are stale, and the
            // first calculation rebuilds the spill state from scratch.
            spill: import.manual_spill.unwrap_or_default(),
            ..Default::default()
        },
        tables,
        data_validations,
        conditional_formats,
        undo: crate::undo::UndoHistory::default(),
    };
    for table in &book.tables {
        for formula in table.formulas() {
            book.validate_formula(normalize_formula(formula))?;
        }
    }
    annotations::read(&mut book, &entries, &workbook_rels.annotations)?;
    crate::pivot::display::quarantine(&mut book)?;
    for def in chart_defs {
        book.add_chart(def)?;
    }
    Ok(book)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use crate::format::CellFormat;
    use crate::styles::StyleTable;

    use super::super::CONTENT_TYPE_WORKSHEET;

    fn rels(inner: &str) -> String {
        format!("<?xml version=\"1.0\"?><Relationships xmlns=\"{REL_NS}\">{inner}</Relationships>")
    }

    fn relationship(id: &str, rel_type: &str, target: &str) -> String {
        format!("<Relationship Id=\"{id}\" Type=\"{rel_type}\" Target=\"{target}\"/>")
    }

    fn content_types(inner: &str) -> String {
        format!("<?xml version=\"1.0\"?><Types xmlns=\"{CONTENT_TYPES_NS}\">{inner}</Types>")
    }

    fn main_xml(inner: &str) -> String {
        format!("<root xmlns=\"{MAIN_NS}\">{inner}</root>")
    }

    fn workbook_xml(body: &str) -> String {
        format!("<workbook xmlns=\"{MAIN_NS}\" xmlns:r=\"{OFFICE_REL_NS}\">{body}</workbook>")
    }

    fn worksheet_xml(body: &str) -> String {
        format!("<worksheet xmlns=\"{MAIN_NS}\">{body}</worksheet>")
    }

    fn worksheet_rows(rows: &str) -> String {
        worksheet_xml(&format!("<sheetData>{rows}</sheetData>"))
    }

    fn minimal_entries() -> BTreeMap<String, Vec<u8>> {
        let mut entries = BTreeMap::new();
        let content_types = content_types(&format!(
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>\
             <Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"{CONTENT_TYPE_WORKSHEET}\"/>"
        ));
        let root_rels = rels(&relationship(
            "rId1",
            REL_TYPE_OFFICE_DOCUMENT,
            "xl/workbook.xml",
        ));
        let workbook =
            workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>");
        let workbook_rels = rels(&relationship(
            "rId1",
            REL_TYPE_WORKSHEET,
            "worksheets/sheet1.xml",
        ));
        let sheet = worksheet_xml(
            "<sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>Hello</t></is></c></row></sheetData>",
        );
        entries.insert(CONTENT_TYPES_PART.to_owned(), content_types.into_bytes());
        entries.insert(ROOT_RELS_PART.to_owned(), root_rels.into_bytes());
        entries.insert(WORKBOOK_PART.to_owned(), workbook.into_bytes());
        entries.insert(WORKBOOK_RELS_PART.to_owned(), workbook_rels.into_bytes());
        entries.insert("xl/worksheets/sheet1.xml".to_owned(), sheet.into_bytes());
        entries
    }

    fn zip_map(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let options = SimpleFileOptions::DEFAULT
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(0o644);
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            writer
                .start_file(name.as_str(), options)
                .expect("start file");
            writer.write_all(data).expect("write entry");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    fn package_with_part(name: &str, data: &[u8]) -> Vec<u8> {
        let mut entries = minimal_entries();
        entries.insert(name.to_owned(), data.to_vec());
        zip_map(&entries)
    }

    fn replace_text(
        entries: &BTreeMap<String, Vec<u8>>,
        name: &str,
        text: &str,
    ) -> BTreeMap<String, Vec<u8>> {
        let mut updated = entries.clone();
        updated.insert(name.to_owned(), text.as_bytes().to_vec());
        updated
    }

    fn zip_header_offsets(zip: &[u8], target: &str) -> (usize, usize) {
        const CENTRAL: &[u8; 4] = b"PK\x01\x02";
        const LOCAL: &[u8; 4] = b"PK\x03\x04";
        let mut start = 0usize;
        while start + 46 <= zip.len() {
            if &zip[start..start + 4] == CENTRAL {
                let name_len = u16::from_le_bytes([zip[start + 28], zip[start + 29]]) as usize;
                let name_start = start + 46;
                if zip.get(name_start..name_start + name_len) == Some(target.as_bytes()) {
                    let local_offset = u32::from_le_bytes([
                        zip[start + 42],
                        zip[start + 43],
                        zip[start + 44],
                        zip[start + 45],
                    ]) as usize;
                    assert!(
                        local_offset + 30 <= zip.len()
                            && &zip[local_offset..local_offset + 4] == LOCAL,
                        "local header for {target}"
                    );
                    return (start, local_offset);
                }
            }
            start += 1;
        }
        panic!("central directory entry for {target} not found");
    }

    fn forge_encrypted_flag(zip: &[u8], target: &str) -> Vec<u8> {
        let (central, local) = zip_header_offsets(zip, target);
        let mut forged = zip.to_vec();
        forged[central + 8] |= 1;
        forged[local + 6] |= 1;
        forged
    }

    fn parse_sheet_with_styles(
        xml: &str,
        styles: &StyleTable,
        limits: &Limits,
    ) -> Result<(BTreeMap<u32, Row>, SheetLayout)> {
        let sheet_names = vec!["First".to_owned(), "Second".to_owned()];
        let shared_strings = vec!["Alpha".to_owned(), "Beta".to_owned()];
        let mut import = ImportState {
            total_cells: 0,
            dynamic_metadata: false,
            sheet_index: 0,
            manual_spill: None,
            expansion_left: limits.max_uncompressed_bytes,
        };
        parse_sheet(
            "xl/worksheets/sheet1.xml",
            xml,
            &sheet_names,
            &shared_strings,
            styles,
            limits,
            &mut import,
        )
        .map(|parsed| (parsed.rows, parsed.layout))
    }

    fn parse_sheet_xml(xml: &str) -> Result<(BTreeMap<u32, Row>, SheetLayout)> {
        let styles = StyleTable::parse(None).expect("skeleton styles");
        parse_sheet_with_styles(xml, &styles, &Limits::default())
    }

    fn parse_formula_cache_xml(xml: &str, cell_type: Option<&str>) -> Result<Option<CellValue>> {
        let document = parse_xml(xml, "cache").expect("cache xml");
        parse_formula_cache(document.root_element(), cell_type, "p")
    }

    fn worksheet_rels_map() -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("rId1".to_owned(), "xl/worksheets/sheet1.xml".to_owned());
        map.insert("rId2".to_owned(), "xl/worksheets/sheet2.xml".to_owned());
        map.insert("rId3".to_owned(), "xl/worksheets/sheet3.xml".to_owned());
        map
    }

    fn parse_book(xml: &str) -> Result<(WorkbookMeta, Vec<RawSheet>, usize)> {
        parse_workbook_xml(xml, &worksheet_rels_map(), &Limits::default())
    }

    fn parse_workbook_rels_error(xml: &str) -> Error {
        match parse_workbook_rels(xml) {
            Ok(_) => panic!("expected workbook rels error for {xml}"),
            Err(error) => error,
        }
    }

    fn parse_root_rels_error(xml: &str) -> Error {
        match parse_root_rels(xml) {
            Ok(_) => panic!("expected root rels error for {xml}"),
            Err(error) => error,
        }
    }

    fn parse_book_error(xml: &str) -> Error {
        match parse_book(xml) {
            Ok(_) => panic!("expected workbook error for {xml}"),
            Err(error) => error,
        }
    }

    fn assert_error(error: &Error, expected: &str) {
        let rendered = error.to_string();
        let expected_full = if expected.starts_with("invalid spreadsheet package: ")
            || expected.starts_with("unsupported spreadsheet content (keep the original): ")
            || expected.starts_with("spreadsheet limit exceeded: ")
            || expected.starts_with("spreadsheet edit conflict: ")
            || expected.starts_with("spreadsheet I/O error: ")
        {
            expected.to_owned()
        } else {
            let prefix = match error {
                Error::Invalid(_) => "invalid spreadsheet package: ",
                Error::Unsupported(_) => "unsupported spreadsheet content (keep the original): ",
                Error::LimitExceeded(_) => "spreadsheet limit exceeded: ",
                Error::Conflict(_) => "spreadsheet edit conflict: ",
                Error::Io(_) => "spreadsheet I/O error: ",
            };
            format!("{prefix}{expected}")
        };
        assert_eq!(rendered, expected_full);
    }

    #[test]
    fn deflated_package_accepts_exact_limits_and_refuses_one_byte_over() -> Result<()> {
        let part = "xl/worksheets/sheet1.xml";
        let xml = worksheet_rows(&" ".repeat(64 * 1024));
        let entries = replace_text(&minimal_entries(), part, &xml);
        let bytes = zip_map(&entries);
        assert!(bytes.len() < xml.len() / 10);
        let limits = Limits {
            max_package_bytes: bytes.len(),
            max_part_bytes: xml.len(),
            max_uncompressed_bytes: entries.values().map(Vec::len).sum(),
            ..Limits::default()
        };
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bounds.xlsx");
        std::fs::write(&path, &bytes)?;
        Workbook::open_with_limits(&path, &limits)?;
        for reduced in [
            Limits {
                max_package_bytes: bytes.len() - 1,
                ..limits.clone()
            },
            Limits {
                max_part_bytes: xml.len() - 1,
                ..limits.clone()
            },
            Limits {
                max_uncompressed_bytes: limits.max_uncompressed_bytes - 1,
                ..limits
            },
        ] {
            assert!(matches!(
                Workbook::open_with_limits(&path, &reduced),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn zip_directory_must_be_empty_and_pass_stream_checks() -> Result<()> {
        let name = "folder/";
        let mut empty = package_with_part(name, &[]);
        Workbook::from_bytes(&empty)?;
        let (central, local) = zip_header_offsets(&empty, name);
        empty[central + 16] ^= 1;
        empty[local + 14] ^= 1;
        assert!(matches!(
            Workbook::from_bytes(&empty),
            Err(Error::Invalid(_))
        ));

        // Rename a regular entry in both headers to disguise its payload.
        let mut entries = minimal_entries();
        entries.insert("folderX".into(), vec![0; 64 * 1024]);
        let mut bytes = zip_map(&entries);
        let (central, local) = zip_header_offsets(&bytes, "folderX");
        for start in [central + 46, local + 30] {
            bytes[start..start + name.len()].copy_from_slice(name.as_bytes());
        }
        let limits = Limits {
            max_part_bytes: 4096,
            ..Limits::default()
        };
        assert!(matches!(
            Workbook::from_bytes_with_limits(&bytes, &limits),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            Workbook::from_bytes(&bytes),
            Err(Error::Invalid(_))
        ));
        bytes[central + 24..central + 28].fill(0);
        bytes[local + 22..local + 26].fill(0);
        assert!(matches!(
            Workbook::from_bytes_with_limits(&bytes, &limits),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn deflated_part_must_match_its_declared_size_within_budget() -> Result<()> {
        let part = "xl/worksheets/sheet1.xml";
        let xml = worksheet_rows(&" ".repeat(64 * 1024));
        let entries = replace_text(&minimal_entries(), part, &xml);
        let bytes = zip_map(&entries);
        Workbook::from_bytes(&bytes)?;
        let (central, local) = zip_header_offsets(&bytes, part);
        let forge = |declared: u32| {
            let mut forged = bytes.clone();
            forged[central + 24..central + 28].copy_from_slice(&declared.to_le_bytes());
            forged[local + 22..local + 26].copy_from_slice(&declared.to_le_bytes());
            forged
        };
        assert!(matches!(
            Workbook::from_bytes(&forge(1)),
            Err(Error::LimitExceeded(_))
        ));
        let overstated = forge(xml.len() as u32 + 1);
        assert!(matches!(
            Workbook::from_bytes(&overstated),
            Err(Error::Invalid(_))
        ));
        // The last part fits by actual length, but its declared length must
        // trip the aggregate limit before decompression.
        let limits = Limits {
            max_uncompressed_bytes: entries.values().map(Vec::len).sum(),
            ..Limits::default()
        };
        assert!(matches!(
            Workbook::from_bytes_with_limits(&overstated, &limits),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn malformed_xml_fails_with_the_offending_part() {
        for (part, xml) in [
            (WORKBOOK_PART, workbook_xml("<sheets>")),
            (WORKBOOK_RELS_PART, rels("<x:Relationship/>")),
            ("xl/worksheets/sheet1.xml", worksheet_rows("<row></c>")),
        ] {
            let bytes = package_with_part(part, xml.as_bytes());
            let prefix = format!("{part}: malformed XML");
            assert!(matches!(
                Workbook::from_bytes(&bytes),
                Err(Error::Invalid(message)) if message.starts_with(&prefix)
            ));
        }
    }

    #[test]
    fn workbook_metadata_rejects_dangling_relationships_by_namespace() {
        let sheet = r#"<sheets><sheet name="First" sheetId="1" r:id="rId1"/></sheets>"#;
        let attr = format!(r#"xmlns:link="{OFFICE_REL_NS}" link:id="missing""#);
        for xml in [
            workbook_xml(sheet).replacen("<workbook ", &format!("<workbook {attr} "), 1),
            workbook_xml(&format!("<fileVersion {attr}/>{sheet}")),
            workbook_xml(&format!(
                r#"<fileVersion><x r:embed="missing"/></fileVersion>{sheet}"#
            )),
            workbook_xml(&format!(r#"<workbookPr date1904="1" {attr}/>{sheet}"#)),
            workbook_xml(&format!(
                "<bookViews {attr}><workbookView/></bookViews>{sheet}"
            )),
            workbook_xml(&sheet.replace("<sheets>", &format!("<sheets {attr}>"))),
            workbook_xml(&sheet.replace("/>", r#"><x r:id="missing"/></sheet>"#)),
            workbook_xml(&format!("{sheet}<definedNames {attr}/>")),
            workbook_xml(&format!("{sheet}<calcPr {attr}/>")),
        ] {
            let bytes = package_with_part(WORKBOOK_PART, xml.as_bytes());
            assert!(
                matches!(Workbook::from_bytes(&bytes), Err(Error::Unsupported(_))),
                "{xml}"
            );
        }
    }

    #[test]
    fn workbook_namespaces_bind_by_uri_and_date1904_is_unqualified() -> Result<()> {
        let sheet = format!(
            r#"<sheets><sheet xmlns:link="{OFFICE_REL_NS}" name="First" sheetId="1" link:id="rId1"/></sheets>"#
        );
        let xml = workbook_xml(&format!(r#"<workbookPr date1904="true"/>{sheet}"#));
        let book = Workbook::from_bytes(&package_with_part(WORKBOOK_PART, xml.as_bytes()))?;
        assert!(Workbook::from_bytes(&book.to_bytes()?)?.date1904());

        for body in [
            sheet.replace(OFFICE_REL_NS, "urn:foreign"),
            format!(r#"<workbookPr xmlns:x="urn:foreign" x:date1904="1"/>{sheet}"#),
            format!(r#"<workbookPr xmlns:x="urn:foreign" date1904="0" x:date1904="1"/>{sheet}"#),
        ] {
            let bytes = package_with_part(WORKBOOK_PART, workbook_xml(&body).as_bytes());
            assert!(matches!(
                Workbook::from_bytes(&bytes),
                Err(Error::Unsupported(_))
            ));
        }
        let xml = worksheet_rows(r#"<row><c><v xmlns="urn:foreign">1</v></c></row>"#);
        let bytes = package_with_part("xl/worksheets/sheet1.xml", xml.as_bytes());
        assert!(matches!(
            Workbook::from_bytes(&bytes),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn conditional_format_rejects_missing_differential_style() {
        let xml = worksheet_xml(
            r#"<sheetData/><conditionalFormatting sqref="A1">
                <cfRule type="expression" priority="1" dxfId="0"><formula>1</formula></cfRule>
            </conditionalFormatting>"#,
        );
        let bytes = package_with_part("xl/worksheets/sheet1.xml", xml.as_bytes());
        assert!(matches!(
            Workbook::from_bytes(&bytes),
            Err(Error::Invalid(message)) if message.contains("missing dxfId 0")
        ));
    }

    #[test]
    fn worksheet_layout_rejects_dangling_relationships_by_namespace() {
        for body in [
            r#"<worksheet link:id="missing"><sheetData/></worksheet>"#,
            r#"<worksheet><dimension ref="A1" link:id="missing"/><sheetData/></worksheet>"#,
            r#"<worksheet><sheetData/><dataValidations>
                <dataValidation sqref="A1" link:id="missing"/>
            </dataValidations></worksheet>"#,
            r#"<worksheet><sheetData/><conditionalFormatting sqref="A1">
                <cfRule type="expression" priority="1" link:id="missing"><formula>1</formula></cfRule>
            </conditionalFormatting></worksheet>"#,
            r#"<worksheet><sheetData/><tableParts link:id="missing"/></worksheet>"#,
            r#"<worksheet><sheetData/><tableParts>
                <tablePart link:id="rId1" link:embed="missing"/>
            </tableParts></worksheet>"#,
            r#"<worksheet><sheetData link:id="missing"/></worksheet>"#,
            r#"<worksheet><sheetData><row link:id="missing"/></sheetData></worksheet>"#,
            r#"<worksheet><sheetData/><mergeCells link:id="missing"/></worksheet>"#,
            r#"<worksheet><sheetData/><mergeCells>
                <mergeCell ref="A1:B1" link:id="missing"/>
            </mergeCells></worksheet>"#,
        ] {
            let xml = body.replace(
                "<worksheet",
                &format!(r#"<worksheet xmlns="{MAIN_NS}" xmlns:link="{OFFICE_REL_NS}""#),
            );
            assert!(
                matches!(parse_sheet_xml(&xml), Err(Error::Unsupported(_))),
                "{body}"
            );
        }
    }

    #[test]
    fn sheet_data_prefixes_stay_scoped_to_preserved_rows() -> Result<()> {
        let part = "xl/worksheets/sheet1.xml";
        let xml = format!(
            r#"<worksheet xmlns="{MAIN_NS}" xmlns:x="urn:outer">
                <sheetData xmlns:x="urn:inner" xmlns:y="urn:local">
                    <row x:flag="1" y:flag="2"><c><v>42</v></c></row>
                </sheetData>
            </worksheet>"#
        );
        let book = Workbook::from_bytes(&package_with_part(part, xml.as_bytes()))?;
        let bytes = book.to_bytes()?;
        let mut archive = open_archive(&bytes, &Limits::default())?;
        let mut saved = String::new();
        archive
            .by_name(part)
            .expect("worksheet")
            .read_to_string(&mut saved)?;
        let document = parse_xml(&saved, part)?;
        let root = document.root_element();
        assert_eq!(root.lookup_namespace_uri(Some("x")), Some("urn:outer"));
        assert_eq!(root.lookup_namespace_uri(Some("y")), None);
        let row = root
            .descendants()
            .find(|node| node.has_tag_name((MAIN_NS, "row")))
            .expect("preserved row");
        assert_eq!(row.attribute(("urn:inner", "flag")), Some("1"));
        assert_eq!(row.attribute(("urn:local", "flag")), Some("2"));
        Ok(())
    }

    #[test]
    fn numeric_literals_and_formula_caches_round_trip_bit_for_bit() -> Result<()> {
        for (decimal, expected) in [
            ("-0", -0.0),
            ("5e-324", f64::from_bits(1)),
            ("1.0000000000000002", 1.0 + f64::EPSILON),
            ("9007199254740991", 9_007_199_254_740_991.0),
            ("1.7976931348623157e308", f64::MAX),
        ] {
            let xml = worksheet_rows(&format!(
                "<row><c><v>{decimal}</v></c><c><f>A1</f><v>{decimal}</v></c></row>"
            ));
            let bytes = package_with_part("xl/worksheets/sheet1.xml", xml.as_bytes());
            let book = Workbook::from_bytes(&bytes)?;
            let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
            for candidate in [&book, &reopened] {
                for column in 1..=2 {
                    let addr = CellAddr::new(1, column)?;
                    let Some(CellValue::Number(value)) = candidate.effective_value(0, addr) else {
                        panic!("missing numeric value for {decimal} at {addr}");
                    };
                    assert_eq!(value.to_bits(), expected.to_bits(), "{decimal} at {addr}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn date_serials_preserve_epoch_fraction_and_phantom_day_on_reopen() -> Result<()> {
        let addr = CellAddr::from_a1("A1")?;
        for (date1904, serial, day) in [
            (false, 59.5, (1900, 2, 28)),
            (false, 60.5, (1900, 2, 29)),
            (false, 61.5, (1900, 3, 1)),
            (false, 1462.125, (1904, 1, 1)),
            (true, 0.125, (1904, 1, 1)),
            (true, 59.5, (1904, 2, 29)),
            (true, 60.5, (1904, 3, 1)),
        ] {
            let mut book = Workbook::new();
            book.set_date_1904(date1904)?;
            book.set_cell_value(0, addr, CellValue::Date(ExcelDate::from_serial(serial)?))?;
            let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
            assert_eq!(reopened.date1904(), date1904);
            let Some(CellValue::Date(date)) = reopened.effective_value(0, addr) else {
                panic!("lost date style for serial {serial}");
            };
            assert_eq!(date.serial().to_bits(), serial.to_bits());
            assert_eq!(reopened.serial_day(date.serial())?, day);
            assert_eq!(date.to_ymd(), (day != (1900, 2, 29)).then_some(day));
        }
        Ok(())
    }

    #[test]
    fn cell_text_escapes_decode_once_across_repeated_saves() -> Result<()> {
        let xml = worksheet_rows(
            r#"<row>
            <c t="inlineStr"><is>
            <t>é&amp;_x005F_x0041_ _x005F_x005F_x005F_x00af_ _x12G4_</t></is></c>
            <c t="str"><v>_X0042__x000D__xD83D__xDE00_</v></c>
            <c t="str"><f>"_x0041_"</f><v>_x005F_x0041_</v></c>
            </row>"#,
        );
        let mut bytes = package_with_part("xl/worksheets/sheet1.xml", xml.as_bytes());
        for _ in 0..3 {
            let book = Workbook::from_bytes(&bytes)?;
            for (addr, expected) in [
                ("A1", "é&_x0041_ _x005F_x00af_ _x12G4_"),
                ("B1", "B\r😀"),
                ("C1", "_x0041_"),
            ] {
                assert_eq!(
                    book.effective_value(0, CellAddr::from_a1(addr)?),
                    Some(&CellValue::Text(expected.into()))
                );
            }
            assert_eq!(
                book.cell(0, CellAddr::from_a1("C1")?)
                    .and_then(|cell| cell.formula.as_deref()),
                Some(r#""_x0041_""#)
            );
            bytes = book.to_bytes()?;
        }
        Ok(())
    }

    #[test]
    fn cell_text_limits_and_xml_rules_apply_after_decoding() -> Result<()> {
        let limit = MAX_TEXT_UNITS;
        assert_eq!(
            decode_cell_text("_x0041_".repeat(limit))?,
            "A".repeat(limit)
        );
        assert!(matches!(
            decode_cell_text("A".repeat(limit) + "_x0041_"),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            parse_formula_cache_xml("<v>_x0000_</v>", Some("str")),
            Err(Error::Unsupported(_))
        ));
        for invalid in ["_xD800_", "_xDC00_", "_xD800_A_xDC00_"] {
            assert!(matches!(
                decode_cell_text(invalid.into()),
                Err(Error::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn shared_strings_charge_decoded_bytes_per_reference_across_sheets() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Second")?;
        let text = "é_x0041_";
        for sheet in 0..2 {
            for col in 1..=2 {
                book.set_cell_value(sheet, CellAddr::new(1, col)?, CellValue::Text(text.into()))?;
            }
        }
        let bytes = book.to_bytes()?;
        let mut archive = open_archive(&bytes, &Limits::default())?;
        let expanded: usize = (0..archive.len())
            .map(|i| archive.by_index(i).expect("entry").size() as usize)
            .sum();
        let mut limits = Limits {
            max_uncompressed_bytes: expanded + 4 * text.len(),
            ..Limits::default()
        };
        Workbook::from_bytes_with_limits(&bytes, &limits)?;
        limits.max_uncompressed_bytes -= 1;
        assert!(matches!(
            Workbook::from_bytes_with_limits(&bytes, &limits),
            Err(Error::LimitExceeded(message)) if message.contains("shared string expansion")
        ));

        let xml = worksheet_rows(r#"<row><c t="s"><v>0</v></c><c t="s"><v>0</v></c></row>"#);
        let styles = StyleTable::parse(None)?;
        limits.max_part_bytes = xml.len() + 2 * "Alpha".len();
        parse_sheet_with_styles(&xml, &styles, &limits)?;
        limits.max_part_bytes -= 1;
        assert!(matches!(
            parse_sheet_with_styles(&xml, &styles, &limits),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn shared_formulas_expand_before_recalculation_and_save() -> Result<()> {
        let mut rows = String::from(
            r#"<row r="2"><c r="A2"><v>2</v></c><c r="B2"><f t="shared" si="0" ref="B2:B100">A2+$A$2</f></c></row>"#,
        );
        for row in 3..=100 {
            rows.push_str(&format!(
                r#"<row r="{row}"><c><v>{row}</v></c><c><f t="shared" si="0"/><v>999</v></c></row>"#
            ));
        }
        let entries = replace_text(
            &minimal_entries(),
            "xl/worksheets/sheet1.xml",
            &worksheet_rows(&rows),
        );
        let mut book = Workbook::from_bytes(&zip_map(&entries))?;
        let last = CellAddr::from_a1("B100")?;
        assert_eq!(
            book.effective_value(0, last),
            Some(&CellValue::Number(999.0))
        );
        book.recalculate()?;
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        for row in 2..=100 {
            let addr = CellAddr::new(row, 2)?;
            let expected = format!("A{row}+$A$2");
            assert_eq!(
                reopened.cell(0, addr).and_then(|c| c.formula.as_deref()),
                Some(expected.as_str())
            );
            assert_eq!(
                reopened.effective_value(0, addr),
                Some(&CellValue::Number(f64::from(row) + 2.0))
            );
        }
        Ok(())
    }

    #[test]
    fn shared_formula_offsets_preserve_literals_and_mixed_references() -> Result<()> {
        let xml = worksheet_rows(
            r#"<row><c><f t="shared" si="7" ref="A1:B2">SUM('Second'!A1:B2,$C1,D$2,$E$3,"A1")</f></c>
            <c><f t="shared" si="7"/></c></row>
            <row><c><f t="shared" si="7"/></c><c><f t="shared" si="7"/></c></row>"#,
        );
        let (rows, _) = parse_sheet_xml(&xml)?;
        assert_eq!(
            rows[&2].cells[&2].formula.as_deref(),
            Some(r#"SUM('Second'!B2:C3,$C2,E$2,$E$3,"A1")"#)
        );
        let limits = Limits {
            max_part_bytes: xml.len(),
            ..Limits::default()
        };
        assert!(matches!(
            parse_sheet_with_styles(&xml, &StyleTable::parse(None)?, &limits),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn invalid_shared_formulas_do_not_fall_back_to_caches() {
        let master = r#"<c><f t="shared" si="1" ref="A1:B1">A2</f></c>"#;
        for follower in [
            r#"<c><f t="shared" si="2"/><v>42</v></c>"#,
            r#"<c r="C1"><f t="shared" si="1"/></c>"#,
            r#"<c><f t="shared" si="1">B2</f></c>"#,
            r#"<c><f t="shared" si="1" ref="B1:C1">B2</f></c>"#,
            r#"<c><f si="1">B2</f></c>"#,
            r#"<c><f t="array" si="1">B2</f></c>"#,
        ] {
            let xml = worksheet_rows(&format!("<row>{master}{follower}</row>"));
            assert!(parse_sheet_xml(&xml).is_err(), "{follower}");
        }

        // A9 fits exactly, but shifting it to A10 exceeds the formula limit.
        let padding = "x".repeat(MAX_FORMULA_CHARS - 5);
        let xml = worksheet_rows(&format!(
            r#"<row><c><f t="shared" si="0" ref="A1:A2">"{padding}"&amp;A9</f></c></row>
               <row><c><f t="shared" si="0"/></c></row>"#
        ));
        assert!(matches!(parse_sheet_xml(&xml), Err(Error::Unsupported(_))));
    }

    fn dynamic_array_entries() -> BTreeMap<String, Vec<u8>> {
        let mut entries = minimal_entries();
        let types = read_part_utf8(&entries, CONTENT_TYPES_PART).expect("types").replace(
            "</Types>",
            &format!(r#"<Override PartName="/xl/metadata.xml" ContentType="{CONTENT_TYPE_METADATA}"/></Types>"#),
        );
        entries.insert(CONTENT_TYPES_PART.into(), types.into_bytes());
        let relationships = rels(&format!(
            "{}{}",
            relationship("rId1", REL_TYPE_WORKSHEET, "worksheets/sheet1.xml"),
            relationship("rId2", REL_TYPE_METADATA, "metadata.xml"),
        ));
        entries.insert(WORKBOOK_RELS_PART.into(), relationships.into_bytes());
        let metadata = format!(
            r#"<metadata xmlns="{MAIN_NS}" xmlns:xda="{DYNAMIC_ARRAY_NS}">
            <metadataTypes count="1"><metadataType name="XLDAPR" minSupportedVersion="120000"
              copy="1" pasteAll="1" pasteValues="1" merge="1" splitFirst="1" rowColShift="1"
              clearFormats="1" clearComments="1" assign="1" coerce="1" cellMeta="1"/></metadataTypes>
            <futureMetadata name="XLDAPR" count="1"><bk><extLst><ext uri="{DYNAMIC_ARRAY_EXT}">
              <xda:dynamicArrayProperties fDynamic="1" fCollapsed="0"/>
            </ext></extLst></bk></futureMetadata>
            <cellMetadata count="1"><bk><rc t="1" v="0"/></bk></cellMetadata></metadata>"#
        );
        entries.insert(METADATA_PART.into(), metadata.into_bytes());
        let sheet = worksheet_rows(
            r#"<row><c r="A1" cm="1"><f t="array" ref="A1:A3">_xlfn.SEQUENCE(3)</f><v>1</v></c></row>
            <row><c r="A2"><v>99</v></c></row><row><c r="A3"><v>99</v></c></row>"#,
        );
        entries.insert("xl/worksheets/sheet1.xml".into(), sheet.into_bytes());
        entries
    }

    fn manual_array_package(rows: &str) -> Vec<u8> {
        let mut entries = dynamic_array_entries();
        let workbook = workbook_xml(
            r#"<sheets><sheet name="First" sheetId="1" r:id="rId1"/></sheets>
            <calcPr calcMode="manual"/>"#,
        );
        entries.insert(WORKBOOK_PART.into(), workbook.into_bytes());
        entries.insert(
            "xl/worksheets/sheet1.xml".into(),
            worksheet_rows(rows).into_bytes(),
        );
        zip_map(&entries)
    }

    #[test]
    fn manual_spill_displays_survive_clean_saves_but_never_seed_calculation() -> Result<()> {
        let bytes = manual_array_package(
            r#"<row><c cm="1"><f t="array" ref="A1:B2">SEQUENCE(2,2)</f><v>1</v></c>
            <c t="str"><v>_x005F_x0041_</v></c></row>
            <row><c s="0"><v>99</v></c><c t="b"><v>1</v></c></row>"#,
        );
        let mut book = Workbook::from_bytes(&bytes)?;
        let anchor = CellAddr::from_a1("A1")?;
        let styled = CellAddr::from_a1("A2")?;
        let follower = CellAddr::from_a1("B1")?;
        for _ in 0..2 {
            assert!(!book.calc.has_calculated);
            assert!(book.cell(0, follower).is_none());
            let blank = book.cell(0, styled).expect("styled blank");
            assert_eq!(blank.style, Some(0));
            assert!(blank.value.is_empty());
            for (addr, display) in [
                (follower, CellValue::Text("_x0041_".into())),
                (styled, CellValue::Number(99.0)),
                (CellAddr::from_a1("B2")?, CellValue::Boolean(true)),
            ] {
                assert!(book.is_stale(0, addr));
                assert_eq!(book.effective_value(0, addr), Some(&display));
            }
            book = Workbook::from_bytes(&book.to_bytes()?)?;
        }
        assert_eq!(book.evaluate_cell(0, styled)?, CellValue::Number(3.0));
        let mut edited = book.clone();
        edited.set_cell_value(0, follower, CellValue::Number(42.0))?;
        let mut saved = Workbook::from_bytes(&edited.to_bytes()?)?;
        assert_eq!(
            saved.effective_value(0, follower),
            Some(&CellValue::Number(42.0))
        );
        assert!(saved.spilled_value(0, styled).is_none());
        saved.calculate_now()?;
        assert!(saved.spill_diagnostic(0, anchor).is_some());

        book.calculate_now()?;
        assert_eq!(book.spilled_value(0, styled), Some(&CellValue::Number(3.0)));
        assert!(!book.is_stale(0, styled));
        Ok(())
    }

    #[test]
    fn sparse_manual_displays_respect_workbook_and_spill_limits() -> Result<()> {
        let package = |end: &str| {
            manual_array_package(&format!(
                r#"<row><c cm="1"><f t="array" ref="A1:{end}">SEQUENCE(6)</f></c></row>
                <row r="3"><c><v>33</v></c></row>"#
            ))
        };
        let limits = Limits {
            max_cells: 6,
            ..Limits::default()
        };
        let book = Workbook::from_bytes_with_limits(&package("A6"), &limits)?;
        let saved = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(
            saved.effective_value(0, CellAddr::from_a1("A3")?),
            Some(&CellValue::Number(33.0))
        );
        assert!(matches!(
            Workbook::from_bytes_with_limits(&package("A7"), &limits),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            Workbook::from_bytes(&package("XFD1048576")),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn manual_displays_cannot_cover_formulas_or_revive_blocked_calls() -> Result<()> {
        let blocked = manual_array_package(
            r#"<row><c cm="1"><f t="array" ref="A1:C1">SEQUENCE(1,3)</f></c>
            <c><v>99</v></c><c><f>1+2</f></c>
            <c cm="1"><f t="array" ref="D1:E1">STOCKHISTORY("X",1)</f><v>7</v></c>
            <c><v>88</v></c></row>"#,
        );
        let book = Workbook::from_bytes(&blocked)?;
        assert!(book.spill_ranges(0).is_empty());
        let saved = Workbook::from_bytes(&book.to_bytes()?)?;
        assert!(saved.effective_value(0, CellAddr::from_a1("E1")?).is_none());
        assert_eq!(
            saved
                .cell(0, CellAddr::from_a1("C1")?)
                .and_then(|cell| cell.formula.as_deref()),
            Some("1+2")
        );
        Ok(())
    }

    #[test]
    fn excel_dynamic_array_rebuilds_spill_after_import_and_reopen() -> Result<()> {
        let mut bytes = zip_map(&dynamic_array_entries());
        let anchor = CellAddr::from_a1("A1")?;
        for _ in 0..2 {
            let mut book = Workbook::from_bytes(&bytes)?;
            assert!(book.is_array_formula(0, anchor));
            assert_eq!(
                book.cell(0, anchor).and_then(|c| c.formula.as_deref()),
                Some("_xlfn.SEQUENCE(3)")
            );
            book.recalculate()?;
            for row in 2..=3 {
                assert_eq!(
                    book.spilled_value(0, CellAddr::new(row, 1)?),
                    Some(&CellValue::Number(f64::from(row)))
                );
            }
            bytes = book.to_bytes()?;
        }
        Ok(())
    }

    #[test]
    fn dynamic_metadata_requires_the_complete_package_and_index_mapping() -> Result<()> {
        let entries = dynamic_array_entries();
        let sheet = "xl/worksheets/sheet1.xml";
        for (part, from, to) in [
            (WORKBOOK_RELS_PART, "metadata.xml", "other.xml"),
            (CONTENT_TYPES_PART, CONTENT_TYPE_METADATA, "application/xml"),
            (METADATA_PART, "XLDAPR", "OTHER"),
            (METADATA_PART, DYNAMIC_ARRAY_NS, "urn:other"),
            (METADATA_PART, r#"fDynamic="1""#, r#"fDynamic="0""#),
            (METADATA_PART, r#"v="0""#, r#"v="1""#),
            (METADATA_PART, "</metadata>", "<valueMetadata/></metadata>"),
            (sheet, r#"cm="1""#, r#"cm="2""#),
            (sheet, r#"r="A2""#, r#"r="A2" cm="1""#),
        ] {
            let changed = read_part_utf8(&entries, part)?.replace(from, to);
            let bytes = zip_map(&replace_text(&entries, part, &changed));
            assert!(Workbook::from_bytes(&bytes).is_err(), "{part} {from}");
        }
        let without_metadata =
            replace_text(&minimal_entries(), sheet, read_part_utf8(&entries, sheet)?);
        assert!(Workbook::from_bytes(&zip_map(&without_metadata)).is_err());
        let mut missing = entries.clone();
        missing.remove(METADATA_PART);
        assert!(Workbook::from_bytes(&zip_map(&missing)).is_err());
        let mut unlinked = minimal_entries();
        unlinked.insert(METADATA_PART.into(), entries[METADATA_PART].clone());
        assert!(matches!(
            Workbook::from_bytes(&zip_map(&unlinked)),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn unsupported_calculation_precision_is_never_silently_ignored() {
        let open = |value: &str| {
            let xml = workbook_xml(&format!(
                r#"<sheets><sheet name="First" sheetId="1" r:id="rId1"/></sheets><calcPr fullPrecision="{value}"/>"#
            ));
            Workbook::from_bytes(&zip_map(&replace_text(
                &minimal_entries(),
                WORKBOOK_PART,
                &xml,
            )))
        };
        assert!(open("1").is_ok());
        assert!(open("true").is_ok());
        assert!(matches!(open("false"), Err(Error::Unsupported(_))));
        assert!(matches!(open("0"), Err(Error::Unsupported(_))));
        assert!(matches!(open("maybe"), Err(Error::Invalid(_))));
    }

    #[test]
    fn small_parsing_helpers_validate_primitives() {
        assert_eq!(parse_u32_text(" 42 ", "ctx").expect("u32"), 42);
        let error = parse_u32_text("abc", "ctx").expect_err("bad u32");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: ctx: invalid unsigned integer \"abc\""
        );
        assert!(!parse_bool_cell("0", "ctx").expect("bool"));
        assert!(parse_bool_cell(" 1 ", "ctx").expect("bool"));
        let error = parse_bool_cell("2", "ctx").expect_err("bad bool cell");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: ctx: boolean cell value \"2\" is not 0 or 1"
        );
        for value in ["1", "true", "on", " TRUE "] {
            assert_eq!(parse_bool_attr(value), Some(true), "{value}");
        }
        for value in ["0", "false", "off", " Off "] {
            assert_eq!(parse_bool_attr(value), Some(false), "{value}");
        }
        assert_eq!(parse_bool_attr("maybe"), None);

        let document = parse_xml("<x:foo xmlns:x=\"urn:x\"/>", "test").expect("xml");
        let error =
            require_main_element(document.root_element(), "part").expect_err("wrong namespace");
        assert!(error.is_unsupported());
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): part: element <foo> is in an unsupported namespace"
        );

        let document = parse_xml(
            "<x:worksheet xmlns:x=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>",
            "test",
        )
        .expect("xml");
        let root = document.root_element();
        let error =
            ensure_unprefixed_root("", root, "worksheet", "part").expect_err("invalid root tag");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: part: invalid root tag"
        );
        let error = ensure_unprefixed_root(
            "<x:worksheet xmlns:x=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>",
            root,
            "worksheet",
            "part",
        )
        .expect_err("prefixed root");
        assert!(error.is_unsupported());
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): part: prefixed or non-canonical root <x:worksheet> is not supported"
        );

        let document = parse_xml(
            "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" foo=\"1\"/>",
            "test",
        )
        .expect("xml");
        let error =
            preserve_root_attrs(document.root_element(), "part").expect_err("unprefixed root attr");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): part: unexpected unprefixed root attribute \"foo\""
        );
        let document = parse_xml(
            "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xml:lang=\"en\"/>",
            "test",
        )
        .expect("xml");
        let attrs = preserve_root_attrs(document.root_element(), "part").expect("root attrs");
        assert!(attrs.contains(&("xml:lang".to_owned(), "en".to_owned())));
        assert!(attrs.contains(&("xmlns".to_owned(), MAIN_NS.to_owned())));

        let mut parts = BTreeMap::new();
        let error = read_part_utf8(&parts, "missing.xml").expect_err("missing part");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: missing required package part missing.xml"
        );
        parts.insert("bad.xml".to_owned(), vec![0xFF, 0xFE]);
        let error = read_part_utf8(&parts, "bad.xml").expect_err("non-utf8 part");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: package part bad.xml is not valid UTF-8"
        );

        let document = parse_xml("<a foo=\"1\"/>", "test").expect("xml");
        let error =
            check_no_unqualified_attrs(document.root_element(), "ctx").expect_err("unexpected");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): ctx: unexpected attribute \"foo\""
        );
        let document = parse_xml("<a/>", "test").expect("xml");
        assert!(check_no_unqualified_attrs(document.root_element(), "ctx").is_ok());

        let document = parse_xml("<a foo=\"1\"/>", "test").expect("xml");
        let error = check_no_attrs(document.root_element(), "ctx").expect_err("unexpected");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): ctx: unexpected attribute \"foo\""
        );
        let document = parse_xml("<a/>", "test").expect("xml");
        assert!(check_no_attrs(document.root_element(), "ctx").is_ok());
    }

    #[test]
    fn relationship_ids_cannot_be_empty_or_contain_whitespace() -> Result<()> {
        for id in ["", " ", "r Id1"] {
            let mut entries = minimal_entries();
            for part in [WORKBOOK_PART, WORKBOOK_RELS_PART] {
                let xml = read_part_utf8(&entries, part)?.replace("rId1", id);
                entries.insert(part.into(), xml.into_bytes());
            }
            assert!(matches!(
                Workbook::from_bytes(&zip_map(&entries)),
                Err(Error::Invalid(message)) if message.contains("invalid relationship Id")
            ));
            let root = rels(&relationship(id, REL_TYPE_OFFICE_DOCUMENT, WORKBOOK_PART));
            assert!(matches!(parse_root_rels(&root), Err(Error::Invalid(_))));
            let sheet = rels(&relationship(id, REL_TYPE_TABLE, "../tables/table1.xml"));
            assert!(matches!(
                parse_sheet_rels(&sheet, "sheet.rels", 1, &mut BTreeSet::new()),
                Err(Error::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn workbook_rels_accepts_supported_shapes_and_reports_errors() {
        let valid = rels(&format!(
            "{}{}{}{}",
            relationship("rId1", REL_TYPE_WORKSHEET, "worksheets/sheet1.xml")
                .replace("/>", " TargetMode=\"Internal\"/>"),
            relationship("rId2", REL_TYPE_STYLES, "styles.xml"),
            relationship("rId3", REL_TYPE_SHARED_STRINGS, "sharedStrings.xml"),
            relationship("rId4", REL_TYPE_THEME, "theme/theme1.xml"),
        ));
        let parsed = parse_workbook_rels(&valid).unwrap_or_else(|error| panic!("{error:?}"));
        assert_eq!(
            parsed.worksheets.get("rId1").map(String::as_str),
            Some("xl/worksheets/sheet1.xml")
        );
        assert_eq!(
            parsed.styles,
            Some(("rId2".to_owned(), STYLES_PART.to_owned()))
        );
        assert_eq!(
            parsed.shared_strings,
            Some(("rId3".to_owned(), SHARED_STRINGS_PART.to_owned()))
        );
        assert_eq!(
            parsed.themes,
            vec![("rId4".to_owned(), "xl/theme/theme1.xml".to_owned())]
        );

        let cases = [
            (
                "<Foo xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"/>"
                    .to_owned(),
                format!("{WORKBOOK_RELS_PART}: root must be a package Relationships element"),
                false,
            ),
            (
                rels("<foo/>"),
                format!("{WORKBOOK_RELS_PART}: unexpected relationship child <foo>"),
                true,
            ),
            (
                rels(&format!(
                    "<Relationship Type=\"{REL_TYPE_WORKSHEET}\" Target=\"worksheets/sheet1.xml\"/>"
                )),
                format!("{WORKBOOK_RELS_PART}: Relationship without Id"),
                false,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_WORKSHEET, "worksheets/sheet1.xml"),
                    relationship("rId1", REL_TYPE_STYLES, "styles.xml")
                )),
                format!("{WORKBOOK_RELS_PART}: duplicate relationship id \"rId1\""),
                false,
            ),
            (
                rels("<Relationship Id=\"rId1\" Target=\"worksheets/sheet1.xml\"/>"),
                format!("{WORKBOOK_RELS_PART}: Relationship without Type"),
                false,
            ),
            (
                rels(&format!(
                    "<Relationship Id=\"rId1\" Type=\"{REL_TYPE_WORKSHEET}\"/>"
                )),
                format!("{WORKBOOK_RELS_PART}: Relationship without Target"),
                false,
            ),
            (
                rels(
                    "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\" TargetMode=\"External\"/>",
                ),
                format!("{WORKBOOK_RELS_PART}: external relationship \"rId1\" is not supported"),
                true,
            ),
            (
                rels(&relationship(
                    "rId1",
                    REL_TYPE_WORKSHEET,
                    "worksheets/custom.xml",
                )),
                format!(
                    "{WORKBOOK_RELS_PART}: non-canonical worksheet part \"xl/worksheets/custom.xml\" is not supported"
                ),
                true,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_WORKSHEET, "worksheets/sheet1.xml"),
                    relationship("rId2", REL_TYPE_WORKSHEET, "worksheets/sheet1.xml")
                )),
                format!(
                    "{WORKBOOK_RELS_PART}: worksheet part \"xl/worksheets/sheet1.xml\" is referenced twice"
                ),
                false,
            ),
            (
                rels(&relationship("rId1", REL_TYPE_STYLES, "styles/custom.xml")),
                format!(
                    "{WORKBOOK_RELS_PART}: non-canonical styles part \"xl/styles/custom.xml\""
                ),
                true,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_STYLES, "styles.xml"),
                    relationship("rId2", REL_TYPE_STYLES, "styles.xml")
                )),
                format!("{WORKBOOK_RELS_PART}: duplicate styles relationship"),
                false,
            ),
            (
                rels(&relationship(
                    "rId1",
                    REL_TYPE_SHARED_STRINGS,
                    "shared/custom.xml",
                )),
                format!(
                    "{WORKBOOK_RELS_PART}: non-canonical sharedStrings part \"xl/shared/custom.xml\""
                ),
                true,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_SHARED_STRINGS, "sharedStrings.xml"),
                    relationship("rId2", REL_TYPE_SHARED_STRINGS, "sharedStrings.xml")
                )),
                format!("{WORKBOOK_RELS_PART}: duplicate sharedStrings relationship"),
                false,
            ),
            (
                rels(&relationship("rId1", REL_TYPE_THEME, "theme/custom.xml")),
                format!(
                    "{WORKBOOK_RELS_PART}: non-canonical theme part \"xl/theme/custom.xml\""
                ),
                true,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_THEME, "theme/theme1.xml"),
                    relationship("rId2", REL_TYPE_THEME, "theme/theme1.xml")
                )),
                format!(
                    "{WORKBOOK_RELS_PART}: duplicate theme part \"xl/theme/theme1.xml\""
                ),
                false,
            ),
            (
                rels(&relationship(
                    "rId1",
                    "http://example.com/drawing",
                    "drawings/drawing1.xml",
                )),
                format!(
                    "{WORKBOOK_RELS_PART}: workbook relationship type \"http://example.com/drawing\" is outside the supported profile"
                ),
                true,
            ),
        ];
        for (xml, expected, unsupported) in cases {
            let error = parse_workbook_rels_error(&xml);
            assert_error(&error, &expected);
            assert_eq!(error.is_unsupported(), unsupported, "{expected}");
        }
    }

    #[test]
    fn root_rels_validates_structure_and_targets() {
        let valid = rels(&format!(
            "{}{}{}",
            relationship("rId1", REL_TYPE_OFFICE_DOCUMENT, "/xl/workbook.xml"),
            relationship("rId2", REL_TYPE_CORE_PROPERTIES, "docProps/core.xml"),
            relationship("rId3", REL_TYPE_EXTENDED_PROPERTIES, "docProps/app.xml"),
        ));
        let parsed = parse_root_rels(&valid).unwrap_or_else(|error| panic!("{error:?}"));
        assert!(parsed.core);
        assert!(parsed.app);
        let minimal = rels(&relationship(
            "rId1",
            REL_TYPE_OFFICE_DOCUMENT,
            "xl/workbook.xml",
        ));
        let parsed = parse_root_rels(&minimal).unwrap_or_else(|error| panic!("{error:?}"));
        assert!(!parsed.core);
        assert!(!parsed.app);

        let cases = [
            (
                "<Foo xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"/>"
                    .to_owned(),
                format!("{ROOT_RELS_PART}: root must be a package Relationships element"),
                false,
            ),
            (
                rels("<foo/>"),
                format!("{ROOT_RELS_PART}: unexpected relationship child <foo>"),
                true,
            ),
            (
                rels(&format!(
                    "<Relationship Type=\"{REL_TYPE_OFFICE_DOCUMENT}\" Target=\"xl/workbook.xml\"/>"
                )),
                format!("{ROOT_RELS_PART}: Relationship without Id"),
                false,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_CORE_PROPERTIES, "docProps/core.xml"),
                    relationship("rId1", REL_TYPE_EXTENDED_PROPERTIES, "docProps/app.xml")
                )),
                format!("{ROOT_RELS_PART}: duplicate relationship id \"rId1\""),
                false,
            ),
            (
                rels("<Relationship Id=\"rId1\" Target=\"xl/workbook.xml\"/>"),
                format!("{ROOT_RELS_PART}: Relationship without Type"),
                false,
            ),
            (
                rels(&format!(
                    "<Relationship Id=\"rId1\" Type=\"{REL_TYPE_OFFICE_DOCUMENT}\"/>"
                )),
                format!("{ROOT_RELS_PART}: Relationship without Target"),
                false,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_OFFICE_DOCUMENT, "xl/workbook.xml")
                        .replace("/>", " TargetMode=\"External\"/>"),
                    ""
                )),
                format!("{ROOT_RELS_PART}: external relationship \"rId1\" is not supported"),
                true,
            ),
            (
                rels(&relationship(
                    "rId1",
                    REL_TYPE_OFFICE_DOCUMENT,
                    "xl/other.xml",
                )),
                format!(
                    "{ROOT_RELS_PART}: workbook part \"xl/other.xml\" is not the canonical \"xl/workbook.xml\""
                ),
                true,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_OFFICE_DOCUMENT, "xl/workbook.xml"),
                    relationship("rId2", REL_TYPE_OFFICE_DOCUMENT, "xl/workbook.xml")
                )),
                format!("{ROOT_RELS_PART}: duplicate officeDocument relationship"),
                false,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_OFFICE_DOCUMENT, "xl/workbook.xml"),
                    relationship("rId2", REL_TYPE_CORE_PROPERTIES, "docProps/custom.xml")
                )),
                format!(
                    "{ROOT_RELS_PART}: non-canonical core-properties part \"docProps/custom.xml\""
                ),
                true,
            ),
            (
                rels(&format!(
                    "{}{}",
                    relationship("rId1", REL_TYPE_OFFICE_DOCUMENT, "xl/workbook.xml"),
                    relationship(
                        "rId2",
                        REL_TYPE_EXTENDED_PROPERTIES,
                        "docProps/other.xml"
                    )
                )),
                format!(
                    "{ROOT_RELS_PART}: non-canonical extended-properties part \"docProps/other.xml\""
                ),
                true,
            ),
            (
                rels(&relationship(
                    "rId1",
                    "http://example.com/extra",
                    "extra.xml",
                )),
                format!(
                    "{ROOT_RELS_PART}: package relationship type \"http://example.com/extra\" is not supported"
                ),
                true,
            ),
            (
                rels(&relationship(
                    "rId1",
                    REL_TYPE_CORE_PROPERTIES,
                    "docProps/core.xml",
                )),
                format!("{ROOT_RELS_PART}: missing officeDocument relationship"),
                false,
            ),
        ];
        for (xml, expected, unsupported) in cases {
            let error = parse_root_rels_error(&xml);
            assert_error(&error, &expected);
            assert_eq!(error.is_unsupported(), unsupported, "{expected}");
        }
    }

    #[test]
    fn macro_content_types_are_refused_regardless_of_case() {
        for declaration in [
            r#"<Default Extension="bin" ContentType="application/vnd.ms-office.VBAPROJECT"/>"#,
            r#"<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.ms-excel.sheet.macroenabled.main+xml"/>"#,
        ] {
            let xml = content_types(&format!(
                r#"<Override PartName="/xl/workbook.xml" ContentType="{CONTENT_TYPE_WORKBOOK}"/>{declaration}"#
            ));
            assert!(matches!(
                validate_content_types(&xml),
                Err(Error::Unsupported(_))
            ));
        }
    }

    #[test]
    fn content_types_require_unique_nonempty_mapping_keys() -> Result<()> {
        let entries = minimal_entries();
        let types = read_part_utf8(&entries, CONTENT_TYPES_PART)?;
        Workbook::from_bytes(&zip_map(&entries))?;
        for extra in [
            r#"<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/xml"/>"#,
            r#"<Override PartName="/XL/WORKBOOK.XML" ContentType="application/xml"/>"#,
            r#"<Override PartName="" ContentType="application/xml"/>"#,
            r#"<Default Extension="XML" ContentType="text/xml"/>"#,
            r#"<Default Extension=" " ContentType="text/xml"/>"#,
            r#"<Default ContentType="text/xml"/>"#,
        ] {
            let xml = types.replace("</Types>", &format!("{extra}</Types>"));
            let bytes = package_with_part(CONTENT_TYPES_PART, xml.as_bytes());
            assert!(
                matches!(Workbook::from_bytes(&bytes), Err(Error::Invalid(_))),
                "{extra}"
            );
        }
        Ok(())
    }

    #[test]
    fn content_types_validation_accepts_plain_and_rejects_bad_shapes() {
        let valid = content_types(&format!(
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>"
        ));
        assert!(validate_content_types(&valid).is_ok());

        let cases = [
            (
                "<notTypes/>".to_owned(),
                format!("{CONTENT_TYPES_PART}: root must be a content-types Types element"),
                false,
            ),
            (
                content_types("<foo xmlns=\"urn:wrong\"/>"),
                format!(
                    "{CONTENT_TYPES_PART}: element <foo> is in an unsupported namespace"
                ),
                true,
            ),
            (
                content_types(&format!(
                    "<Override ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>"
                )),
                format!("{CONTENT_TYPES_PART}: Override without PartName"),
                false,
            ),
            (
                content_types("<Override PartName=\"/xl/workbook.xml\"/>"),
                format!("{CONTENT_TYPES_PART}: Override without ContentType"),
                false,
            ),
            (
                content_types(
                    "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.ms-excel.sheet.macroEnabled.main+xml\"/>",
                ),
                "macro-enabled workbook content types are not supported".to_owned(),
                true,
            ),
            (
                content_types(&format!(
                    "<Override PartName=\"/xl/workbook.xml\" ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>\
                     <Override PartName=\"/xl/workbook.xml\" ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>"
                )),
                format!("{CONTENT_TYPES_PART}: duplicate workbook Override"),
                false,
            ),
            (
                content_types("<Default Extension=\"xml\"/>"),
                format!("{CONTENT_TYPES_PART}: Default without ContentType"),
                false,
            ),
            (
                content_types(
                    "<Default Extension=\"bin\" ContentType=\"application/vnd.ms-office.vbaProject\"/>",
                ),
                "macro-enabled workbook content types are not supported".to_owned(),
                true,
            ),
            (
                content_types(&format!(
                    "<Override PartName=\"/xl/workbook.xml\" ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>\
                     <Foo/>"
                )),
                format!(
                    "{CONTENT_TYPES_PART}: element <Foo> is outside the supported content-types profile"
                ),
                true,
            ),
            (
                content_types(
                    "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/xml\"/>",
                ),
                "workbook content type \"application/xml\" is not a plain XLSX workbook"
                    .to_owned(),
                true,
            ),
            (
                content_types("<Default Extension=\"xml\" ContentType=\"application/xml\"/>"),
                format!("{CONTENT_TYPES_PART}: missing /xl/workbook.xml Override"),
                false,
            ),
        ];
        for (xml, expected, unsupported) in cases {
            let error = validate_content_types(&xml).expect_err(&expected);
            assert_error(&error, &expected);
            assert_eq!(error.is_unsupported(), unsupported, "{expected}");
        }
    }

    #[test]
    fn shared_strings_parse_valid_and_reject_profile_violations() {
        let valid = format!(
            "<sst xmlns=\"{MAIN_NS}\"><si><t>Alpha</t></si><si><t xml:space=\"preserve\"> padded </t></si><si/></sst>"
        );
        assert_eq!(
            parse_shared_strings(&valid, &Limits::default()).expect("shared strings"),
            vec!["Alpha".to_owned(), " padded ".to_owned(), String::new()]
        );

        let cases = [
            (
                "<foo xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>"
                    .to_owned(),
                format!("{SHARED_STRINGS_PART}: root must be a SpreadsheetML sst element"),
                false,
            ),
            (
                main_xml("<extLst/>")
                    .replace("<root", "<sst")
                    .replace("</root>", "</sst>"),
                format!("{SHARED_STRINGS_PART}: element <extLst> is outside the supported profile"),
                true,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si foo=\"1\"><t>x</t></si></sst>"),
                format!("{SHARED_STRINGS_PART}: unexpected attribute \"foo\""),
                true,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si><t>a</t><t>b</t></si></sst>"),
                format!("{SHARED_STRINGS_PART}: shared string has two <t> elements"),
                false,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si><r><t>x</t></r></si></sst>"),
                format!(
                    "{SHARED_STRINGS_PART}: rich-text or phonetic shared strings are not supported"
                ),
                true,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si><phoneticPr fontId=\"1\"/></si></sst>"),
                format!(
                    "{SHARED_STRINGS_PART}: rich-text or phonetic shared strings are not supported"
                ),
                true,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si><foo/></si></sst>"),
                format!("{SHARED_STRINGS_PART}: shared string child <foo> is not supported"),
                true,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si><t foo=\"1\">x</t></si></sst>"),
                format!("{SHARED_STRINGS_PART}: <t> attribute \"foo\" is not supported"),
                true,
            ),
            (
                format!("<sst xmlns=\"{MAIN_NS}\"><si><t><nested/></t></si></sst>"),
                format!("{SHARED_STRINGS_PART}: nested element <nested> is not supported"),
                true,
            ),
        ];
        for (xml, expected, unsupported) in cases {
            let error = parse_shared_strings(&xml, &Limits::default()).expect_err(&expected);
            assert_error(&error, &expected);
            assert_eq!(error.is_unsupported(), unsupported, "{expected}");
        }

        let limited = format!("<sst xmlns=\"{MAIN_NS}\"><si><t>a</t></si><si><t>b</t></si></sst>");
        let limits = Limits {
            max_cells: 1,
            ..Limits::default()
        };
        let error = parse_shared_strings(&limited, &limits).expect_err("shared string limit");
        assert!(matches!(error, Error::LimitExceeded(_)));
        assert_eq!(
            error.to_string(),
            "spreadsheet limit exceeded: shared strings table exceeds the cell bound"
        );
    }

    #[test]
    fn inline_strings_and_layout_validators_cover_errors() {
        fn with_root<T>(xml: String, body: impl FnOnce(roxmltree::Node<'_, '_>) -> T) -> T {
            let document = parse_xml(&xml, "test").expect("xml");
            body(document.root_element())
        }

        assert_eq!(
            with_root(format!("<is xmlns=\"{MAIN_NS}\"><t>hi</t></is>"), |root| {
                parse_inline_string(root, "ctx")
            },)
            .expect("inline"),
            "hi"
        );
        assert_eq!(
            with_root(format!("<is xmlns=\"{MAIN_NS}\"/>"), |root| {
                parse_inline_string(root, "ctx")
            })
            .expect("empty inline"),
            ""
        );
        assert_eq!(
            with_root(
                format!("<is xmlns=\"{MAIN_NS}\"><t>a</t><t>b</t></is>"),
                |root| parse_inline_string(root, "ctx"),
            )
            .expect_err("two t")
            .to_string(),
            "invalid spreadsheet package: ctx: inline string has two <t> elements"
        );
        assert_eq!(
            with_root(
                format!("<is xmlns=\"{MAIN_NS}\"><r><t>x</t></r></is>"),
                |root| parse_inline_string(root, "ctx"),
            )
            .expect_err("rich text")
            .to_string(),
            "unsupported spreadsheet content (keep the original): ctx: rich-text inline strings are not supported"
        );
        assert!(with_root(
            format!("<is xmlns=\"{MAIN_NS}\"><phoneticPr/></is>"),
            |root| parse_inline_string(root, "ctx"),
        )
        .is_err());
        assert_eq!(
            with_root(
                format!("<is xmlns=\"{MAIN_NS}\"><foo/></is>"),
                |root| parse_inline_string(root, "ctx"),
            )
            .expect_err("unknown child")
            .to_string(),
            "unsupported spreadsheet content (keep the original): ctx: inline string child <foo> is not supported"
        );
        assert_eq!(
            with_root(
                format!("<is xmlns=\"{MAIN_NS}\" foo=\"1\"/>"),
                |root| parse_inline_string(root, "ctx"),
            )
            .expect_err("attrs")
            .to_string(),
            "unsupported spreadsheet content (keep the original): ctx: unexpected attribute \"foo\""
        );

        let styles = StyleTable::parse(None).expect("styles");
        assert!(with_root(
            format!("<mergeCells xmlns=\"{MAIN_NS}\"><mergeCell ref=\"A1:B2\"/></mergeCells>"),
            |root| validate_merge_cells(root, &styles, "ctx"),
        )
        .is_ok());
        assert_eq!(
            with_root(
                format!("<mergeCells xmlns=\"{MAIN_NS}\"><foo/></mergeCells>"),
                |root| validate_merge_cells(root, &styles, "ctx"),
            )
            .expect_err("bad child")
            .to_string(),
            "unsupported spreadsheet content (keep the original): ctx: mergeCells child <foo> is not supported"
        );
        for (inner, expected) in [
            (
                "<mergeCell/>",
                "invalid spreadsheet package: ctx: mergeCell without ref",
            ),
            (
                "<mergeCell ref=\"A1\"/>",
                "invalid spreadsheet package: ctx: mergeCell ref \"A1\" is not a range",
            ),
            (
                "<mergeCell ref=\"??:A1\"/>",
                "invalid spreadsheet package: ctx: invalid mergeCell ref \"??:A1\"",
            ),
            (
                "<mergeCell ref=\"A1:??\"/>",
                "invalid spreadsheet package: ctx: invalid mergeCell ref \"A1:??\"",
            ),
            (
                "<mergeCell ref=\"A2:A1\"/>",
                "invalid spreadsheet package: ctx: mergeCell ref \"A2:A1\" is reversed",
            ),
            (
                "<mergeCell ref=\"B1:A1\"/>",
                "invalid spreadsheet package: ctx: mergeCell ref \"B1:A1\" is reversed",
            ),
        ] {
            let error = with_root(
                format!("<mergeCells xmlns=\"{MAIN_NS}\">{inner}</mergeCells>"),
                |root| validate_merge_cells(root, &styles, "ctx"),
            )
            .expect_err(expected);
            assert_eq!(error.to_string(), expected);
        }

        assert!(with_root(
            format!("<cols xmlns=\"{MAIN_NS}\"><col style=\"0\"/><col/></cols>"),
            |root| validate_cols(root, &styles, "ctx"),
        )
        .is_ok());
        assert_eq!(
            with_root(
                format!("<cols xmlns=\"{MAIN_NS}\"><foo/></cols>"),
                |root| validate_cols(root, &styles, "ctx"),
            )
            .expect_err("bad child")
            .to_string(),
            "unsupported spreadsheet content (keep the original): ctx: cols child <foo> is not supported"
        );
        assert_eq!(
            with_root(
                format!("<cols xmlns=\"{MAIN_NS}\"><col style=\"abc\"/></cols>"),
                |root| validate_cols(root, &styles, "ctx"),
            )
            .expect_err("bad style")
            .to_string(),
            "invalid spreadsheet package: ctx: invalid unsigned integer \"abc\""
        );
        assert_eq!(
            with_root(
                format!("<cols xmlns=\"{MAIN_NS}\"><col style=\"9\"/></cols>"),
                |root| validate_cols(root, &styles, "ctx"),
            )
            .expect_err("missing style")
            .to_string(),
            "invalid spreadsheet package: ctx: col style index 9 does not exist"
        );
    }

    #[test]
    fn parse_sheet_covers_layout_and_error_branches() {
        let mut total_cells = 0usize;
        let document_styles = StyleTable::parse(None).expect("styles");
        let sheet = concat!(
            "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xml:lang=\"en\">",
            "<sheetPr><tabColor rgb=\"FF000000\"/></sheetPr>",
            "<dimension ref=\"A1:B2\"/>",
            "<sheetViews><sheetView workbookViewId=\"0\"/></sheetViews>",
            "<sheetFormatPr defaultRowHeight=\"15\"/>",
            "<cols><col min=\"1\" max=\"1\" width=\"10\"/></cols>",
            "<sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>hi</t></is></c></row></sheetData>",
            "<mergeCells count=\"1\"><mergeCell ref=\"A1:B1\"/></mergeCells>",
            "<printOptions horizontalCentered=\"1\"/>",
            "<pageMargins left=\"1\"/>",
            "<pageSetup orientation=\"portrait\"/>",
            "<headerFooter><oddHeader>x</oddHeader></headerFooter>",
            "</worksheet>"
        );
        let (rows, layout) = parse_sheet_with_styles(sheet, &document_styles, &Limits::default())
            .expect("valid sheet");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[&1].cells[&1].value, CellValue::Text("hi".to_owned()));
        let before: Vec<&str> = layout.before_data.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            before,
            vec!["sheetPr", "sheetViews", "sheetFormatPr", "cols"]
        );
        let after: Vec<&str> = layout.after_data.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            after,
            vec![
                "mergeCells",
                "printOptions",
                "pageMargins",
                "pageSetup",
                "headerFooter"
            ]
        );
        assert!(layout
            .root_attrs
            .contains(&("xml:lang".to_owned(), "en".to_owned())));
        let _ = total_cells;
        total_cells += 1;
        assert_eq!(total_cells, 1);

        let cases = [
            (
                format!("<foo xmlns=\"{MAIN_NS}\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: root must be a SpreadsheetML worksheet".to_owned(),
            ),
            (
                format!("<x:worksheet xmlns:x=\"{MAIN_NS}\"><sheetData/></x:worksheet>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: prefixed or non-canonical root <x:worksheet> is not supported".to_owned(),
            ),
            (
                format!("<worksheet xmlns=\"{MAIN_NS}\" foo=\"1\"><sheetData/></worksheet>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: unexpected unprefixed root attribute \"foo\"".to_owned(),
            ),
            (
                worksheet_xml("<dimension/><dimension/><sheetData/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: duplicate <dimension>".to_owned(),
            ),
            (
                worksheet_xml("<sheetData/><sheetData/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: duplicate <sheetData>".to_owned(),
            ),
            (
                worksheet_xml("<sheetData/>").replace("</worksheet>", "<sheetProtection sheet=\"1\"/></worksheet>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: protected worksheets are not supported for editing".to_owned(),
            ),
            (
                worksheet_xml("<sheetData/><extLst/>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: worksheet element <extLst> is outside the supported profile".to_owned(),
            ),
            (
                worksheet_xml(""),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: missing <sheetData>".to_owned(),
            ),
            (
                worksheet_xml("<cols><foo/></cols><sheetData/>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: cols child <foo> is not supported".to_owned(),
            ),
            (
                worksheet_xml("<cols><col style=\"abc\"/></cols><sheetData/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid unsigned integer \"abc\"".to_owned(),
            ),
            (
                worksheet_xml("<cols><col style=\"9\"/></cols><sheetData/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: col style index 9 does not exist".to_owned(),
            ),
            (
                worksheet_xml("<mergeCells><mergeCell ref=\"??:A1\"/></mergeCells><sheetData/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid mergeCell ref \"??:A1\"".to_owned(),
            ),
            (
                worksheet_xml("<mergeCells><foo/></mergeCells><sheetData/>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: mergeCells child <foo> is not supported".to_owned(),
            ),
        ];
        for (xml, expected) in cases {
            let error = parse_sheet_xml(&xml).expect_err(&expected);
            assert_eq!(error.to_string(), expected);
        }

        for name in [
            "sheetPr",
            "sheetViews",
            "sheetFormatPr",
            "cols",
            "mergeCells",
            "printOptions",
            "pageMargins",
            "pageSetup",
            "headerFooter",
        ] {
            let xml = worksheet_xml(&format!("<{name}/><{name}/><sheetData/>"));
            let error = parse_sheet_xml(&xml).expect_err("duplicate layout");
            assert_eq!(
                error.to_string(),
                format!(
                    "invalid spreadsheet package: xl/worksheets/sheet1.xml: duplicate <{name}>"
                )
            );
        }

        for name in [
            "sheetPr",
            "sheetViews",
            "sheetFormatPr",
            "cols",
            "printOptions",
            "pageMargins",
            "pageSetup",
            "headerFooter",
        ] {
            let xml = worksheet_xml(&format!(
                "<{name} xmlns:r=\"{OFFICE_REL_NS}\"><x r:id=\"rId1\"/></{name}><sheetData/>"
            ));
            let error = parse_sheet_xml(&xml).expect_err("relationship attr");
            assert_eq!(
                error.to_string(),
                format!(
                    "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: <{name}> contains a relationship reference that would dangle"
                )
            );
        }
    }

    #[test]
    fn cell_payloads_reject_ambiguous_values_and_unsupported_blank_types() -> Result<()> {
        for payload in ["<v>42</v><is><t>a</t></is>", "<is><t>a</t></is><v>42</v>"] {
            let xml = worksheet_rows(&format!(r#"<row><c t="inlineStr">{payload}</c></row>"#));
            assert!(matches!(parse_sheet_xml(&xml), Err(Error::Invalid(_))));
        }
        for kind in ["d", "unknown"] {
            let xml = worksheet_rows(&format!(r#"<row><c t="{kind}"/></row>"#));
            assert!(matches!(parse_sheet_xml(&xml), Err(Error::Unsupported(_))));
        }
        let (rows, _) = parse_sheet_xml(&worksheet_rows(r#"<row><c t="n"/></row>"#))?;
        assert_eq!(rows[&1].cells[&1].value, CellValue::Empty);
        Ok(())
    }

    #[test]
    fn parse_sheet_data_and_cell_covers_row_and_cell_errors() {
        let cases = [
            (
                worksheet_xml("<sheetData foo=\"1\"/>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: unexpected attribute \"foo\"",
            ),
            (
                worksheet_xml("<sheetData><foo/></sheetData>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: sheetData child <foo> is not supported",
            ),
            (
                worksheet_rows("<row r=\"abc\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid unsigned integer \"abc\"",
            ),
            (
                worksheet_rows("<row r=\"0\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: row 0 is outside the Excel grid",
            ),
            (
                worksheet_rows("<row r=\"1048577\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: row 1048577 is outside the Excel grid",
            ),
            (
                worksheet_rows("<row r=\"1048576\"/><row/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: row index overflow",
            ),
            (
                worksheet_rows("<row r=\"2\"/><row r=\"1\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: rows must be strictly ascending (row 1 after 2)",
            ),
            (
                worksheet_rows("<row r=\"1\" s=\"abc\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid unsigned integer \"abc\"",
            ),
            (
                worksheet_rows("<row r=\"1\" s=\"9\"/>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: row style index 9 does not exist",
            ),
            (
                worksheet_rows(
                    "<x:row xmlns:x=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" r=\"1\"/>"
                ),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: prefixed or non-canonical row tag <x:row> is not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><foo/></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: row child <foo> is not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><v>1</v></c><c r=\"A1\"><v>2</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: duplicate cell in row 1, column 1",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" foo=\"1\"/></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: cell attribute \"foo\" is outside the supported profile",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" xmlns:x=\"urn:x\" x:foo=\"1\"/></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: namespaced cell attributes are outside the supported profile",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A0\"/></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid cell reference \"A0\"",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A2\"/></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: cell \"A2\" is inside row 1",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"XFD1\"><v>1</v></c><c><v>2</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: column index overflow",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" s=\"abc\"/></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid unsigned integer \"abc\"",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" s=\"9\"/></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: cell style index 9 does not exist",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f>1</f><f>2</f></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: cell has two <f> elements",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><v>1</v><v>2</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: cell has two <v> elements",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><is><t>a</t></is><is><t>b</t></is></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: cell has two <is> elements",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><foo/></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: cell child <foo> is not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f>1</f><is><t>x</t></is></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: formula cells with inline strings are not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f foo=\"1\">1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: formula attribute \"foo\" is not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f xmlns:x=\"urn:x\" x:foo=\"1\">1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: namespaced formula attributes are not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f t=\"shared\">1</f></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: shared formula without si",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f t=\"dataTable\">1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: formula type \"dataTable\" is not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f ref=\"A1:B2\">1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: normal formulas cannot have a ref",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f t=\"array\" ref=\"B2:C3\">1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: array formula ref \"B2:C3\" does not start at anchor A1",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f t=\"array\" ref=\"B2:A1\">1</f></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: array formula ref \"B2:A1\" is reversed",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f t=\"array\" ref=\"A1:B2\">Sheet1:Sheet2!A1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): 3D sheet references in formulas are not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f t=\"array\" ref=\"A1:B2\">[Book.xlsx]Sheet1!A1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): external workbook and structured references in formulas are not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"s\"><f>1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: formula cell type \"s\" is not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f>   </f></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: empty formula cell",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><f>Missing!A1</f></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: formula references unknown worksheet \"Missing\"",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><v>abc</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid numeric cell value \"abc\"",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><v>NaN</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: numeric cell value must be finite",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"s\"><v>abc</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: invalid shared-string index \"abc\"",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"s\"><v>9</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: shared-string index 9 is out of range",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"b\"><v>2</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: boolean cell value \"2\" is not 0 or 1",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"e\"><v>#BOGUS!</v></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: error literal \"#BOGUS!\" is outside the supported set",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><v>x</v></c></row>"),
                "invalid spreadsheet package: xl/worksheets/sheet1.xml: inlineStr cell without <is>",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"zzz\"><v>x</v></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: cell type t=\"zzz\" is outside the supported profile",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"d\"><v>2026-01-01</v></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: ISO 8601 date cells (t=\"d\") are not supported",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\" t=\"n\"><is><t>x</t></is></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: inline string cell has type Some(\"n\")",
            ),
            (
                worksheet_rows("<row r=\"1\"><c r=\"A1\"><v foo=\"1\">2</v></c></row>"),
                "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: unexpected attribute \"foo\"",
            ),
        ];
        for (xml, expected) in cases {
            let error = parse_sheet_xml(&xml).expect_err(expected);
            assert_eq!(error.to_string(), expected);
        }

        let long_formula = format!(
            "<worksheet xmlns=\"{MAIN_NS}\"><sheetData><row r=\"1\"><c r=\"A1\"><f>{}</f></c></row></sheetData></worksheet>",
            "A".repeat(MAX_FORMULA_CHARS + 1)
        );
        let error = parse_sheet_xml(&long_formula).expect_err("overlong formula");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): xl/worksheets/sheet1.xml: formula exceeds 8192 characters"
        );

        let limits = Limits {
            max_cells: 0,
            ..Limits::default()
        };
        let styles = StyleTable::parse(None).expect("styles");
        let error = parse_sheet_with_styles(
            &worksheet_rows("<row r=\"1\"><c r=\"A1\"/></row>"),
            &styles,
            &limits,
        )
        .expect_err("cell limit");
        assert!(matches!(error, Error::LimitExceeded(_)));
        assert_eq!(
            error.to_string(),
            "spreadsheet limit exceeded: workbook exceeds 0 explicit cells"
        );

        let valid_rows = worksheet_rows(concat!(
            "<row r=\"1\">",
            "<c r=\"A1\"><f t=\"normal\">1+1</f><v>2</v></c>",
            "<c r=\"B1\" t=\"str\"><f>First!A1</f><v>Alpha</v></c>",
            "<c r=\"C1\" t=\"b\"><f>TRUE()</f><v>0</v></c>",
            "<c r=\"D1\" t=\"e\"><f>1/0</f><v>#DIV/0!</v></c>",
            "<c r=\"E1\"><f>1</f><v></v></c>",
            "<c r=\"F1\" t=\"inlineStr\"><is><t>hi</t></is></c>",
            "<c r=\"G1\" t=\"s\"><v>1</v></c>",
            "<c r=\"H1\" t=\"str\"><v>plain</v></c>",
            "<c r=\"I1\" t=\"b\"><v>0</v></c>",
            "<c r=\"J1\" t=\"e\"><v>#N/A</v></c>",
            "<c r=\"K1\"><v>   </v></c>",
            "<c r=\"L1\"/>",
            "<c r=\"M1\" s=\"0\"/>",
            "</row>"
        ));
        let (rows, _) = parse_sheet_xml(&valid_rows).expect("valid cells");
        let row = &rows[&1];
        assert_eq!(row.cells[&1].formula.as_deref(), Some("1+1"));
        assert_eq!(row.cells[&1].cached, Some(CellValue::Number(2.0)));
        assert_eq!(
            row.cells[&2].cached,
            Some(CellValue::Text("Alpha".to_owned()))
        );
        assert_eq!(row.cells[&3].cached, Some(CellValue::Boolean(false)));
        assert_eq!(
            row.cells[&4].cached,
            Some(CellValue::Error("#DIV/0!".to_owned()))
        );
        assert_eq!(row.cells[&5].cached, None);
        assert_eq!(row.cells[&6].value, CellValue::Text("hi".to_owned()));
        assert_eq!(row.cells[&7].value, CellValue::Text("Beta".to_owned()));
        assert_eq!(row.cells[&8].value, CellValue::Text("plain".to_owned()));
        assert_eq!(row.cells[&9].value, CellValue::Boolean(false));
        assert_eq!(row.cells[&10].value, CellValue::Error("#N/A".to_owned()));
        assert_eq!(row.cells[&11].value, CellValue::Empty);
        assert_eq!(row.cells[&12].value, CellValue::Empty);
        assert_eq!(row.cells[&13].value, CellValue::Empty);
        assert_eq!(row.cells[&13].style, Some(0));

        let mut date_styles = StyleTable::parse(None).expect("styles");
        let date_style = date_styles
            .register_format(&CellFormat::number_format("yyyy-mm-dd"))
            .expect("date format");
        let date_xml = worksheet_rows(&format!(
            "<row r=\"1\"><c r=\"A1\" s=\"{date_style}\"><v>46379</v></c></row>"
        ));
        let (rows, _) = parse_sheet_with_styles(&date_xml, &date_styles, &Limits::default())
            .expect("date cell");
        assert_eq!(
            rows[&1].cells[&1].value,
            CellValue::Date(ExcelDate::from_serial(46_379.0).expect("serial"))
        );
    }

    #[test]
    fn parse_formula_cache_covers_all_types_and_errors() {
        assert_eq!(
            parse_formula_cache_xml("<v> 42 </v>", None).expect("number"),
            Some(CellValue::Number(42.0))
        );
        assert_eq!(
            parse_formula_cache_xml("<v>2</v>", Some("n")).expect("number explicit"),
            Some(CellValue::Number(2.0))
        );
        assert_eq!(
            parse_formula_cache_xml("<v>  </v>", None).expect("empty"),
            None
        );
        assert_eq!(
            parse_formula_cache_xml("<v>hi</v>", Some("str")).expect("text"),
            Some(CellValue::Text("hi".to_owned()))
        );
        assert_eq!(
            parse_formula_cache_xml("<v>1</v>", Some("b")).expect("bool"),
            Some(CellValue::Boolean(true))
        );
        assert_eq!(
            parse_formula_cache_xml("<v>#N/A</v>", Some("e")).expect("error"),
            Some(CellValue::Error("#N/A".to_owned()))
        );
        let error = parse_formula_cache_xml("<v>abc</v>", None).expect_err("bad cached number");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: p: invalid cached numeric value \"abc\""
        );
        let error =
            parse_formula_cache_xml("<v>NaN</v>", None).expect_err("non-finite cached number");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: p: cached numeric value must be finite"
        );
        let error = parse_formula_cache_xml("<v>2</v>", Some("b")).expect_err("bad cached bool");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: p: boolean cell value \"2\" is not 0 or 1"
        );
        let error =
            parse_formula_cache_xml("<v>#BOGUS!</v>", Some("e")).expect_err("bad cached error");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): p: cached error literal \"#BOGUS!\" is outside the supported set"
        );
        let error = parse_formula_cache_xml("<v>x</v>", Some("inlineStr"))
            .expect_err("unsupported cache type");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): p: cached formula value type \"inlineStr\" is not supported"
        );
        let error = parse_formula_cache_xml("<v foo=\"1\">1</v>", None)
            .expect_err("unexpected cached attr");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): p: unexpected attribute \"foo\""
        );
        let error =
            parse_formula_cache_xml("<v><nested/></v>", None).expect_err("nested cached element");
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): p: nested element <nested> is not supported"
        );
    }

    #[test]
    fn sheet_limit_precedes_name_and_relationship_validation() {
        let limits = Limits {
            max_sheets: 1,
            ..Limits::default()
        };
        let xml = workbook_xml(
            r#"<sheets><sheet name="First" sheetId="1" r:id="rId1"/>
            <sheet name="first" sheetId="2" r:id="missing"/></sheets>"#,
        );
        assert!(matches!(
            parse_workbook_xml(&xml, &worksheet_rels_map(), &limits),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(parse_book(&xml), Err(Error::Invalid(_))));
    }

    #[test]
    fn workbook_xml_covers_metadata_and_sheet_errors() {
        let valid = workbook_xml(concat!(
            "<fileVersion appName=\"xl\"/>",
            "<workbookPr date1904=\"0\"/>",
            "<workbookProtection/>",
            "<bookViews><workbookView activeTab=\"1\" firstSheet=\"0\"/></bookViews>",
            "<sheets>",
            "<sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\" state=\"visible\"/>",
            "<sheet name=\"Second\" sheetId=\"2\" r:id=\"rId2\"/>",
            "</sheets>",
            "<definedNames><definedName name=\"Total\">First!$A$1</definedName></definedNames>",
            "<calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/>",
        ));
        let (meta, sheets, active) = parse_book(&valid).unwrap_or_else(|error| panic!("{error:?}"));
        assert_eq!(
            meta.file_version.as_deref(),
            Some("<fileVersion appName=\"xl\"/>")
        );
        assert_eq!(
            meta.workbook_pr.as_deref(),
            Some("<workbookPr date1904=\"0\"/>")
        );
        assert_eq!(
            meta.workbook_protection.as_deref(),
            Some("<workbookProtection/>")
        );
        assert_eq!(
            meta.book_view_attrs,
            Some(vec![("firstSheet".to_owned(), "0".to_owned())])
        );
        assert!(meta.defined_names.is_some());
        assert_eq!(
            meta.calc_pr,
            Some(vec![
                ("calcId".to_owned(), "191029".to_owned()),
                ("fullCalcOnLoad".to_owned(), "1".to_owned())
            ])
        );
        assert_eq!(active, 1);
        assert_eq!(sheets.len(), 2);
        assert_eq!(sheets[0].name, "First");
        assert_eq!(sheets[1].part, "xl/worksheets/sheet2.xml");

        let cases = [
            (
                "<foo/>".to_owned(),
                format!("{WORKBOOK_PART}: root must be a SpreadsheetML workbook"),
            ),
            (
                "<x:workbook xmlns:x=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>".to_owned(),
                format!("{WORKBOOK_PART}: prefixed or non-canonical root <x:workbook> is not supported"),
            ),
            (
                "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" foo=\"1\"/>".to_owned(),
                format!("{WORKBOOK_PART}: unexpected unprefixed root attribute \"foo\""),
            ),
            (
                workbook_xml("<fileVersion/><fileVersion/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: duplicate <fileVersion>"),
            ),
            (
                workbook_xml("<workbookPr/><workbookPr/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: duplicate <workbookPr>"),
            ),
            (
                workbook_xml("<workbookPr date1904=\"maybe\"/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: invalid date1904 value \"maybe\""),
            ),
            (
                workbook_xml("<workbookPr><foo/></workbookPr><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: <workbookPr> child elements are not supported"),
            ),
            (
                workbook_xml("<workbookProtection/><workbookProtection/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: duplicate <workbookProtection>"),
            ),
            (
                workbook_xml("<workbookProtection lockStructure=\"1\"/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                "workbook protection is not supported for editing".to_owned(),
            ),
            (
                workbook_xml("<workbookProtection><foo/></workbookProtection><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                "workbook protection is not supported for editing".to_owned(),
            ),
            (
                workbook_xml("<bookViews><workbookView/></bookViews><bookViews><workbookView/></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: duplicate <bookViews>"),
            ),
            (
                workbook_xml("<bookViews></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: expected exactly one <workbookView>, found 0"),
            ),
            (
                workbook_xml("<bookViews><foo/></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: <bookViews> child <foo> is not supported"),
            ),
            (
                workbook_xml("<bookViews><workbookView><foo/></workbookView></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: <workbookView> child elements are not supported"),
            ),
            (
                workbook_xml("<bookViews><workbookView xmlns:x=\"urn:x\" x:foo=\"1\"/></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: namespaced workbookView attribute \"foo\" is not supported"),
            ),
            (
                workbook_xml("<bookViews><workbookView activeTab=\"abc\"/></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: invalid unsigned integer \"abc\""),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets><sheets/>"),
                format!("{WORKBOOK_PART}: duplicate <sheets>"),
            ),
            (
                workbook_xml("<sheets><foo/></sheets>"),
                format!("{WORKBOOK_PART}: <sheets> child <foo> is not supported"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\" foo=\"1\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet attribute \"foo\" is not supported"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\" xmlns:x=\"urn:x\" x:foo=\"1\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet attribute \"foo\" is not supported"),
            ),
            (
                workbook_xml("<sheets><sheet sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet without a name"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"bad/name\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                "invalid spreadsheet package: worksheet name \"bad/name\" contains a character Excel forbids".to_owned(),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/><sheet name=\"first\" sheetId=\"2\" r:id=\"rId2\"/></sheets>"),
                format!("{WORKBOOK_PART}: duplicate worksheet name \"first\""),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\" state=\"hidden\"/></sheets>"),
                "worksheet \"First\" has state \"hidden\"; hidden sheets are not supported".to_owned(),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet \"First\" has no sheetId"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"abc\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: invalid unsigned integer \"abc\""),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"0\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet \"First\" has sheetId 0"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/><sheet name=\"Second\" sheetId=\"1\" r:id=\"rId2\"/></sheets>"),
                format!("{WORKBOOK_PART}: duplicate sheetId 1"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet \"First\" has no r:id"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId9\"/></sheets>"),
                format!("{WORKBOOK_PART}: sheet \"First\" references missing connection \"rId9\""),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/><sheet name=\"Second\" sheetId=\"2\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: worksheet part \"xl/worksheets/sheet1.xml\" is used by two sheets"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets><definedNames/><definedNames/>"),
                format!("{WORKBOOK_PART}: duplicate <definedNames>"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets><definedNames><foo/></definedNames>"),
                format!("{WORKBOOK_PART}: definedNames child <foo> is not supported"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets><definedNames><definedName name=\"x\" localSheetId=\"abc\">First!$A$1</definedName></definedNames>"),
                format!("{WORKBOOK_PART}: invalid definedName localSheetId \"abc\""),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets><calcPr/><calcPr/>"),
                format!("{WORKBOOK_PART}: duplicate <calcPr>"),
            ),
            (
                workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets><calcPr><foo/></calcPr>"),
                format!("{WORKBOOK_PART}: <calcPr> child elements are not supported"),
            ),
            (
                workbook_xml("<externalReferences/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                "external workbook references are not supported".to_owned(),
            ),
            (
                workbook_xml("<extLst/><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: workbook element <extLst> is outside the supported profile"),
            ),
            (
                workbook_xml("<calcPr calcId=\"1\"/>"),
                format!("{WORKBOOK_PART}: missing <sheets>"),
            ),
            (
                workbook_xml("<sheets></sheets>"),
                format!("{WORKBOOK_PART}: workbook must contain at least one worksheet"),
            ),
            (
                workbook_xml("<bookViews><workbookView activeTab=\"5\"/></bookViews><sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
                format!("{WORKBOOK_PART}: activeTab 5 is outside 0..1"),
            ),
        ];
        for (xml, expected) in cases {
            let error = parse_book_error(&xml);
            assert_error(&error, &expected);
        }

        let limits = Limits {
            max_sheets: 0,
            ..Limits::default()
        };
        let error = match parse_workbook_xml(
            &workbook_xml("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>"),
            &worksheet_rels_map(),
            &limits,
        ) {
            Ok(_) => panic!("expected sheet limit"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::LimitExceeded(_)));
        assert_eq!(
            error.to_string(),
            "spreadsheet limit exceeded: workbook has 1 sheets; limit is 0"
        );
    }

    #[test]
    fn read_workbook_covers_package_and_zip_boundary_errors() {
        let minimal = zip_map(&minimal_entries());
        let workbook = read_workbook(&minimal, &Limits::default()).expect("minimal workbook");
        assert_eq!(workbook.sheets.len(), 1);
        assert_eq!(workbook.sheets[0].name, "First");
        assert_eq!(
            workbook.sheets[0].rows[&1].cells[&1].value,
            CellValue::Text("Hello".to_owned())
        );

        let bad_utf8 = package_with_part("xl/worksheets/sheet1.xml", &[0xFF, 0xFE]);
        let error = read_workbook(&bad_utf8, &Limits::default()).expect_err("non-utf8 worksheet");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: package part xl/worksheets/sheet1.xml is not valid UTF-8"
        );

        let mut with_directory = minimal_entries();
        with_directory.insert("folder/".to_owned(), Vec::new());
        let with_directory = zip_map(&with_directory);
        assert!(read_workbook(&with_directory, &Limits::default()).is_ok());

        let encrypted = forge_encrypted_flag(&minimal, WORKBOOK_PART);
        let error = read_workbook(&encrypted, &Limits::default()).expect_err("encrypted entry");
        assert!(error.is_invalid(), "{error:?}");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: cannot read ZIP entry 3: unsupported Zip archive: Password required to decrypt file"
        );

        let base = minimal_entries();
        let workbook_rels = std::str::from_utf8(&base[WORKBOOK_RELS_PART]).expect("utf8 rels");
        let extra_rel = format!(
            "{}{}</Relationships>",
            workbook_rels.trim_end_matches("</Relationships>"),
            relationship("rId9", REL_TYPE_WORKSHEET, "worksheets/sheet2.xml")
        );
        let with_unused = zip_map(&replace_text(&base, WORKBOOK_RELS_PART, &extra_rel));
        let error = read_workbook(&with_unused, &Limits::default())
            .expect_err("unreferenced worksheet relationship");
        assert!(error.is_unsupported());
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): unreferenced worksheet relationship \"rId9\" points at Some(\"xl/worksheets/sheet2.xml\")"
        );

        let theme_rel = format!(
            "{}{}</Relationships>",
            workbook_rels.trim_end_matches("</Relationships>"),
            relationship("rId9", REL_TYPE_THEME, "theme/theme1.xml")
        );
        let with_missing_theme = zip_map(&replace_text(&base, WORKBOOK_RELS_PART, &theme_rel));
        let error = read_workbook(&with_missing_theme, &Limits::default())
            .expect_err("referenced missing theme");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: package part \"xl/theme/theme1.xml\" is referenced but missing"
        );

        let mut entries = minimal_entries();
        entries.insert(WORKBOOK_RELS_PART.to_owned(), theme_rel.into_bytes());
        entries.insert("xl/theme/theme1.xml".to_owned(), vec![0xFF, 0xFE]);
        let with_bad_theme = zip_map(&entries);
        let error = read_workbook(&with_bad_theme, &Limits::default()).expect_err("bad theme utf8");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: theme part \"xl/theme/theme1.xml\" is not UTF-8"
        );
    }
}
