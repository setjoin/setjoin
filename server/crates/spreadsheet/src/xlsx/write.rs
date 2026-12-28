//! Deterministic XLSX writer for the explicit C01 support profile.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};

use zip::write::SimpleFileOptions;

use super::{
    is_canonical_worksheet_part, is_theme_part, sheet_rels_part, APP_PART, CONTENT_TYPES_PART,
    CONTENT_TYPE_APP, CONTENT_TYPE_CORE, CONTENT_TYPE_SHARED_STRINGS, CONTENT_TYPE_STYLES,
    CONTENT_TYPE_TABLE, CONTENT_TYPE_THEME, CONTENT_TYPE_WORKBOOK, CONTENT_TYPE_WORKSHEET,
    CORE_PART, REL_TYPE_CORE_PROPERTIES, REL_TYPE_EXTENDED_PROPERTIES, REL_TYPE_OFFICE_DOCUMENT,
    REL_TYPE_SHARED_STRINGS, REL_TYPE_STYLES, REL_TYPE_TABLE, REL_TYPE_THEME, REL_TYPE_WORKSHEET,
    ROOT_RELS_PART, SHARED_STRINGS_PART, STYLES_PART, WORKBOOK_PART, WORKBOOK_RELS_PART,
};
use crate::address::CellAddr;
use crate::charts::package as charts;
use crate::collab::package as annotations;
use crate::conditional_format::{serialize_conditional_formatting, CfStyle, ConditionalFormatRule};
use crate::error::{Error, Result};
use crate::formula::{scan_sheet_references, sheet_names_equal};
use crate::model::{Cell, Row, Sheet, Workbook, MAX_FORMULA_CHARS};
use crate::pivot::package as pivots;
use crate::table::{serialize_table_xml, validate_tables, TableDef};
use crate::validation::{serialize_data_validations, DataValidationRule};
use crate::value::{is_xml_safe_text, validate_text, CellValue};
use crate::xml::{
    escape_attr, escape_text, set_attr, CONTENT_TYPES_NS, MAIN_NS, OFFICE_REL_NS, REL_NS,
};

fn format_number(number: f64) -> String {
    // Rust's Display form is the shortest round-tripping decimal form.
    number.to_string()
}

/// Protect literal SpreadsheetML escape tokens before XML escaping. Scan
/// only the original underscores, including one shared by adjacent tokens.
fn escape_cell_text(text: &str) -> String {
    let mut out = String::new();
    let mut start = 0;
    for (index, _) in text.match_indices('_') {
        if matches!(
            text.as_bytes().get(index..index + 7),
            Some([b'_', b'x' | b'X', digits @ .., b'_']) if digits.iter().all(u8::is_ascii_hexdigit)
        ) {
            out.push_str(&escape_text(&text[start..index]));
            out.push_str("_x005F_");
            start = index + 1;
        }
    }
    if start == 0 {
        return escape_text(text);
    }
    out.push_str(&escape_text(&text[start..]));
    out
}

fn extended_error(value: &CellValue) -> bool {
    matches!(value, CellValue::Error(literal) if !matches!(
        literal.as_str(),
        "#NULL!" | "#DIV/0!" | "#VALUE!" | "#REF!" | "#NAME?" | "#NUM!" | "#N/A"
    ))
}

#[derive(Clone, Copy)]
enum CachePolicy {
    Drop,
    Standard,
    ManualImport,
}

fn cell_start(address: CellAddr, style: Option<u32>) -> String {
    let mut open = format!("<c r=\"{}\"", address.to_a1());
    if let Some(style) = style {
        open.push_str(&format!(" s=\"{style}\""));
    }
    open
}

/// Formula results and manual spill followers use the same cached value types.
fn write_result(
    out: &mut String,
    mut open: String,
    formula: Option<(&str, Option<&str>)>,
    cached: Option<&CellValue>,
) -> Result<()> {
    let cell_type = match cached {
        // Without rich-data metadata Excel cannot read these as native
        // errors. Retain the manual import's display until recalculation.
        Some(value) if extended_error(value) => Some("str"),
        Some(CellValue::Text(_)) => Some("str"),
        Some(CellValue::Boolean(_)) => Some("b"),
        Some(CellValue::Error(_)) => Some("e"),
        Some(CellValue::Number(_)) => None,
        Some(CellValue::Date(_)) => {
            return Err(Error::Conflict(
                "formula cached value cannot be a date".to_owned(),
            ));
        }
        Some(CellValue::Empty) | None => None,
    };
    if let Some(kind) = cell_type {
        open.push_str(&format!(" t=\"{kind}\""));
    }
    out.push_str(&open);
    out.push('>');
    if let Some((formula, array_ref)) = formula {
        if let Some(reference) = array_ref {
            out.push_str("<f t=\"array\" ref=\"");
            out.push_str(&escape_attr(reference));
            out.push_str("\">");
        } else {
            out.push_str("<f>");
        }
        out.push_str(&escape_text(formula));
        out.push_str("</f>");
    }
    match cached {
        Some(CellValue::Text(text)) => {
            out.push_str("<v>");
            out.push_str(&escape_cell_text(text));
            out.push_str("</v>");
        }
        Some(CellValue::Number(number)) => {
            out.push_str("<v>");
            out.push_str(&format_number(*number));
            out.push_str("</v>");
        }
        Some(CellValue::Boolean(value)) => {
            out.push_str(if *value { "<v>1</v>" } else { "<v>0</v>" });
        }
        Some(CellValue::Error(literal)) => {
            out.push_str("<v>");
            out.push_str(&escape_text(literal));
            out.push_str("</v>");
        }
        Some(CellValue::Empty) | Some(CellValue::Date(_)) | None => {}
    }
    out.push_str("</c>");
    Ok(())
}

/// Build the text of one `<c>` element.
fn write_cell(
    out: &mut String,
    address: CellAddr,
    cell: &Cell,
    shared_index: &BTreeMap<String, usize>,
    policy: CachePolicy,
    array_ref: Option<&str>,
) -> Result<()> {
    let mut open = cell_start(address, cell.style);
    if let Some(formula) = &cell.formula {
        let cached = match policy {
            CachePolicy::Drop => None,
            CachePolicy::Standard => cell.cached.as_ref().filter(|value| !extended_error(value)),
            CachePolicy::ManualImport => cell.cached.as_ref(),
        };
        return write_result(out, open, Some((formula, array_ref)), cached);
    }

    match &cell.value {
        CellValue::Empty => {
            out.push_str(&open);
            out.push_str("/>");
        }
        CellValue::Text(text) => {
            let index = shared_index.get(text).ok_or_else(|| {
                Error::Invalid("internal shared-string index is missing".to_owned())
            })?;
            open.push_str(" t=\"s\"");
            out.push_str(&open);
            out.push_str("><v>");
            out.push_str(&index.to_string());
            out.push_str("</v></c>");
        }
        CellValue::Number(number) => {
            out.push_str(&open);
            out.push_str("><v>");
            out.push_str(&format_number(*number));
            out.push_str("</v></c>");
        }
        CellValue::Date(date) => {
            out.push_str(&open);
            out.push_str("><v>");
            out.push_str(&format_number(date.serial()));
            out.push_str("</v></c>");
        }
        CellValue::Boolean(value) => {
            open.push_str(" t=\"b\"");
            out.push_str(&open);
            out.push_str(if *value {
                "><v>1</v></c>"
            } else {
                "><v>0</v></c>"
            });
        }
        CellValue::Error(literal) => {
            open.push_str(" t=\"e\"");
            out.push_str(&open);
            out.push_str("><v>");
            out.push_str(&escape_text(literal));
            out.push_str("</v></c>");
        }
    }
    Ok(())
}

#[derive(Default)]
struct SheetArrays<'a> {
    refs: BTreeMap<CellAddr, String>,
    followers: BTreeMap<u32, BTreeMap<u32, &'a CellValue>>,
}

impl<'a> SheetArrays<'a> {
    /// Only emit cached values under their live anchor's multi-cell ref.
    fn add_followers(&mut self, book: &'a Workbook, range: &crate::SpillRange) -> Result<()> {
        if !book
            .cell(range.sheet_index, range.anchor)
            .is_some_and(Cell::is_formula)
        {
            return Err(Error::Conflict(format!(
                "missing spill formula at {}",
                range.anchor
            )));
        }
        for address in range.ghost_cells() {
            let value = book
                .spilled_value(range.sheet_index, address)
                .ok_or_else(|| Error::Conflict(format!("missing spill follower {address}")))?;
            self.followers
                .entry(address.row())
                .or_default()
                .insert(address.column(), value);
        }
        Ok(())
    }
}

/// Merge sparse row or column indices without cloning the authored grid.
fn with_followers<'a, T, U>(
    authored: &'a BTreeMap<u32, T>,
    followers: &'a BTreeMap<u32, U>,
) -> impl Iterator<Item = (u32, Option<&'a T>, Option<&'a U>)> {
    let mut cells = authored.iter().peekable();
    let mut cached = followers.iter().peekable();
    std::iter::from_fn(move || {
        let index = match (cells.peek(), cached.peek()) {
            (Some((&a, _)), Some((&b, _))) => a.min(b),
            (Some((&a, _)), None) => a,
            (None, Some((&b, _))) => b,
            (None, None) => return None,
        };
        let cell = cells.next_if(|(i, _)| **i == index).map(|(_, v)| v);
        let value = cached.next_if(|(i, _)| **i == index).map(|(_, v)| v);
        Some((index, cell, value))
    })
}

fn write_row(
    out: &mut String,
    row_index: u32,
    row: &Row,
    shared_index: &BTreeMap<String, usize>,
    policy: CachePolicy,
    arrays: &SheetArrays<'_>,
) -> Result<()> {
    let open = set_attr(&row.open, "r", &row_index.to_string());
    let empty = BTreeMap::new();
    let followers = arrays.followers.get(&row_index).unwrap_or(&empty);
    if row.cells.is_empty() && followers.is_empty() {
        if open.ends_with("/>") {
            out.push_str(&open);
        } else {
            out.push_str(&open[..open.len().saturating_sub(1)]);
            out.push_str("/>");
        }
        return Ok(());
    }
    let open = if open.ends_with("/>") {
        let mut converted = open;
        converted.truncate(converted.len().saturating_sub(2));
        converted.push('>');
        converted
    } else {
        open
    };
    out.push_str(&open);
    for (column, cell, follower) in with_followers(&row.cells, followers) {
        let address = CellAddr::new(row_index, column)
            .map_err(|error| Error::Invalid(format!("row {row_index} column {column}: {error}")))?;
        if let Some(&value) = follower {
            if cell.is_some_and(|cell| cell.is_formula() || !cell.value.is_empty()) {
                return Err(Error::Conflict(format!(
                    "occupied spill follower {address}"
                )));
            }
            value.validate()?;
            let open = cell_start(address, cell.and_then(|cell| cell.style));
            write_result(out, open, None, Some(value))?;
        } else if let Some(cell) = cell {
            let array_ref = arrays.refs.get(&address).map(String::as_str);
            write_cell(out, address, cell, shared_index, policy, array_ref)?;
        }
    }
    out.push_str("</row>");
    Ok(())
}

fn attr_list(attrs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (name, value) in attrs {
        out.push(' ');
        out.push_str(name);
        out.push_str("=\"");
        out.push_str(&escape_attr(value));
        out.push('"');
    }
    out
}

fn ensure_root_attrs(
    attrs: &[(String, String)],
    require_relationships: bool,
) -> Result<Vec<(String, String)>> {
    let mut out = attrs.to_vec();
    if !out
        .iter()
        .any(|(name, value)| name == "xmlns" && value == MAIN_NS)
    {
        out.insert(0, ("xmlns".to_owned(), MAIN_NS.to_owned()));
    }
    if require_relationships {
        // Generated links use r:id. Rebinding r could change preserved XML.
        match out.iter().find(|(name, _)| name == "xmlns:r") {
            Some((_, uri)) if uri != OFFICE_REL_NS => {
                return Err(Error::Unsupported("conflicting xmlns:r binding".into()));
            }
            Some(_) => {}
            None => out.push(("xmlns:r".to_owned(), OFFICE_REL_NS.to_owned())),
        }
    }
    Ok(out)
}

struct SheetLinks<'a> {
    tables: &'a [&'a str],
    drawing: bool,
}

fn write_sheet(
    sheet: &Sheet,
    shared_index: &BTreeMap<String, usize>,
    policy: CachePolicy,
    arrays: &SheetArrays<'_>,
    validations: &[DataValidationRule],
    cf_rules: &[ConditionalFormatRule],
    links: SheetLinks<'_>,
) -> Result<String> {
    let table_rel_ids = links.tables;
    let mut out = String::with_capacity(1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let root_attrs = ensure_root_attrs(
        &sheet.layout.root_attrs,
        links.drawing || !table_rel_ids.is_empty() || !sheet.legacy_notes().is_empty(),
    )?;
    out.push_str("<worksheet");
    out.push_str(&attr_list(&root_attrs));
    out.push('>');

    // Schema order: sheetPr, dimension, sheetViews, sheetFormatPr, cols,
    // sheetData, mergeCells, conditionalFormatting, dataValidations,
    // printOptions, pageMargins, pageSetup, headerFooter, drawing, tableParts.
    for (name, xml) in &sheet.layout.before_data {
        if name == "sheetPr" {
            out.push_str(xml);
        }
    }
    if let Some((first, last)) = sheet.used_range() {
        // Spill anchors are already in the used range. Followers can only
        // extend its bottom and right edges.
        let mut bottom = last.row();
        let mut right = last.column();
        for (&row, columns) in &arrays.followers {
            bottom = bottom.max(row);
            if let Some((&column, _)) = columns.last_key_value() {
                right = right.max(column);
            }
        }
        let last = CellAddr::new(bottom, right)?;
        if first == last {
            out.push_str(&format!("<dimension ref=\"{}\"/>", first.to_a1()));
        } else {
            out.push_str(&format!(
                "<dimension ref=\"{}:{}\"/>",
                first.to_a1(),
                last.to_a1()
            ));
        }
    }
    for (name, xml) in &sheet.layout.before_data {
        if name != "sheetPr" {
            out.push_str(xml);
        }
    }

    if sheet.rows.is_empty() {
        out.push_str("<sheetData/>");
    } else {
        out.push_str("<sheetData>");
        let empty = Row::default();
        for (row_index, row, _) in with_followers(&sheet.rows, &arrays.followers) {
            write_row(
                &mut out,
                row_index,
                row.unwrap_or(&empty),
                shared_index,
                policy,
                arrays,
            )?;
        }
        out.push_str("</sheetData>");
    }
    for (name, xml) in &sheet.layout.after_data {
        if name == "mergeCells" {
            out.push_str(xml);
        }
    }
    if !cf_rules.is_empty() {
        out.push_str(&serialize_conditional_formatting(cf_rules));
    }
    if let Some(dv_xml) = serialize_data_validations(validations) {
        out.push_str(&dv_xml);
    }
    for (name, xml) in &sheet.layout.after_data {
        if name != "mergeCells" {
            out.push_str(xml);
        }
    }
    if links.drawing {
        out.push_str(r#"<drawing r:id="rDrawing"/>"#);
    }
    if !sheet.legacy_notes().is_empty() {
        out.push_str(annotations::DRAWING);
    }
    if !table_rel_ids.is_empty() {
        out.push_str(&format!("<tableParts count=\"{}\">", table_rel_ids.len()));
        for rid in table_rel_ids {
            out.push_str(&format!("<tablePart r:id=\"{}\"/>", escape_attr(rid)));
        }
        out.push_str("</tableParts>");
    }
    out.push_str("</worksheet>");
    Ok(out)
}

fn write_sheet_rels(tables: &[&TableDef], reports: &str) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str(&format!("<Relationships xmlns=\"{REL_NS}\">"));
    for table in tables {
        let file = table
            .part
            .strip_prefix("xl/")
            .unwrap_or(table.part.as_str());
        out.push_str(&format!(
            "<Relationship Id=\"{}\" Type=\"{REL_TYPE_TABLE}\" Target=\"../{}\"/>",
            escape_attr(&table.rel_id),
            escape_attr(file)
        ));
    }
    out.push_str(reports);
    out.push_str("</Relationships>");
    out
}

fn write_shared_strings(strings: &[String], occurrences: usize) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str(&format!(
        "<sst xmlns=\"{MAIN_NS}\" count=\"{occurrences}\" uniqueCount=\"{}\">",
        strings.len()
    ));
    for text in strings {
        out.push_str("<si><t xml:space=\"preserve\">");
        out.push_str(&escape_cell_text(text));
        out.push_str("</t></si>");
    }
    out.push_str("</sst>");
    out
}

fn write_workbook_xml(workbook: &Workbook) -> Result<String> {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let root_attrs = ensure_root_attrs(&workbook.meta.root_attrs, true)?;
    out.push_str("<workbook");
    out.push_str(&attr_list(&root_attrs));
    out.push('>');
    if let Some(file_version) = &workbook.meta.file_version {
        out.push_str(file_version);
    }
    if let Some(workbook_pr) = &workbook.meta.workbook_pr {
        out.push_str(workbook_pr);
    }
    if let Some(protection) = &workbook.meta.workbook_protection {
        out.push_str(protection);
    }
    let emit_book_views = workbook.meta.book_view_attrs.is_some() || workbook.active > 0;
    if emit_book_views {
        let mut attrs: Vec<(String, String)> =
            workbook.meta.book_view_attrs.clone().unwrap_or_default();
        attrs.push(("activeTab".to_owned(), workbook.active.to_string()));
        out.push_str("<bookViews><workbookView");
        out.push_str(&attr_list(&attrs));
        out.push_str("/></bookViews>");
    }
    out.push_str("<sheets>");
    for sheet in &workbook.sheets {
        out.push_str("<sheet name=\"");
        out.push_str(&escape_attr(&sheet.name));
        out.push_str("\" sheetId=\"");
        out.push_str(&sheet.sheet_id.to_string());
        out.push_str("\" r:id=\"");
        out.push_str(&escape_attr(&sheet.rel_id));
        out.push_str("\"/>");
    }
    out.push_str("</sheets>");
    if let Some(defined_names) = &workbook.meta.defined_names {
        out.push_str(defined_names);
    }
    let (drop_caches, full_calc) = workbook.write_hints();
    // An omitted or display-only extended error needs a calculation request,
    // even on a clean save of a workbook with fullCalcOnLoad="0".
    let recalc = full_calc
        || drop_caches
        || workbook
            .sheets
            .iter()
            .flat_map(Sheet::cells)
            .any(|(_, cell)| cell.cached.as_ref().is_some_and(extended_error))
        || (workbook.calc_mode() == crate::CalcMode::Manual
            && workbook
                .calc
                .spill
                .ghost_values
                .values()
                .any(extended_error));
    let mut attrs = workbook.meta.calc_pr.clone().unwrap_or_default();
    let mut set = |key: &str, value: String| {
        if let Some((_, old)) = attrs.iter_mut().find(|(name, _)| name == key) {
            *old = value;
        } else {
            attrs.push((key.to_owned(), value));
        }
    };
    if let Some(mode) = workbook.calc.mode {
        set("calcMode", mode.xml().to_owned());
    }
    if let Some(settings) = workbook.calc.iteration {
        set("iterate", u8::from(settings.iterate).to_string());
        set("iterateCount", settings.max_iterations.to_string());
        set("iterateDelta", settings.max_change.to_string());
    }
    if recalc {
        set("fullCalcOnLoad", "1".to_owned());
    }
    if workbook.meta.calc_pr.is_some() || !attrs.is_empty() {
        let element = format!("<calcPr{}/>", attr_list(&attrs));
        if element.len() > crate::calc_mode::MAX_CALC_PR_BYTES {
            return Err(Error::LimitExceeded("calcPr exceeds XML byte limit".into()));
        }
        out.push_str(&element);
    }
    out.push_str(&pivots::workbook_links(workbook, false)?);
    out.push_str("</workbook>");
    Ok(out)
}

fn allocate_rel_id(used: &mut BTreeSet<String>) -> String {
    let mut counter = 1u32;
    loop {
        let candidate = format!("rId{counter}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        counter = counter.saturating_add(1);
    }
}

fn write_workbook_rels(workbook: &Workbook) -> Result<String> {
    let mut used: BTreeSet<String> = BTreeSet::new();
    for sheet in &workbook.sheets {
        used.insert(sheet.rel_id.clone());
    }
    if let Some(id) = &workbook.style_rel_id {
        used.insert(id.clone());
    }
    if let Some(id) = &workbook.shared_rel_id {
        used.insert(id.clone());
    }
    for (id, _) in &workbook.theme_rels {
        used.insert(id.clone());
    }
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str(&format!("<Relationships xmlns=\"{REL_NS}\">"));
    for sheet in &workbook.sheets {
        let target = sheet.part.strip_prefix("xl/").ok_or_else(|| {
            Error::Invalid(format!("worksheet part {:?} is outside xl/", sheet.part))
        })?;
        out.push_str(&format!(
            "<Relationship Id=\"{}\" Type=\"{REL_TYPE_WORKSHEET}\" Target=\"{}\"/>",
            escape_attr(&sheet.rel_id),
            escape_attr(target)
        ));
    }
    out.push_str(&pivots::workbook_links(workbook, true)?);
    out.push_str(&annotations::workbook_link(workbook, &used)?);
    let style_rel = match &workbook.style_rel_id {
        Some(id) => id.clone(),
        None => allocate_rel_id(&mut used),
    };
    out.push_str(&format!(
        "<Relationship Id=\"{}\" Type=\"{REL_TYPE_STYLES}\" Target=\"styles.xml\"/>",
        escape_attr(&style_rel)
    ));
    let shared_rel = match &workbook.shared_rel_id {
        Some(id) => id.clone(),
        None => allocate_rel_id(&mut used),
    };
    out.push_str(&format!(
        "<Relationship Id=\"{}\" Type=\"{REL_TYPE_SHARED_STRINGS}\" Target=\"sharedStrings.xml\"/>",
        escape_attr(&shared_rel)
    ));
    for (id, path) in &workbook.theme_rels {
        let target = path.strip_prefix("xl/").unwrap_or(path);
        out.push_str(&format!(
            "<Relationship Id=\"{}\" Type=\"{REL_TYPE_THEME}\" Target=\"{}\"/>",
            escape_attr(id),
            escape_attr(target)
        ));
    }
    out.push_str("</Relationships>");
    Ok(out)
}

fn write_root_rels(has_core: bool, has_app: bool) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str(&format!("<Relationships xmlns=\"{REL_NS}\">"));
    out.push_str(&format!(
        "<Relationship Id=\"rId1\" Type=\"{REL_TYPE_OFFICE_DOCUMENT}\" Target=\"xl/workbook.xml\"/>"
    ));
    let mut next = 2u32;
    if has_core {
        out.push_str(&format!(
            "<Relationship Id=\"rId{next}\" Type=\"{REL_TYPE_CORE_PROPERTIES}\" Target=\"docProps/core.xml\"/>"
        ));
        next += 1;
    }
    if has_app {
        out.push_str(&format!(
            "<Relationship Id=\"rId{next}\" Type=\"{REL_TYPE_EXTENDED_PROPERTIES}\" Target=\"docProps/app.xml\"/>"
        ));
    }
    out.push_str("</Relationships>");
    out
}

fn write_content_types(workbook: &Workbook) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str(&format!("<Types xmlns=\"{CONTENT_TYPES_NS}\">"));
    out.push_str(
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>",
    );
    out.push_str("<Default Extension=\"xml\" ContentType=\"application/xml\"/>");
    out.push_str(&format!(
        "<Override PartName=\"/{WORKBOOK_PART}\" ContentType=\"{CONTENT_TYPE_WORKBOOK}\"/>"
    ));
    for sheet in &workbook.sheets {
        out.push_str(&format!(
            "<Override PartName=\"/{}\" ContentType=\"{CONTENT_TYPE_WORKSHEET}\"/>",
            escape_attr(&sheet.part)
        ));
    }
    out.push_str(&format!(
        "<Override PartName=\"/{STYLES_PART}\" ContentType=\"{CONTENT_TYPE_STYLES}\"/>"
    ));
    out.push_str(&format!(
        "<Override PartName=\"/{SHARED_STRINGS_PART}\" ContentType=\"{CONTENT_TYPE_SHARED_STRINGS}\"/>"
    ));
    for (_, path) in &workbook.theme_rels {
        out.push_str(&format!(
            "<Override PartName=\"/{}\" ContentType=\"{CONTENT_TYPE_THEME}\"/>",
            escape_attr(path)
        ));
    }
    for table in &workbook.tables {
        out.push_str(&format!(
            "<Override PartName=\"/{}\" ContentType=\"{CONTENT_TYPE_TABLE}\"/>",
            escape_attr(&table.part)
        ));
    }
    out.push_str(&pivots::content_types(workbook));
    out.push_str(&charts::content_types(workbook));
    out.push_str(&annotations::content_types(workbook));
    if workbook.extras.iter().any(|part| part.name == CORE_PART) {
        out.push_str(&format!(
            "<Override PartName=\"/{CORE_PART}\" ContentType=\"{CONTENT_TYPE_CORE}\"/>"
        ));
    }
    if workbook.extras.iter().any(|part| part.name == APP_PART) {
        out.push_str(&format!(
            "<Override PartName=\"/{APP_PART}\" ContentType=\"{CONTENT_TYPE_APP}\"/>"
        ));
    }
    out.push_str("</Types>");
    out
}

fn validate_workbook(workbook: &Workbook) -> Result<()> {
    if workbook.sheets.is_empty() {
        return Err(Error::Invalid(
            "a workbook must contain at least one worksheet".to_owned(),
        ));
    }
    validate_tables(&workbook.tables, workbook.sheets.len())?;
    if workbook.active >= workbook.sheets.len() {
        return Err(Error::Conflict(format!(
            "active sheet index {} is outside 0..{}",
            workbook.active,
            workbook.sheets.len()
        )));
    }
    let mut names: Vec<String> = Vec::new();
    let mut ids: BTreeSet<u32> = BTreeSet::new();
    let mut parts: BTreeSet<String> = BTreeSet::new();
    let mut rel_ids: BTreeSet<String> = BTreeSet::new();
    for sheet in &workbook.sheets {
        crate::model::validate_sheet_name(&sheet.name)?;
        if names
            .iter()
            .any(|existing| sheet_names_equal(existing, &sheet.name))
        {
            return Err(Error::Conflict(format!(
                "duplicate worksheet name {:?}",
                sheet.name
            )));
        }
        names.push(sheet.name.clone());
        if sheet.sheet_id == 0 || !ids.insert(sheet.sheet_id) {
            return Err(Error::Conflict(format!(
                "duplicate or zero sheetId {}",
                sheet.sheet_id
            )));
        }
        if !is_canonical_worksheet_part(&sheet.part) || !parts.insert(sheet.part.clone()) {
            return Err(Error::Conflict(format!(
                "duplicate or non-canonical worksheet part {:?}",
                sheet.part
            )));
        }
        if !rel_ids.insert(sheet.rel_id.clone()) {
            return Err(Error::Conflict(format!(
                "duplicate relationship id {:?}",
                sheet.rel_id
            )));
        }
    }
    if let Some(id) = &workbook.style_rel_id {
        if !rel_ids.insert(id.clone()) {
            return Err(Error::Conflict(format!("duplicate relationship id {id:?}")));
        }
    }
    if let Some(id) = &workbook.shared_rel_id {
        if !rel_ids.insert(id.clone()) {
            return Err(Error::Conflict(format!("duplicate relationship id {id:?}")));
        }
    }
    for (id, _) in &workbook.theme_rels {
        if !rel_ids.insert(id.clone()) {
            return Err(Error::Conflict(format!("duplicate relationship id {id:?}")));
        }
    }

    let mut extra_names: BTreeSet<&str> = BTreeSet::new();
    for extra in &workbook.extras {
        if !(extra.name == CORE_PART || extra.name == APP_PART || is_theme_part(&extra.name)) {
            return Err(Error::Conflict(format!(
                "unexpected preserved part {:?}",
                extra.name
            )));
        }
        if !extra_names.insert(extra.name.as_str()) {
            return Err(Error::Conflict(format!(
                "duplicate preserved part {:?}",
                extra.name
            )));
        }
    }
    for (_, path) in &workbook.theme_rels {
        if !extra_names.contains(path.as_str()) {
            return Err(Error::Conflict(format!(
                "theme relationship target {path:?} has no preserved part"
            )));
        }
    }
    for name in &extra_names {
        if is_theme_part(name) && !workbook.theme_rels.iter().any(|(_, path)| path == name) {
            return Err(Error::Conflict(format!(
                "preserved theme part {name:?} has no relationship"
            )));
        }
    }

    let styles_len = workbook.styles.len();
    if styles_len == 0 {
        return Err(Error::Conflict("style table is empty".to_owned()));
    }
    let names_for_formula: Vec<&str> = workbook
        .sheets
        .iter()
        .map(|sheet| sheet.name.as_str())
        .collect();
    for (sheet_index, sheet) in workbook.sheets.iter().enumerate() {
        for (address, cell) in sheet.cells() {
            let location = format!("sheet {sheet_index} cell {address}");
            if let Some(style) = cell.style {
                if style as usize >= styles_len {
                    return Err(Error::Conflict(format!(
                        "{location}: style index {style} does not exist"
                    )));
                }
            }
            match &cell.formula {
                Some(formula) => {
                    if !matches!(cell.value, CellValue::Empty) {
                        return Err(Error::Conflict(format!(
                            "{location}: a formula cell cannot carry a literal value"
                        )));
                    }
                    if formula.is_empty() {
                        return Err(Error::Conflict(format!(
                            "{location}: formula must not be empty"
                        )));
                    }
                    if formula.chars().count() > MAX_FORMULA_CHARS {
                        return Err(Error::Conflict(format!(
                            "{location}: formula exceeds {MAX_FORMULA_CHARS} characters"
                        )));
                    }
                    if !is_xml_safe_text(formula) {
                        return Err(Error::Unsupported(format!(
                            "{location}: formula contains an XML-unsafe character"
                        )));
                    }
                    for reference in scan_sheet_references(formula)? {
                        if !names_for_formula
                            .iter()
                            .any(|name| sheet_names_equal(name, &reference.sheet))
                        {
                            return Err(Error::Unsupported(format!(
                                "{location}: formula references unknown worksheet {:?}",
                                reference.sheet
                            )));
                        }
                    }
                    if let Some(cached) = &cell.cached {
                        if matches!(cached, CellValue::Date(_) | CellValue::Empty) {
                            return Err(Error::Conflict(format!(
                                "{location}: cached formula value must be a number, text, boolean or error"
                            )));
                        }
                        cached.validate()?;
                    }
                }
                None => {
                    if cell.cached.is_some() {
                        return Err(Error::Conflict(format!(
                            "{location}: literal cell carries a cached formula value"
                        )));
                    }
                    cell.value.validate()?;
                    let date_style = workbook.styles.is_date_style(cell.style);
                    match &cell.value {
                        CellValue::Date(_) if !date_style => {
                            return Err(Error::Conflict(format!(
                                "{location}: a date value needs a date number format"
                            )));
                        }
                        CellValue::Number(_) if date_style => {
                            return Err(Error::Conflict(format!(
                                "{location}: a plain number needs a non-date number format"
                            )));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Shared strings are built from literal text; validate every string once.
    for sheet in &workbook.sheets {
        for (_, cell) in sheet.cells() {
            if cell.formula.is_none() {
                if let CellValue::Text(text) = &cell.value {
                    validate_text(text)?;
                }
            }
        }
    }
    Ok(())
}

/// Validate the model and emit a deterministic XLSX package.
pub(crate) fn write_workbook(workbook: &Workbook) -> Result<Vec<u8>> {
    let staged;
    let workbook = if workbook.pivot_tables().is_empty() {
        workbook
    } else {
        staged = crate::pivot::display::stage(workbook)?;
        &staged
    };
    validate_workbook(workbook)?;
    let (drop_caches, _full_calc) = workbook.write_hints();
    // Preserve imported manual displays until the first calculation. Engine
    // results follow the standard Excel error-cache compatibility policy.
    let manual = workbook.calc_mode() == crate::CalcMode::Manual;
    let policy = if drop_caches {
        CachePolicy::Drop
    } else if manual && !workbook.calc.has_calculated {
        CachePolicy::ManualImport
    } else {
        CachePolicy::Standard
    };
    // An edit can put authored cells inside a previous spill, even when
    // manual mode retains the anchor's display cache. A successful calculation
    // supersedes the imported extent even when it returned a scalar.
    let stale_extents = workbook.drop_caches_on_save || drop_caches;
    let keep_imported_extent = !stale_extents && !workbook.calc.has_calculated;

    let mut shared: Vec<String> = Vec::new();
    let mut shared_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut occurrences = 0usize;
    for sheet in &workbook.sheets {
        for (_, cell) in sheet.cells() {
            if cell.formula.is_some() {
                continue;
            }
            if let CellValue::Text(text) = &cell.value {
                occurrences += 1;
                if !shared_index.contains_key(text) {
                    let index = shared.len();
                    shared_index.insert(text.clone(), index);
                    shared.push(text.clone());
                }
            }
        }
    }

    // Preserve imported differential formats, including unmodeled facets, only
    // while their modeled style still matches the rule.
    let mut styles_with_dxfs: Option<crate::styles::StyleTable> = None;
    let mut resolved_cf_by_sheet: Vec<Vec<ConditionalFormatRule>> =
        Vec::with_capacity(workbook.conditional_formats.len());
    for rules in &workbook.conditional_formats {
        let mut out_rules = rules.clone();
        for rule in &mut out_rules {
            if rule.dxf_id.and_then(|id| workbook.styles.dxf(id)) == Some(&rule.style) {
                continue;
            }
            rule.dxf_id = if rule.style == CfStyle::default() {
                None
            } else {
                let st = styles_with_dxfs.get_or_insert_with(|| workbook.styles.clone());
                Some(st.register_dxf(&rule.style)?)
            };
        }
        resolved_cf_by_sheet.push(out_rules);
    }
    let styles_xml = match &styles_with_dxfs {
        Some(st) => st.render()?,
        None => workbook.styles.render()?,
    };
    let shared_xml = write_shared_strings(&shared, occurrences);
    let workbook_xml = write_workbook_xml(workbook)?;
    let workbook_rels = write_workbook_rels(workbook)?;
    let has_core = workbook.extras.iter().any(|part| part.name == CORE_PART);
    let has_app = workbook.extras.iter().any(|part| part.name == APP_PART);
    let root_rels = write_root_rels(has_core, has_app);
    let content_types = write_content_types(workbook);
    let mut sheet_xml: Vec<(String, String)> = Vec::new();
    let mut sheet_rels_xml: Vec<(String, String)> = Vec::new();
    for (sheet_index, sheet) in workbook.sheets.iter().enumerate() {
        let mut arrays = SheetArrays::default();
        // Keep explicit array metadata even if only the anchor survives.
        let bounds = (sheet_index, CellAddr::new(1, 1)?)
            ..=(
                sheet_index,
                CellAddr::new(CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)?,
            );
        for ((_, anchor), end_opt) in workbook.calc.array_anchors.range(bounds.clone()) {
            let reference = match end_opt {
                Some(end) if keep_imported_extent && *end != *anchor => {
                    format!("{}:{}", anchor.to_a1(), end.to_a1())
                }
                _ => anchor.to_a1(),
            };
            arrays.refs.insert(*anchor, reference);
        }
        // Live computed spill ranges override declared refs with their exact
        // active extent; blocked anchors fall back to their own cell address.
        if !drop_caches {
            for ((_, anchor), range) in workbook.calc.spill.ranges.range(bounds.clone()) {
                if stale_extents {
                    arrays.refs.insert(*anchor, anchor.to_a1());
                    continue;
                }
                arrays.refs.insert(*anchor, range.to_a1_ref());
                if manual {
                    arrays.add_followers(workbook, range)?;
                }
            }
            for ((_, anchor), _) in workbook.calc.spill.blocked.range(bounds) {
                arrays.refs.insert(*anchor, anchor.to_a1());
            }
        }
        let sheet_tables: Vec<&TableDef> = workbook
            .tables
            .iter()
            .filter(|table| table.sheet_index == sheet_index)
            .collect();
        let table_rel_ids: Vec<&str> = sheet_tables
            .iter()
            .map(|table| table.rel_id.as_str())
            .collect();
        let validations = workbook
            .data_validations
            .get(sheet_index)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let cf_rules = resolved_cf_by_sheet
            .get(sheet_index)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let drawing = charts::sheet_link(workbook, sheet_index)?;
        sheet_xml.push((
            sheet.part.clone(),
            write_sheet(
                sheet,
                &shared_index,
                policy,
                &arrays,
                validations,
                cf_rules,
                SheetLinks {
                    tables: &table_rel_ids,
                    drawing: !drawing.is_empty(),
                },
            )?,
        ));
        let mut links = pivots::sheet_links(workbook, sheet_index)? + &drawing;
        links.push_str(&annotations::sheet_links(workbook, sheet, sheet_index)?);
        if !sheet_tables.is_empty() || !links.is_empty() {
            if let Some(rels_path) = sheet_rels_part(&sheet.part) {
                sheet_rels_xml.push((rels_path, write_sheet_rels(&sheet_tables, &links)));
            }
        }
    }

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    pivots::write(workbook, &mut entries)?;
    charts::write(workbook, &mut entries)?;
    let before_annotations = entries.len();
    annotations::write(workbook, &mut entries)?;
    let annotated = entries.len() != before_annotations;
    entries.push((CONTENT_TYPES_PART.to_owned(), content_types.into_bytes()));
    entries.push((ROOT_RELS_PART.to_owned(), root_rels.into_bytes()));
    for extra in &workbook.extras {
        entries.push((extra.name.clone(), extra.data.clone()));
    }
    entries.push((WORKBOOK_PART.to_owned(), workbook_xml.into_bytes()));
    entries.push((WORKBOOK_RELS_PART.to_owned(), workbook_rels.into_bytes()));
    entries.push((STYLES_PART.to_owned(), styles_xml.into_bytes()));
    entries.push((SHARED_STRINGS_PART.to_owned(), shared_xml.into_bytes()));
    for (name, xml) in sheet_xml {
        entries.push((name, xml.into_bytes()));
    }
    for (name, xml) in sheet_rels_xml {
        entries.push((name, xml.into_bytes()));
    }
    for table in &workbook.tables {
        entries.push((table.part.clone(), serialize_table_xml(table).into_bytes()));
    }

    if annotated && entries.len() > crate::Limits::default().max_entries {
        return Err(Error::LimitExceeded(
            "annotated workbook ZIP entry count".into(),
        ));
    }
    let options = SimpleFileOptions::DEFAULT
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in &entries {
        writer.start_file(name.as_str(), options).map_err(|error| {
            Error::Io(std::io::Error::other(format!("ZIP start_file: {error}")))
        })?;
        writer
            .write_all(data)
            .map_err(|error| Error::Io(std::io::Error::other(format!("ZIP write: {error}"))))?;
    }
    let cursor = writer
        .finish()
        .map_err(|error| Error::Io(std::io::Error::other(format!("ZIP finish: {error}"))))?;
    Ok(cursor.into_inner())
}

#[cfg(test)]
mod tests {
    use super::CachePolicy::Standard;
    use super::*;

    use crate::date::ExcelDate;
    use crate::format::CellFormat;
    use crate::model::{ExtraPart, SheetLayout};

    fn addr(text: &str) -> CellAddr {
        CellAddr::from_a1(text).expect("test address")
    }

    fn cell(value: CellValue) -> Cell {
        Cell {
            value,
            formula: None,
            cached: None,
            style: None,
        }
    }

    fn base_workbook() -> Workbook {
        Workbook::with_sheet_name("First").expect("base workbook")
    }

    fn second_sheet() -> Sheet {
        Sheet {
            annotations: Default::default(),
            name: "Second".to_owned(),
            sheet_id: 2,
            rel_id: "rId2".to_owned(),
            part: "xl/worksheets/sheet2.xml".to_owned(),
            rows: BTreeMap::new(),
            layout: SheetLayout {
                root_attrs: vec![("xmlns".to_owned(), MAIN_NS.to_owned())],
                ..SheetLayout::default()
            },
        }
    }

    fn insert_cell(workbook: &mut Workbook, row: u32, column: u32, cell: Cell) {
        workbook.sheets[0]
            .rows
            .entry(row)
            .or_default()
            .cells
            .insert(column, cell);
    }

    fn expect_write_error(workbook: &Workbook, expected: &str) {
        let error = write_workbook(workbook).expect_err(expected);
        assert_eq!(error.to_string(), expected);
    }

    fn sheet_xml(bytes: &[u8]) -> String {
        use std::io::Read;
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("open package");
        let mut xml = String::new();
        archive
            .by_name("xl/worksheets/sheet1.xml")
            .expect("worksheet")
            .read_to_string(&mut xml)
            .expect("worksheet XML");
        xml
    }

    fn imported_sequence() -> Result<Workbook> {
        let mut book = base_workbook();
        book.set_cell_value(0, addr("C1"), CellValue::Number(3.0))?;
        book.set_array_formula(0, addr("A1"), "_xlfn.SEQUENCE(C1)")?;
        book.recalculate()?;
        let imported = Workbook::from_bytes(&book.to_bytes()?)?;
        assert!(sheet_xml(&imported.to_bytes()?).contains(r#"<f t="array" ref="A1:A3">"#));
        Ok(imported)
    }

    #[test]
    fn scalar_recalculation_retires_imported_spill_extent() -> Result<()> {
        let mut book = imported_sequence()?;
        book.set_cell_value(0, addr("C1"), CellValue::Number(1.0))?;
        book.recalculate()?;
        assert!(book.spill_range(0, addr("A1")).is_none());
        assert!(sheet_xml(&book.to_bytes()?).contains(r#"<f t="array" ref="A1">"#));
        book.set_cell_value(0, addr("A2"), CellValue::Number(99.0))?;
        book.recalculate_incremental()?;
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(
            reopened.effective_value(0, addr("A2")),
            Some(&CellValue::Number(99.0))
        );
        Ok(())
    }

    #[test]
    fn batch_edit_inside_imported_array_survives_without_recalculation() -> Result<()> {
        let mut book = imported_sequence()?;
        assert_eq!(book.calc.mode, None);
        book.set_cell_value(0, addr("A2"), CellValue::Number(99.0))?;
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(
            reopened.effective_value(0, addr("A2")),
            Some(&CellValue::Number(99.0))
        );
        assert_eq!(reopened.effective_value(0, addr("A1")), None);
        reopened.recalculate()?;
        assert_eq!(
            reopened.effective_value(0, addr("A1")),
            Some(&CellValue::Error("#SPILL!".into()))
        );
        Ok(())
    }

    #[test]
    fn manual_spill_caches_merge_with_styled_blanks_and_sparse_rows() -> Result<()> {
        let mut book = base_workbook();
        book.set_calc_mode(crate::CalcMode::Manual)?;
        book.set_number_format(0, addr("A2"), "0.00")?;
        book.set_cell_value(0, addr("C2"), CellValue::Boolean(true))?;
        book.set_formula(0, addr("A1"), "SEQUENCE(3)")?;
        book.recalculate()?;
        let bytes = book.to_bytes()?;
        let xml = sheet_xml(&bytes);
        assert!(xml.contains(r#"<dimension ref="A1:C3"/>"#));
        assert!(xml.contains(r#"<f t="array" ref="A1:A3">SEQUENCE(3)</f><v>1</v>"#));
        assert_eq!(xml.matches(r#"<c r="A2""#).count(), 1);
        assert!(xml.contains(r#"<c r="A2" s=""#));
        assert!(xml.contains(r#"><v>2</v></c><c r="C2" t="b">"#));
        assert!(xml.contains(r#"<row r="3"><c r="A3"><v>3</v></c></row>"#));
        assert!(book.cell(0, addr("A3")).is_none());
        let mut reopened = Workbook::from_bytes(&bytes)?;
        reopened.recalculate()?;
        assert_eq!(
            reopened.spilled_value(0, addr("A3")),
            Some(&CellValue::Number(3.0))
        );

        book.set_cell_value(0, addr("A2"), CellValue::Number(99.0))?;
        let stale = book.to_bytes()?;
        assert!(!sheet_xml(&stale).contains(r#"<c r="A3""#));
        assert_eq!(
            Workbook::from_bytes(&stale)?.effective_value(0, addr("A2")),
            Some(&CellValue::Number(99.0))
        );
        Ok(())
    }

    #[test]
    fn manual_import_retains_extended_error_display_and_requests_recalculation() -> Result<()> {
        for literal in ["#BLOCKED!", "#SPILL!", "#CALC!", "#FIELD!"] {
            let mut book = base_workbook();
            book.calc.mode = Some(crate::CalcMode::Manual);
            book.full_calc_on_load = false;
            book.drop_caches_on_save = false;
            book.meta.calc_pr = Some(vec![("fullCalcOnLoad".into(), "0".into())]);
            insert_cell(
                &mut book,
                1,
                1,
                Cell {
                    formula: Some("B1".into()),
                    cached: Some(CellValue::Error(literal.into())),
                    ..cell(CellValue::Empty)
                },
            );
            let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
            assert_eq!(reopened.calc_mode(), crate::CalcMode::Manual);
            assert!(reopened.full_calc_on_load);
            assert_eq!(
                reopened.effective_value(0, addr("A1")),
                Some(&CellValue::Text(literal.into()))
            );

            book.calc.mode = None;
            let batch = Workbook::from_bytes(&book.to_bytes()?)?;
            assert!(batch.full_calc_on_load);
            assert_eq!(batch.effective_value(0, addr("A1")), None);
        }
        Ok(())
    }

    #[test]
    fn literal_spreadsheet_escapes_are_protected_once_in_cell_text() {
        let text = "é&_x0041_<_x005F_x00af_>\r_x12G4_";
        let expected = "é&amp;_x005F_x0041_&lt;_x005F_x005F_x005F_x00af_&gt;&#13;_x12G4_";
        assert!(write_shared_strings(&[text.into()], 1).contains(expected));
        let formula = Cell {
            formula: Some(r#""_x0041_""#.into()),
            cached: Some(CellValue::Text("_x0041_".into())),
            ..cell(CellValue::Empty)
        };
        let mut out = String::new();
        write_cell(
            &mut out,
            addr("A1"),
            &formula,
            &BTreeMap::new(),
            Standard,
            None,
        )
        .expect("cached text");
        assert!(out.contains(r#"<f>"_x0041_"</f><v>_x005F_x0041_</v>"#));
    }

    #[test]
    fn formula_error_caches_only_write_classic_errors() {
        for (literal, expected) in [
            ("#FIELD!", r#"<c r="A1"><f>B1</f></c>"#),
            ("#CALC!", r#"<c r="A1"><f>B1</f></c>"#),
            ("#DIV/0!", r#"<c r="A1" t="e"><f>B1</f><v>#DIV/0!</v></c>"#),
            ("#N/A", r#"<c r="A1" t="e"><f>B1</f><v>#N/A</v></c>"#),
        ] {
            let formula = Cell {
                formula: Some("B1".to_owned()),
                cached: Some(CellValue::Error(literal.to_owned())),
                ..cell(CellValue::Empty)
            };
            let mut out = String::new();
            write_cell(
                &mut out,
                addr("A1"),
                &formula,
                &BTreeMap::new(),
                Standard,
                None,
            )
            .expect("formula error cache");
            assert_eq!(out, expected, "{literal}");
        }
    }

    #[test]
    fn write_cell_covers_formula_caches_literals_and_errors() {
        let mut shared = BTreeMap::new();
        shared.insert("Hello".to_owned(), 0usize);

        let mut out = String::new();
        let cached_bool = Cell {
            value: CellValue::Empty,
            formula: Some("IF(1,TRUE,FALSE)".to_owned()),
            cached: Some(CellValue::Boolean(false)),
            style: Some(2),
        };
        write_cell(&mut out, addr("B2"), &cached_bool, &shared, Standard, None)
            .expect("bool cache");
        assert_eq!(
            out,
            "<c r=\"B2\" s=\"2\" t=\"b\"><f>IF(1,TRUE,FALSE)</f><v>0</v></c>"
        );

        let mut out = String::new();
        let cached_true = Cell {
            value: CellValue::Empty,
            formula: Some("TRUE()".to_owned()),
            cached: Some(CellValue::Boolean(true)),
            style: None,
        };
        write_cell(&mut out, addr("A1"), &cached_true, &shared, Standard, None)
            .expect("true cache");
        assert_eq!(out, "<c r=\"A1\" t=\"b\"><f>TRUE()</f><v>1</v></c>");

        let mut out = String::new();
        let cached_number = Cell {
            value: CellValue::Empty,
            formula: Some("1+1".to_owned()),
            cached: Some(CellValue::Number(2.0)),
            style: None,
        };
        write_cell(
            &mut out,
            addr("A1"),
            &cached_number,
            &shared,
            Standard,
            None,
        )
        .expect("number cache");
        assert_eq!(out, "<c r=\"A1\"><f>1+1</f><v>2</v></c>");

        let mut out = String::new();
        let cached_text = Cell {
            value: CellValue::Empty,
            formula: Some("A1".to_owned()),
            cached: Some(CellValue::Text("Hi".to_owned())),
            style: None,
        };
        write_cell(&mut out, addr("C3"), &cached_text, &shared, Standard, None)
            .expect("text cache");
        assert_eq!(out, "<c r=\"C3\" t=\"str\"><f>A1</f><v>Hi</v></c>");

        let mut out = String::new();
        let cached_error = Cell {
            value: CellValue::Empty,
            formula: Some("1/0".to_owned()),
            cached: Some(CellValue::Error("#DIV/0!".to_owned())),
            style: None,
        };
        write_cell(&mut out, addr("D4"), &cached_error, &shared, Standard, None)
            .expect("error cache");
        assert_eq!(out, "<c r=\"D4\" t=\"e\"><f>1/0</f><v>#DIV/0!</v></c>");

        let mut out = String::new();
        let empty_cache = Cell {
            value: CellValue::Empty,
            formula: Some("1".to_owned()),
            cached: Some(CellValue::Empty),
            style: None,
        };
        write_cell(&mut out, addr("A1"), &empty_cache, &shared, Standard, None)
            .expect("empty cache omitted");
        assert_eq!(out, "<c r=\"A1\"><f>1</f></c>");

        let mut out = String::new();
        let dropped_cache = Cell {
            value: CellValue::Empty,
            formula: Some("1+1".to_owned()),
            cached: Some(CellValue::Number(2.0)),
            style: None,
        };
        write_cell(
            &mut out,
            addr("A1"),
            &dropped_cache,
            &shared,
            CachePolicy::Drop,
            None,
        )
        .expect("caches dropped");
        assert_eq!(out, "<c r=\"A1\"><f>1+1</f></c>");

        let mut out = String::new();
        let date = ExcelDate::from_ymd(2026, 12, 23).expect("date");
        let cached_date = Cell {
            value: CellValue::Empty,
            formula: Some("1".to_owned()),
            cached: Some(CellValue::Date(date)),
            style: None,
        };
        let error = write_cell(&mut out, addr("A1"), &cached_date, &shared, Standard, None)
            .expect_err("date cache must fail");
        assert_eq!(
            error.to_string(),
            "spreadsheet edit conflict: formula cached value cannot be a date"
        );

        let mut out = String::new();
        let missing_shared = cell(CellValue::Text("Missing".to_owned()));
        let error = write_cell(
            &mut out,
            addr("A1"),
            &missing_shared,
            &shared,
            Standard,
            None,
        )
        .expect_err("missing shared index");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: internal shared-string index is missing"
        );

        let mut out = String::new();
        let text = cell(CellValue::Text("Hello".to_owned()));
        write_cell(&mut out, addr("A1"), &text, &shared, Standard, None).expect("shared text");
        assert_eq!(out, "<c r=\"A1\" t=\"s\"><v>0</v></c>");

        let mut out = String::new();
        let mut empty = cell(CellValue::Empty);
        empty.style = Some(1);
        write_cell(&mut out, addr("A1"), &empty, &shared, Standard, None).expect("empty style");
        assert_eq!(out, "<c r=\"A1\" s=\"1\"/>");

        let mut out = String::new();
        write_cell(
            &mut out,
            addr("A1"),
            &cell(CellValue::Number(1.5)),
            &shared,
            Standard,
            None,
        )
        .expect("number literal");
        assert_eq!(out, "<c r=\"A1\"><v>1.5</v></c>");

        let mut out = String::new();
        write_cell(
            &mut out,
            addr("A1"),
            &cell(CellValue::Date(date)),
            &shared,
            Standard,
            None,
        )
        .expect("date literal");
        assert!(out.starts_with("<c r=\"A1\"><v>"));
        assert!(out.ends_with("</v></c>"));

        let mut out = String::new();
        write_cell(
            &mut out,
            addr("A1"),
            &cell(CellValue::Boolean(true)),
            &shared,
            Standard,
            None,
        )
        .expect("bool literal");
        assert_eq!(out, "<c r=\"A1\" t=\"b\"><v>1</v></c>");

        let mut out = String::new();
        write_cell(
            &mut out,
            addr("A1"),
            &cell(CellValue::Error("#N/A".to_owned())),
            &shared,
            Standard,
            None,
        )
        .expect("error literal");
        assert_eq!(out, "<c r=\"A1\" t=\"e\"><v>#N/A</v></c>");
    }

    #[test]
    fn write_row_handles_self_closing_open_and_invalid_positions() {
        let shared = BTreeMap::new();
        let no_arrays = SheetArrays::default();

        let mut out = String::new();
        let mut row = Row {
            open: "<row r=\"1\"/>".to_owned(),
            ..Row::default()
        };
        row.cells.insert(1, cell(CellValue::Number(2.0)));
        write_row(&mut out, 1, &row, &shared, Standard, &no_arrays)
            .expect("self-closing row with cells");
        assert_eq!(out, "<row r=\"1\"><c r=\"A1\"><v>2</v></c></row>");

        let mut out = String::new();
        let mut row = Row {
            open: "<row r=\"1\" ht=\"20\">".to_owned(),
            ..Row::default()
        };
        row.cells.insert(1, cell(CellValue::Number(3.0)));
        write_row(&mut out, 1, &row, &shared, Standard, &no_arrays).expect("open row with cells");
        assert_eq!(out, "<row r=\"1\" ht=\"20\"><c r=\"A1\"><v>3</v></c></row>");

        let mut out = String::new();
        let row = Row {
            open: "<row/>".to_owned(),
            ..Row::default()
        };
        write_row(&mut out, 5, &row, &shared, Standard, &no_arrays)
            .expect("empty self-closing row");
        assert_eq!(out, "<row r=\"5\"/>");

        let mut out = String::new();
        let row = Row {
            open: "<row ht=\"20\">".to_owned(),
            ..Row::default()
        };
        write_row(&mut out, 5, &row, &shared, Standard, &no_arrays).expect("empty open row");
        assert_eq!(out, "<row ht=\"20\" r=\"5\"/>");

        let mut out = String::new();
        let mut row = Row {
            open: "<row/>".to_owned(),
            ..Row::default()
        };
        row.cells.insert(1, cell(CellValue::Empty));
        let error =
            write_row(&mut out, 0, &row, &shared, Standard, &no_arrays).expect_err("invalid row");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: row 0 column 1: invalid spreadsheet package: row 0 is outside 1..=1048576"
        );

        let mut out = String::new();
        let mut row = Row {
            open: "<row/>".to_owned(),
            ..Row::default()
        };
        row.cells.insert(0, cell(CellValue::Empty));
        let error = write_row(&mut out, 1, &row, &shared, Standard, &no_arrays)
            .expect_err("invalid column");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: row 1 column 0: invalid spreadsheet package: column 0 is outside 1..=16384"
        );
    }

    #[test]
    fn root_attributes_book_xml_and_rels_cover_edges() -> Result<()> {
        assert_eq!(
            ensure_root_attrs(&[], false)?,
            vec![("xmlns".to_owned(), MAIN_NS.to_owned())]
        );
        assert_eq!(
            ensure_root_attrs(&[], true)?,
            vec![
                ("xmlns".to_owned(), MAIN_NS.to_owned()),
                ("xmlns:r".to_owned(), OFFICE_REL_NS.to_owned()),
            ]
        );
        let already = vec![
            ("xmlns".to_owned(), MAIN_NS.to_owned()),
            ("xmlns:r".to_owned(), OFFICE_REL_NS.to_owned()),
        ];
        assert_eq!(ensure_root_attrs(&already, true)?, already);

        let mut workbook = base_workbook();
        workbook.meta.file_version = Some("<fileVersion appName=\"xl\"/>".to_owned());
        workbook.active = 0;
        workbook.meta.book_view_attrs = None;
        let xml = write_workbook_xml(&workbook).expect("workbook xml");
        assert!(xml.contains("<fileVersion appName=\"xl\"/>"));
        assert!(
            xml.contains("<sheets><sheet name=\"First\" sheetId=\"1\" r:id=\"rId1\"/></sheets>")
        );
        assert!(xml.contains("<calcPr fullCalcOnLoad=\"1\"/>"));
        assert!(!xml.contains("<bookViews>"));

        let rels = write_workbook_rels(&base_workbook()).expect("workbook rels");
        assert!(rels.contains("Target=\"worksheets/sheet1.xml\""));
        assert!(rels.contains("Target=\"styles.xml\""));
        assert!(rels.contains("Target=\"sharedStrings.xml\""));

        let mut outside = base_workbook();
        outside.sheets[0].part = "other/sheet1.xml".to_owned();
        let error = write_workbook_rels(&outside).expect_err("part outside xl/");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: worksheet part \"other/sheet1.xml\" is outside xl/"
        );
        Ok(())
    }

    #[test]
    fn conflicting_relationship_prefix_is_rejected_only_when_needed() -> Result<()> {
        let attrs = vec![
            ("xmlns".to_owned(), MAIN_NS.to_owned()),
            ("xmlns:rel".to_owned(), OFFICE_REL_NS.to_owned()),
            ("xmlns:r".to_owned(), "urn:other".to_owned()),
        ];
        let mut book = base_workbook();
        book.meta.root_attrs = attrs.clone();
        assert!(matches!(book.to_bytes(), Err(Error::Unsupported(_))));

        let mut book = base_workbook();
        book.sheets[0].layout.root_attrs = attrs;
        let mut imported = Workbook::from_bytes(&book.to_bytes()?)?;
        imported.add_table(0, "Ledger", addr("A1"), addr("B4"), 1, 0, false)?;
        assert!(matches!(imported.to_bytes(), Err(Error::Unsupported(_))));
        Ok(())
    }

    #[test]
    fn cloned_imported_rules_round_trip_changed_and_cleared_styles() -> Result<()> {
        use crate::{CfRuleKind, Rgb};

        let mut book = base_workbook();
        let original = CfStyle {
            bold: Some(true),
            ..CfStyle::default()
        };
        book.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(addr("A1"), addr("A1"))],
                1,
                false,
                CfRuleKind::Expression {
                    formula: "1".to_owned(),
                },
                original.clone(),
            ),
        )?;
        let mut imported = Workbook::from_bytes(&book.to_bytes()?)?;
        let mut rule = imported.conditional_formats(0)[0].clone();
        assert_eq!(rule.dxf_id, Some(0));
        let edited = CfStyle {
            bold: Some(false),
            font_color: Some(Rgb::new(10, 20, 30)),
            fill_color: Some(Rgb::new(40, 50, 60)),
            ..CfStyle::default()
        };
        rule.priority = 2;
        rule.style = edited.clone();
        imported.add_conditional_format(0, rule.clone())?;
        rule.priority = 3;
        rule.style = CfStyle::default();
        imported.add_conditional_format(0, rule)?;

        let reopened = Workbook::from_bytes(&imported.to_bytes()?)?;
        let rules = reopened.conditional_formats(0);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].style, original);
        assert_eq!(rules[0].dxf_id, Some(0));
        assert_eq!(rules[1].style, edited);
        assert_eq!(rules[2].style, CfStyle::default());
        assert_eq!(rules[2].dxf_id, None);
        Ok(())
    }

    #[test]
    fn validate_workbook_rejects_invalid_workbook_structure() {
        let mut workbook = base_workbook();
        workbook.sheets.clear();
        expect_write_error(
            &workbook,
            "invalid spreadsheet package: a workbook must contain at least one worksheet",
        );

        let mut workbook = base_workbook();
        workbook.active = 1;
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: active sheet index 1 is outside 0..1",
        );

        let mut workbook = base_workbook();
        workbook.sheets.push(second_sheet());
        workbook.sheets[1].name = "first".to_owned();
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate worksheet name \"first\"",
        );

        let mut workbook = base_workbook();
        workbook.sheets.push(second_sheet());
        workbook.sheets[1].sheet_id = 0;
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate or zero sheetId 0",
        );

        let mut workbook = base_workbook();
        workbook.sheets.push(second_sheet());
        workbook.sheets[1].sheet_id = 1;
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate or zero sheetId 1",
        );

        let mut workbook = base_workbook();
        workbook.sheets.push(second_sheet());
        workbook.sheets[1].part = "xl/worksheets/custom.xml".to_owned();
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate or non-canonical worksheet part \"xl/worksheets/custom.xml\"",
        );

        let mut workbook = base_workbook();
        workbook.sheets.push(second_sheet());
        workbook.sheets[1].part = "xl/worksheets/sheet1.xml".to_owned();
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate or non-canonical worksheet part \"xl/worksheets/sheet1.xml\"",
        );

        let mut workbook = base_workbook();
        workbook.sheets.push(second_sheet());
        workbook.sheets[1].rel_id = "rId1".to_owned();
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate relationship id \"rId1\"",
        );

        let mut workbook = base_workbook();
        workbook.style_rel_id = Some("rId1".to_owned());
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate relationship id \"rId1\"",
        );

        let mut workbook = base_workbook();
        workbook.shared_rel_id = Some("rId1".to_owned());
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate relationship id \"rId1\"",
        );

        let mut workbook = base_workbook();
        workbook
            .theme_rels
            .push(("rId1".to_owned(), "xl/theme/theme1.xml".to_owned()));
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate relationship id \"rId1\"",
        );

        let mut workbook = base_workbook();
        workbook.extras.push(ExtraPart {
            name: "xl/other.xml".to_owned(),
            data: Vec::new(),
        });
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: unexpected preserved part \"xl/other.xml\"",
        );

        let mut workbook = base_workbook();
        workbook.extras.push(ExtraPart {
            name: CORE_PART.to_owned(),
            data: Vec::new(),
        });
        workbook.extras.push(ExtraPart {
            name: CORE_PART.to_owned(),
            data: Vec::new(),
        });
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: duplicate preserved part \"docProps/core.xml\"",
        );

        let mut workbook = base_workbook();
        workbook
            .theme_rels
            .push(("rId9".to_owned(), "xl/theme/theme1.xml".to_owned()));
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: theme relationship target \"xl/theme/theme1.xml\" has no preserved part",
        );

        let mut workbook = base_workbook();
        workbook.extras.push(ExtraPart {
            name: "xl/theme/theme1.xml".to_owned(),
            data: Vec::new(),
        });
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: preserved theme part \"xl/theme/theme1.xml\" has no relationship",
        );

        let mut workbook = base_workbook();
        workbook.extras.push(ExtraPart {
            name: CORE_PART.to_owned(),
            data: b"<core/>".to_vec(),
        });
        workbook.extras.push(ExtraPart {
            name: APP_PART.to_owned(),
            data: b"<app/>".to_vec(),
        });
        let both = write_root_rels(true, true);
        assert!(both.contains("Target=\"xl/workbook.xml\""));
        assert!(both.contains("Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\""));
        assert!(both.contains("Target=\"docProps/app.xml\""));
        let core_only = write_root_rels(true, false);
        assert!(core_only.contains("docProps/core.xml"));
        assert!(!core_only.contains("docProps/app.xml"));
        let app_only = write_root_rels(false, true);
        assert!(app_only.contains("docProps/app.xml"));
        assert!(!app_only.contains("docProps/core.xml"));
        let none = write_root_rels(false, false);
        assert!(!none.contains("docProps/"));
        let content_types_xml = write_content_types(&workbook);
        assert!(content_types_xml.contains("/docProps/core.xml"));
        assert!(content_types_xml.contains("/docProps/app.xml"));
        workbook
            .meta
            .calc_pr
            .get_or_insert_with(Vec::new)
            .push(("calcId".to_owned(), "1".to_owned()));
        assert!(write_workbook_xml(&workbook)
            .expect("workbook xml with core/app")
            .contains("fullCalcOnLoad"));
    }

    #[test]
    fn validate_workbook_rejects_invalid_cells_and_formulas() {
        let mut workbook = base_workbook();
        let mut styled = cell(CellValue::Empty);
        styled.style = Some(9);
        insert_cell(&mut workbook, 1, 1, styled);
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: style index 9 does not exist",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Number(1.0),
                formula: Some("A1".to_owned()),
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: a formula cell cannot carry a literal value",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some(String::new()),
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: formula must not be empty",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some("A".repeat(MAX_FORMULA_CHARS + 1)),
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: formula exceeds 8192 characters",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some("A1\u{0}".to_owned()),
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "unsupported spreadsheet content (keep the original): sheet 0 cell A1: formula contains an XML-unsafe character",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some("Missing!A1".to_owned()),
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "unsupported spreadsheet content (keep the original): sheet 0 cell A1: formula references unknown worksheet \"Missing\"",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some("A1".to_owned()),
                cached: Some(CellValue::Empty),
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: cached formula value must be a number, text, boolean or error",
        );

        let mut workbook = base_workbook();
        let date = ExcelDate::from_ymd(2026, 12, 23).expect("date");
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some("A1".to_owned()),
                cached: Some(CellValue::Date(date)),
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: cached formula value must be a number, text, boolean or error",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Number(2.0),
                formula: None,
                cached: Some(CellValue::Number(1.0)),
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: literal cell carries a cached formula value",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Date(date),
                formula: None,
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: a date value needs a date number format",
        );

        let mut workbook = base_workbook();
        let date_style = workbook
            .styles
            .register_format(&CellFormat::number_format("yyyy-mm-dd"))
            .expect("date style");
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Number(1.0),
                formula: None,
                cached: None,
                style: Some(date_style),
            },
        );
        expect_write_error(
            &workbook,
            "spreadsheet edit conflict: sheet 0 cell A1: a plain number needs a non-date number format",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Number(f64::NAN),
                formula: None,
                cached: None,
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "invalid spreadsheet package: number must be finite, got NaN",
        );

        let mut workbook = base_workbook();
        insert_cell(
            &mut workbook,
            1,
            1,
            Cell {
                value: CellValue::Empty,
                formula: Some("First!A1".to_owned()),
                cached: Some(CellValue::Error("#BOGUS!".to_owned())),
                style: None,
            },
        );
        expect_write_error(
            &workbook,
            "unsupported spreadsheet content (keep the original): error literal \"#BOGUS!\" is outside the supported set",
        );

        // Valid workbook with literal text, styled cells and formula caches writes cleanly.
        let mut workbook = base_workbook();
        let date_style = workbook
            .styles
            .register_format(&CellFormat::number_format("yyyy-mm-dd"))
            .expect("date style");
        let mut date_cell = cell(CellValue::Date(date));
        date_cell.style = Some(date_style);
        insert_cell(&mut workbook, 1, 1, date_cell);
        insert_cell(
            &mut workbook,
            1,
            2,
            cell(CellValue::Text("Hello".to_owned())),
        );
        let mut formula_cell = Cell {
            value: CellValue::Empty,
            formula: Some("SUM(A1:B1)".to_owned()),
            cached: Some(CellValue::Number(3.0)),
            style: None,
        };
        formula_cell.style = Some(date_style);
        insert_cell(&mut workbook, 2, 1, formula_cell);
        workbook.drop_caches_on_save = false;
        workbook.full_calc_on_load = false;
        let bytes = write_workbook(&workbook).expect("valid workbook writes");
        assert!(bytes.starts_with(b"PK"));
    }
}
