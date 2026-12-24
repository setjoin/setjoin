//! Deterministic XLSX writer for the explicit C01 support profile.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};

use zip::write::SimpleFileOptions;

use super::{
    is_canonical_worksheet_part, is_theme_part, APP_PART, CONTENT_TYPES_PART, CONTENT_TYPE_APP,
    CONTENT_TYPE_CORE, CONTENT_TYPE_SHARED_STRINGS, CONTENT_TYPE_STYLES, CONTENT_TYPE_THEME,
    CONTENT_TYPE_WORKBOOK, CONTENT_TYPE_WORKSHEET, CORE_PART, REL_TYPE_CORE_PROPERTIES,
    REL_TYPE_EXTENDED_PROPERTIES, REL_TYPE_OFFICE_DOCUMENT, REL_TYPE_SHARED_STRINGS,
    REL_TYPE_STYLES, REL_TYPE_THEME, REL_TYPE_WORKSHEET, ROOT_RELS_PART, SHARED_STRINGS_PART,
    STYLES_PART, WORKBOOK_PART, WORKBOOK_RELS_PART,
};
use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::formula::{scan_sheet_references, sheet_names_equal};
use crate::model::{Cell, Row, Sheet, Workbook, MAX_FORMULA_CHARS};
use crate::value::{is_xml_safe_text, validate_text, CellValue};
use crate::xml::{
    escape_attr, escape_text, set_attr, CONTENT_TYPES_NS, MAIN_NS, OFFICE_REL_NS, REL_NS,
};

fn format_number(number: f64) -> String {
    // Rust's Display form is the shortest round-tripping decimal form.
    number.to_string()
}

/// Build the text of one `<c>` element.
fn write_cell(
    out: &mut String,
    address: CellAddr,
    cell: &Cell,
    shared_index: &BTreeMap<String, usize>,
    write_caches: bool,
) -> Result<()> {
    let mut open = format!("<c r=\"{}\"", address.to_a1());
    if let Some(style) = cell.style {
        open.push_str(&format!(" s=\"{style}\""));
    }
    if let Some(formula) = &cell.formula {
        let cached = if write_caches {
            cell.cached.as_ref()
        } else {
            None
        };
        let cell_type = match cached {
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
        out.push_str("<f>");
        out.push_str(&escape_text(formula));
        out.push_str("</f>");
        match cached {
            Some(CellValue::Text(text)) => {
                out.push_str("<v>");
                out.push_str(&escape_text(text));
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
        return Ok(());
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

fn write_row(
    out: &mut String,
    row_index: u32,
    row: &Row,
    shared_index: &BTreeMap<String, usize>,
    write_caches: bool,
) -> Result<()> {
    let open = set_attr(&row.open, "r", &row_index.to_string());
    if row.cells.is_empty() {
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
    for (column, cell) in &row.cells {
        let address = CellAddr::new(row_index, *column)
            .map_err(|error| Error::Invalid(format!("row {row_index} column {column}: {error}")))?;
        write_cell(out, address, cell, shared_index, write_caches)?;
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
) -> Vec<(String, String)> {
    let mut out = attrs.to_vec();
    if !out
        .iter()
        .any(|(name, value)| name == "xmlns" && value == MAIN_NS)
    {
        out.insert(0, ("xmlns".to_owned(), MAIN_NS.to_owned()));
    }
    if require_relationships && !out.iter().any(|(name, _)| name == "xmlns:r") {
        out.push(("xmlns:r".to_owned(), OFFICE_REL_NS.to_owned()));
    }
    out
}

fn write_sheet(
    sheet: &Sheet,
    shared_index: &BTreeMap<String, usize>,
    write_caches: bool,
) -> Result<String> {
    let mut out = String::with_capacity(1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let root_attrs = ensure_root_attrs(&sheet.layout.root_attrs, false);
    out.push_str("<worksheet");
    out.push_str(&attr_list(&root_attrs));
    out.push('>');

    // Schema order: sheetPr, dimension, sheetViews, sheetFormatPr, cols,
    // sheetData, mergeCells, printOptions, pageMargins, pageSetup, headerFooter.
    for (name, xml) in &sheet.layout.before_data {
        if name == "sheetPr" {
            out.push_str(xml);
        }
    }
    if let Some((first, last)) = sheet.used_range() {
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
        for (row_index, row) in &sheet.rows {
            write_row(&mut out, *row_index, row, shared_index, write_caches)?;
        }
        out.push_str("</sheetData>");
    }
    for (_, xml) in &sheet.layout.after_data {
        out.push_str(xml);
    }
    out.push_str("</worksheet>");
    Ok(out)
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
        out.push_str(&escape_text(text));
        out.push_str("</t></si>");
    }
    out.push_str("</sst>");
    out
}

fn write_workbook_xml(workbook: &Workbook) -> Result<String> {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let root_attrs = ensure_root_attrs(&workbook.meta.root_attrs, true);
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
    let recalc = full_calc || drop_caches;
    let mut calc_attrs: Vec<(String, String)> = workbook
        .meta
        .calc_pr
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|(name, _)| name != "fullCalcOnLoad")
        .collect();
    if recalc {
        calc_attrs.push(("fullCalcOnLoad".to_owned(), "1".to_owned()));
    }
    if workbook.meta.calc_pr.is_some() || !calc_attrs.is_empty() {
        out.push_str("<calcPr");
        out.push_str(&attr_list(&calc_attrs));
        out.push_str("/>");
    }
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
    validate_workbook(workbook)?;
    let (drop_caches, _full_calc) = workbook.write_hints();
    // `full_calc_on_load` alone keeps existing caches; only an actual value or
    // formula edit (`drop_caches_on_save`) discards them.
    let write_caches = !drop_caches;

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

    let styles_xml = workbook.styles.render()?;
    let shared_xml = write_shared_strings(&shared, occurrences);
    let workbook_xml = write_workbook_xml(workbook)?;
    let workbook_rels = write_workbook_rels(workbook)?;
    let has_core = workbook.extras.iter().any(|part| part.name == CORE_PART);
    let has_app = workbook.extras.iter().any(|part| part.name == APP_PART);
    let root_rels = write_root_rels(has_core, has_app);
    let content_types = write_content_types(workbook);
    let mut sheet_xml: Vec<(String, String)> = Vec::new();
    for sheet in &workbook.sheets {
        sheet_xml.push((
            sheet.part.clone(),
            write_sheet(sheet, &shared_index, write_caches)?,
        ));
    }

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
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
