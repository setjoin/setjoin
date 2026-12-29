//! B09-W02: narrow read-only XLSX table reader built on `zip` and
//! `roxmltree` only.
//!
//! The reader loads the caller-selected worksheet by explicit sheet name and
//! extracts header/cell values, leading-zero text, date serials (1900 or 1904
//! date system), and formula status. It never modifies the package, extracts
//! entries to disk, evaluates formulas or follows external relationships.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use roxmltree::{Document as XmlDocument, Node, ParsingOptions};
use zip::result::ZipError;
use zip::ZipArchive;

use crate::mail_merge::{
    validate_headers, Cell, CellValue, DataRow, DataSourceFormat, DataTable, DataVersion,
    DateSystem, FormulaStatus, MailMergeError, SourceEncoding, TableLimits, SPREADSHEETML_NS,
};
use crate::package::declared_entry_count;

const RELS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const OFFICE_REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const WORKBOOK_PART: &str = "xl/workbook.xml";
const WORKBOOK_RELS_PART: &str = "xl/_rels/workbook.xml.rels";
const WORKSHEET_REL_TYPES: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/worksheet",
];
const SHARED_STRINGS_REL_TYPES: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/sharedStrings",
];
const STYLES_REL_TYPES: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/styles",
];

/// How formula cached results are confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FormulaPolicy {
    /// Default: a fresh cached scalar (numeric/boolean) result is confirmed when
    /// the workbook is not marked stale (`fullCalcOnLoad`/`forceFullCalc`).
    /// Missing caches, cached string results and stale workbooks remain
    /// unconfirmed; error results are formula errors.
    #[default]
    AcceptFreshCachedValues,
    /// Require explicit confirmation for every formula: every formula cell is
    /// flagged as an unconfirmed formula and blocks its row.
    RequireConfirmation,
}

/// Options for [`parse_xlsx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XlsxOptions {
    /// Explicit worksheet name. Missing, empty and ambiguous names are
    /// rejected.
    pub sheet_name: String,
    /// Formula confirmation policy.
    pub formula_policy: FormulaPolicy,
    /// Resource bounds.
    pub limits: TableLimits,
}

impl XlsxOptions {
    /// Default options selecting an explicit worksheet.
    pub fn new(sheet_name: impl Into<String>) -> Self {
        Self {
            sheet_name: sheet_name.into(),
            formula_policy: FormulaPolicy::AcceptFreshCachedValues,
            limits: TableLimits::default(),
        }
    }
}

/// Parse a caller-selected worksheet from an XLSX package into the shared
/// [`DataTable`] model.
pub fn parse_xlsx(bytes: &[u8], options: &XlsxOptions) -> Result<DataTable, MailMergeError> {
    let limits = &options.limits;
    if options.sheet_name.trim().is_empty() {
        return Err(MailMergeError::InvalidSheetName(options.sheet_name.clone()));
    }
    let mut archive = inspect_zip(bytes, limits)?;
    let mut reader = PartReader::new(limits.max_uncompressed_bytes);

    let workbook_bytes =
        reader.read_required(&mut archive, WORKBOOK_PART, limits.max_part_bytes)?;
    let workbook_info = {
        let text = part_text(WORKBOOK_PART, &workbook_bytes)?;
        let document = parse_xlsx_xml(WORKBOOK_PART, text, limits)?;
        check_xml_depth(WORKBOOK_PART, &document, limits.max_xml_depth)?;
        parse_workbook_dom(&document)?
    };
    let selected = select_sheet(&workbook_info.sheets, &options.sheet_name)?;

    let rels_bytes =
        reader.read_required(&mut archive, WORKBOOK_RELS_PART, limits.max_part_bytes)?;
    let rels = {
        let text = part_text(WORKBOOK_RELS_PART, &rels_bytes)?;
        let document = parse_xlsx_xml(WORKBOOK_RELS_PART, text, limits)?;
        check_xml_depth(WORKBOOK_RELS_PART, &document, limits.max_xml_depth)?;
        parse_rels_dom(&document)?
    };
    let relationship = rels.get(&selected.rel_id).ok_or_else(|| {
        MailMergeError::InvalidXlsx(format!(
            "worksheet {:?} relationship {:?} is missing from {WORKBOOK_RELS_PART}",
            selected.name, selected.rel_id
        ))
    })?;
    if !WORKSHEET_REL_TYPES.contains(&relationship.rel_type.as_str()) {
        return Err(MailMergeError::InvalidXlsx(format!(
            "worksheet {:?} relationship {:?} has type {:?}",
            selected.name, selected.rel_id, relationship.rel_type
        )));
    }
    if relationship.external {
        return Err(MailMergeError::InvalidXlsx(format!(
            "worksheet {:?} relationship {:?} is external",
            selected.name, selected.rel_id
        )));
    }
    let worksheet_part = resolve_workbook_target("worksheet", &relationship.target)?;

    let shared_strings_part =
        resolve_optional_workbook_part(&rels, "sharedStrings", SHARED_STRINGS_REL_TYPES)?;
    let shared_strings = match shared_strings_part {
        Some(part) => {
            let shared_bytes = reader.read_required(&mut archive, &part, limits.max_part_bytes)?;
            let text = part_text(&part, &shared_bytes)?;
            let document = parse_xlsx_xml(&part, text, limits)?;
            check_xml_depth(&part, &document, limits.max_xml_depth)?;
            Some(parse_shared_strings_dom(&part, &document)?)
        }
        None => None,
    };

    let styles_part = resolve_optional_workbook_part(&rels, "styles", STYLES_REL_TYPES)?;
    let styles = match styles_part {
        Some(part) => {
            let style_bytes = reader.read_required(&mut archive, &part, limits.max_part_bytes)?;
            let text = part_text(&part, &style_bytes)?;
            let document = parse_xlsx_xml(&part, text, limits)?;
            check_xml_depth(&part, &document, limits.max_xml_depth)?;
            parse_styles_dom(&part, &document)?
        }
        None => Styles::default(),
    };

    let sheet_bytes = reader.read_required(&mut archive, &worksheet_part, limits.max_part_bytes)?;
    let (rows, mut materialized) = {
        let text = part_text(&worksheet_part, &sheet_bytes)?;
        let document = parse_xlsx_xml(&worksheet_part, text, limits)?;
        check_xml_depth(&worksheet_part, &document, limits.max_xml_depth)?;
        let mut context = CellContext {
            shared_strings: shared_strings.as_deref(),
            styles: &styles,
            date_system: if workbook_info.date1904 {
                DateSystem::Excel1904
            } else {
                DateSystem::Excel1900
            },
            workbook_stale: workbook_info.stale,
            sheet_stale: false,
            policy: options.formula_policy,
            limits,
            materialized: MaterializedBudget::new(limits.max_materialized_bytes),
        };
        let rows = parse_worksheet_dom(&worksheet_part, &document, &selected.name, &mut context)?;
        (rows, context.materialized)
    };

    let headers = {
        let Some(header_row) = rows.first() else {
            return Err(MailMergeError::EmptySheet(selected.name.clone()));
        };
        if header_row.row_index != 1 {
            return Err(MailMergeError::InvalidXlsx(format!(
                "worksheet {:?} header row must be row 1, found row {}",
                selected.name, header_row.row_index
            )));
        }
        let header_width = header_row
            .cells
            .keys()
            .next_back()
            .map_or(0, |column| column.saturating_add(1));
        if header_width == 0 {
            return Err(MailMergeError::EmptySheet(selected.name.clone()));
        }
        // A sparse header can expand to the last referenced column before
        // header validation. Budget the dense slots just as for data rows.
        materialized.charge_capacity(header_width.checked_mul(std::mem::size_of::<String>()))?;
        let mut header_cells = Vec::with_capacity(header_width);
        for column in 0..header_width {
            let cell = header_row.cells.get(&column);
            let header = match cell {
                None => String::new(),
                Some(cell) => match &cell.value {
                    CellValue::Empty if matches!(cell.formula, FormulaStatus::Literal) => {
                        String::new()
                    }
                    _ => cell.display_text().ok_or_else(|| {
                        MailMergeError::InvalidXlsx(format!(
                            "worksheet {:?} header cell at column {} is not a confirmed literal",
                            selected.name,
                            column + 1
                        ))
                    })?,
                },
            };
            if header.len() > limits.max_cell_bytes {
                return Err(MailMergeError::CellTooLarge {
                    row: 1,
                    column: column + 1,
                    bytes: header.len(),
                    limit: limits.max_cell_bytes,
                });
            }
            header_cells.push(header);
        }
        validate_headers(header_cells, limits.max_columns)?
    };

    let data_row_count = rows.len().saturating_sub(1);
    if data_row_count > limits.max_rows {
        return Err(MailMergeError::TooManyRows {
            rows: data_row_count,
            limit: limits.max_rows,
        });
    }
    materialized.charge_capacity(data_row_count.checked_mul(std::mem::size_of::<DataRow>()))?;
    let mut data_rows = Vec::with_capacity(data_row_count);
    let mut rows = rows.into_iter();
    let _header_row = rows.next();
    for mut row in rows {
        let row_width = row
            .cells
            .keys()
            .next_back()
            .map_or(0, |column| column.saturating_add(1));
        let width = headers.len().max(row_width);
        materialized.charge_capacity(width.checked_mul(std::mem::size_of::<Cell>()))?;
        let mut cells = Vec::with_capacity(width);
        for column in 0..width {
            cells.push(row.cells.remove(&column).unwrap_or_else(Cell::empty));
        }
        data_rows.push(DataRow {
            row_index: row.row_index,
            cells,
        });
    }
    Ok(DataTable {
        format: DataSourceFormat::Xlsx,
        version: DataVersion::from_bytes(bytes),
        encoding: SourceEncoding::Utf8,
        sheet: Some(selected.name.clone()),
        headers,
        rows: data_rows,
    })
}

struct SheetEntry {
    name: String,
    rel_id: String,
}

struct WorkbookInfo {
    date1904: bool,
    stale: bool,
    sheets: Vec<SheetEntry>,
}

struct Relationship {
    rel_type: String,
    target: String,
    external: bool,
}

#[derive(Default)]
struct Styles {
    formats: Vec<NumberFormatKind>,
}

impl Styles {
    fn kind_for(
        &self,
        style_index: u32,
        cell_ref: &str,
    ) -> Result<NumberFormatKind, MailMergeError> {
        if self.formats.is_empty() {
            if style_index == 0 {
                return Ok(NumberFormatKind::General);
            }
            return Err(MailMergeError::InvalidXlsx(format!(
                "cell {cell_ref} references style index {style_index}, but workbook styles define no cell formats"
            )));
        }
        let index = usize::try_from(style_index).map_err(|_| {
            MailMergeError::InvalidXlsx(format!(
                "cell {cell_ref} style index {style_index} is too large"
            ))
        })?;
        self.formats.get(index).copied().ok_or_else(|| {
            MailMergeError::InvalidXlsx(format!(
                "cell {cell_ref} references missing style index {style_index}"
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumberFormatKind {
    General,
    Date,
    Time,
    Duration,
    Text,
    ZeroPadded { width: usize },
}

struct CellContext<'a> {
    shared_strings: Option<&'a [String]>,
    styles: &'a Styles,
    date_system: DateSystem,
    workbook_stale: bool,
    sheet_stale: bool,
    policy: FormulaPolicy,
    limits: &'a TableLimits,
    materialized: MaterializedBudget,
}

struct MaterializedBudget {
    used: usize,
    limit: usize,
}

impl MaterializedBudget {
    fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), MailMergeError> {
        let next = self.used.saturating_add(bytes);
        if next > self.limit {
            return Err(MailMergeError::MaterializedTooLarge {
                bytes: next,
                limit: self.limit,
            });
        }
        self.used = next;
        Ok(())
    }

    fn charge_capacity(&mut self, bytes: Option<usize>) -> Result<(), MailMergeError> {
        match bytes {
            Some(bytes) => self.charge(bytes),
            None => Err(MailMergeError::MaterializedTooLarge {
                bytes: usize::MAX,
                limit: self.limit,
            }),
        }
    }
}

struct SheetRow {
    row_index: usize,
    cells: BTreeMap<usize, Cell>,
}

struct RawCell {
    cell_type: Option<String>,
    style_index: u32,
    formula: Option<RawFormula>,
    cached: Option<String>,
    inline: Option<String>,
}

struct RawFormula {
    text: String,
    kind: Option<String>,
    calculate_cell: bool,
    range: Option<FormulaRange>,
}

struct FormulaRange {
    reference: String,
    anchor_ref: String,
    start_row: usize,
    start_col: usize,
    end_row: usize,
    end_col: usize,
    formula: String,
}

fn part_text<'a>(part: &str, bytes: &'a [u8]) -> Result<&'a str, MailMergeError> {
    std::str::from_utf8(bytes).map_err(|error| MailMergeError::InvalidXml {
        part: part.to_string(),
        detail: format!("part is not valid UTF-8 at byte {}", error.valid_up_to()),
    })
}

fn parse_xlsx_xml<'a>(
    part: &str,
    text: &'a str,
    limits: &TableLimits,
) -> Result<XmlDocument<'a>, MailMergeError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: limits.max_xml_nodes,
        ..ParsingOptions::default()
    };
    XmlDocument::parse_with_options(text, options).map_err(|error| MailMergeError::InvalidXml {
        part: part.to_string(),
        detail: error.to_string(),
    })
}

fn check_xml_depth(
    part: &str,
    document: &XmlDocument<'_>,
    limit: usize,
) -> Result<(), MailMergeError> {
    let mut stack: Vec<(Node<'_, '_>, usize)> = vec![(document.root_element(), 1)];
    while let Some((node, depth)) = stack.pop() {
        if depth > limit {
            return Err(MailMergeError::XmlTooDeep {
                part: part.to_string(),
                depth,
                limit,
            });
        }
        for child in node.children().filter(Node::is_element) {
            stack.push((child, depth.saturating_add(1)));
        }
    }
    Ok(())
}

fn parse_bool_attr(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

fn parse_u32_attr(value: &str, context: &str) -> Result<u32, MailMergeError> {
    value.trim().parse::<u32>().map_err(|_| {
        MailMergeError::InvalidXlsx(format!("{context}: invalid unsigned integer {value:?}"))
    })
}

fn validate_entry_name(name: &str) -> Result<(), MailMergeError> {
    if name.is_empty()
        || name.len() > 512
        || name.contains('\0')
        || name.contains('\\')
        || name.starts_with('/')
        || name
            .split('/')
            .any(|component| component == ".." || component == ".")
    {
        return Err(MailMergeError::UnsafeEntryName(name.to_string()));
    }
    Ok(())
}

fn inspect_zip<'a>(
    bytes: &'a [u8],
    limits: &TableLimits,
) -> Result<ZipArchive<Cursor<&'a [u8]>>, MailMergeError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(MailMergeError::PackageTooLarge {
            bytes: bytes.len(),
            limit: limits.max_input_bytes,
        });
    }
    if let Some(declared) = declared_entry_count(bytes) {
        if declared > limits.max_zip_entries {
            return Err(MailMergeError::TooManyEntries {
                declared,
                limit: limits.max_zip_entries,
            });
        }
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| MailMergeError::InvalidZip(error.to_string()))?;
    if archive.has_duplicate_names() {
        return Err(MailMergeError::DuplicateEntry(
            "central directory contains duplicate entry names".to_string(),
        ));
    }
    if archive.len() > limits.max_zip_entries {
        return Err(MailMergeError::TooManyEntries {
            declared: archive.len(),
            limit: limits.max_zip_entries,
        });
    }
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut declared_total: u64 = 0;
    for index in 0..archive.len() {
        let file = archive
            .by_index_raw(index)
            .map_err(|error| MailMergeError::InvalidZip(format!("entry {index}: {error}")))?;
        let name = match file.name() {
            Ok(name) => name.into_owned(),
            Err(_) => {
                return Err(MailMergeError::UnsafeEntryName(format!(
                    "entry {index} has a non-UTF-8 name"
                )));
            }
        };
        validate_entry_name(&name)?;
        if file.encrypted() {
            return Err(MailMergeError::EncryptedEntry(name));
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(MailMergeError::DuplicateEntry(name));
        }
        declared_total = declared_total.checked_add(file.size()).ok_or(
            MailMergeError::UncompressedTooLarge {
                bytes: u64::MAX,
                limit: limits.max_uncompressed_bytes as u64,
            },
        )?;
        if declared_total > limits.max_uncompressed_bytes as u64 {
            return Err(MailMergeError::UncompressedTooLarge {
                bytes: declared_total,
                limit: limits.max_uncompressed_bytes as u64,
            });
        }
    }
    Ok(archive)
}

struct PartReader {
    remaining: u64,
    limit: u64,
}

impl PartReader {
    fn new(limit: usize) -> Self {
        let limit = limit as u64;
        Self {
            remaining: limit,
            limit,
        }
    }

    fn read_optional(
        &mut self,
        archive: &mut ZipArchive<Cursor<&[u8]>>,
        name: &str,
        part_limit: usize,
    ) -> Result<Option<Vec<u8>>, MailMergeError> {
        let file = match archive.by_name(name) {
            Ok(file) => file,
            Err(ZipError::FileNotFound) => return Ok(None),
            Err(error) => {
                return Err(MailMergeError::InvalidZip(format!(
                    "could not open part {name}: {error}"
                )));
            }
        };
        if file.encrypted() {
            return Err(MailMergeError::EncryptedEntry(name.to_string()));
        }
        let remaining = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let allowed = remaining.min(part_limit);
        let mut limited = file.take(allowed.saturating_add(1) as u64);
        let mut bytes = Vec::new();
        limited.read_to_end(&mut bytes).map_err(|error| {
            MailMergeError::InvalidZip(format!("could not read part {name}: {error}"))
        })?;
        if bytes.len() > allowed {
            if bytes.len() > part_limit {
                return Err(MailMergeError::PartTooLarge {
                    part: name.to_string(),
                    bytes: bytes.len(),
                    limit: part_limit,
                });
            }
            let consumed = self.limit.saturating_sub(self.remaining);
            return Err(MailMergeError::UncompressedTooLarge {
                bytes: consumed.saturating_add(bytes.len() as u64),
                limit: self.limit,
            });
        }
        self.remaining = self.remaining.saturating_sub(bytes.len() as u64);
        Ok(Some(bytes))
    }

    fn read_required(
        &mut self,
        archive: &mut ZipArchive<Cursor<&[u8]>>,
        name: &str,
        part_limit: usize,
    ) -> Result<Vec<u8>, MailMergeError> {
        self.read_optional(archive, name, part_limit)?
            .ok_or_else(|| MailMergeError::MissingPart(name.to_string()))
    }
}

fn parse_workbook_dom(document: &XmlDocument<'_>) -> Result<WorkbookInfo, MailMergeError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(SPREADSHEETML_NS) || root.tag_name().name() != "workbook"
    {
        return Err(MailMergeError::InvalidXml {
            part: WORKBOOK_PART.to_string(),
            detail: "root element is not a SpreadsheetML workbook".to_string(),
        });
    }
    let mut info = WorkbookInfo {
        date1904: false,
        stale: false,
        sheets: Vec::new(),
    };
    let mut seen_workbook_pr = false;
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(SPREADSHEETML_NS) {
            continue;
        }
        match child.tag_name().name() {
            "workbookPr" => {
                if seen_workbook_pr {
                    return Err(MailMergeError::InvalidXlsx("duplicate workbookPr".into()));
                }
                seen_workbook_pr = true;
                if let Some(value) = child.attribute("date1904") {
                    info.date1904 = parse_bool_attr(value).ok_or_else(|| {
                        MailMergeError::InvalidXlsx(format!(
                            "workbookPr/@date1904 is not a boolean: {value:?}"
                        ))
                    })?;
                }
            }
            "calcPr" => {
                for attribute in ["fullCalcOnLoad", "forceFullCalc"] {
                    if let Some(value) = child.attribute(attribute) {
                        let enabled = parse_bool_attr(value).ok_or_else(|| {
                            MailMergeError::InvalidXlsx(format!(
                                "calcPr/@{attribute} is not a boolean: {value:?}"
                            ))
                        })?;
                        if enabled {
                            info.stale = true;
                        }
                    }
                }
                if let Some(value) = child.attribute("calcCompleted") {
                    let completed = parse_bool_attr(value).ok_or_else(|| {
                        MailMergeError::InvalidXlsx(format!(
                            "calcPr/@calcCompleted is not a boolean: {value:?}"
                        ))
                    })?;
                    if !completed {
                        info.stale = true;
                    }
                }
                if let Some(value) = child.attribute("calcMode") {
                    match value.trim() {
                        "auto" => {}
                        "manual" | "autoNoTable" => info.stale = true,
                        _ => {
                            return Err(MailMergeError::InvalidXlsx(format!(
                                "calcPr/@calcMode is not a recognized calculation mode: {value:?}"
                            )));
                        }
                    }
                }
                if let Some(value) = child.attribute("calcOnSave") {
                    let enabled = parse_bool_attr(value).ok_or_else(|| {
                        MailMergeError::InvalidXlsx(format!(
                            "calcPr/@calcOnSave is not a boolean: {value:?}"
                        ))
                    })?;
                    if !enabled {
                        info.stale = true;
                    }
                }
            }
            "sheets" => {
                for sheet in child.children().filter(Node::is_element) {
                    if sheet.tag_name().namespace() != Some(SPREADSHEETML_NS)
                        || sheet.tag_name().name() != "sheet"
                    {
                        continue;
                    }
                    let name = sheet.attribute("name").ok_or_else(|| {
                        MailMergeError::InvalidXlsx("sheet element without name".to_string())
                    })?;
                    if name.trim().is_empty() {
                        return Err(MailMergeError::InvalidXlsx(
                            "sheet element with empty name".to_string(),
                        ));
                    }
                    let rel_id = sheet.attribute((OFFICE_REL_NS, "id")).ok_or_else(|| {
                        MailMergeError::InvalidXlsx(format!("sheet {name:?} is missing r:id"))
                    })?;
                    info.sheets.push(SheetEntry {
                        name: name.to_string(),
                        rel_id: rel_id.to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(info)
}

fn select_sheet<'a>(
    sheets: &'a [SheetEntry],
    requested: &str,
) -> Result<&'a SheetEntry, MailMergeError> {
    let folded = requested.to_ascii_lowercase();
    let matches: Vec<&SheetEntry> = sheets
        .iter()
        .filter(|sheet| sheet.name.to_ascii_lowercase() == folded)
        .collect();
    match matches.as_slice() {
        [] => Err(MailMergeError::MissingSheet {
            requested: requested.to_string(),
            available: sheets.iter().map(|sheet| sheet.name.clone()).collect(),
        }),
        [only] => Ok(*only),
        _ => Err(MailMergeError::AmbiguousSheet(requested.to_string())),
    }
}

fn parse_rels_dom(
    document: &XmlDocument<'_>,
) -> Result<BTreeMap<String, Relationship>, MailMergeError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(RELS_NS) || root.tag_name().name() != "Relationships" {
        return Err(MailMergeError::InvalidXml {
            part: WORKBOOK_RELS_PART.to_string(),
            detail: "root element is not a package Relationships element".to_string(),
        });
    }
    let mut relationships = BTreeMap::new();
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(RELS_NS)
            || child.tag_name().name() != "Relationship"
        {
            continue;
        }
        let id = child
            .attribute("Id")
            .ok_or_else(|| MailMergeError::InvalidXml {
                part: WORKBOOK_RELS_PART.to_string(),
                detail: "relationship without Id".to_string(),
            })?;
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(MailMergeError::InvalidXml {
                part: WORKBOOK_RELS_PART.to_string(),
                detail: "invalid relationship Id".to_string(),
            });
        }
        let rel_type = child
            .attribute("Type")
            .ok_or_else(|| MailMergeError::InvalidXml {
                part: WORKBOOK_RELS_PART.to_string(),
                detail: "relationship without Type".to_string(),
            })?;
        let target = child
            .attribute("Target")
            .ok_or_else(|| MailMergeError::InvalidXml {
                part: WORKBOOK_RELS_PART.to_string(),
                detail: "relationship without Target".to_string(),
            })?;
        let external = match child.attribute("TargetMode") {
            None => false,
            Some(mode) if mode.eq_ignore_ascii_case("External") => true,
            Some(mode) if mode.eq_ignore_ascii_case("Internal") => false,
            Some(mode) => {
                return Err(MailMergeError::InvalidXlsx(format!(
                    "relationship {id:?} has unknown TargetMode {mode:?}"
                )));
            }
        };
        let relationship = Relationship {
            rel_type: rel_type.to_string(),
            target: target.to_string(),
            external,
        };
        if relationships.insert(id.to_string(), relationship).is_some() {
            return Err(MailMergeError::InvalidXlsx(format!(
                "duplicate relationship id {id:?} in {WORKBOOK_RELS_PART}"
            )));
        }
    }
    Ok(relationships)
}

fn resolve_optional_workbook_part(
    rels: &BTreeMap<String, Relationship>,
    kind: &str,
    rel_types: &[&str],
) -> Result<Option<String>, MailMergeError> {
    let mut resolved: Option<(&str, String)> = None;
    for (id, relationship) in rels {
        if !rel_types.contains(&relationship.rel_type.as_str()) {
            continue;
        }
        if relationship.external {
            return Err(MailMergeError::InvalidXlsx(format!(
                "{kind} relationship {id:?} is external"
            )));
        }
        let target_part = resolve_workbook_target(kind, &relationship.target)?;
        if let Some((previous_id, previous_part)) = &resolved {
            return Err(MailMergeError::InvalidXlsx(format!(
                "multiple {kind} relationships in {WORKBOOK_RELS_PART}: {previous_id:?} ({previous_part}) and {id:?} ({target_part})"
            )));
        }
        resolved = Some((id.as_str(), target_part));
    }
    Ok(resolved.map(|(_, part)| part))
}

fn resolve_workbook_target(kind: &str, target: &str) -> Result<String, MailMergeError> {
    let target = target.trim();
    if target.is_empty()
        || target.starts_with("//")
        || target.contains('\0')
        || target.contains('\\')
        || target.contains(':')
        || target.contains('#')
        || target.contains('?')
    {
        return Err(MailMergeError::InvalidXlsx(format!(
            "unsafe {kind} relationship target {target:?}"
        )));
    }
    let relative = match target.strip_prefix('/') {
        Some(stripped) => stripped.to_string(),
        None => format!("xl/{target}"),
    };
    let mut components: Vec<&str> = Vec::new();
    for component in relative.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if components.pop().is_none() {
                    return Err(MailMergeError::InvalidXlsx(format!(
                        "{kind} target {target:?} escapes the package root"
                    )));
                }
            }
            other => components.push(other),
        }
    }
    if components.is_empty() {
        return Err(MailMergeError::InvalidXlsx(format!(
            "{kind} target {target:?} resolves to nothing"
        )));
    }
    let resolved = components.join("/");
    if !resolved.starts_with("xl/") || !resolved.ends_with(".xml") {
        return Err(MailMergeError::InvalidXlsx(format!(
            "{kind} target {target:?} resolves outside xl/*.xml ({resolved})"
        )));
    }
    Ok(resolved)
}

fn parse_shared_strings_dom(
    part: &str,
    document: &XmlDocument<'_>,
) -> Result<Vec<String>, MailMergeError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(SPREADSHEETML_NS) || root.tag_name().name() != "sst" {
        return Err(MailMergeError::InvalidXml {
            part: part.to_string(),
            detail: "root element is not a SpreadsheetML sst".to_string(),
        });
    }
    let mut strings = Vec::new();
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() == Some(SPREADSHEETML_NS) && child.tag_name().name() == "si"
        {
            strings.push(collect_rich_text(child)?);
        }
    }
    Ok(strings)
}

fn collect_rich_text(node: Node<'_, '_>) -> Result<String, MailMergeError> {
    let mut output = String::new();
    for child in node.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(SPREADSHEETML_NS) {
            continue;
        }
        match child.tag_name().name() {
            "t" => append_xstring(&element_text(child), &mut output)?,
            "r" => {
                for run_child in child.children().filter(Node::is_element) {
                    if run_child.tag_name().namespace() == Some(SPREADSHEETML_NS)
                        && run_child.tag_name().name() == "t"
                    {
                        append_xstring(&element_text(run_child), &mut output)?;
                    }
                }
            }
            "rPh" | "phoneticPr" => {}
            _ => {}
        }
    }
    Ok(output)
}

// Each SpreadsheetML <t> is a separate ST_Xstring. Consume escapes only from
// the input, so _x005F_x0041_ yields the literal _x0041_ even in rich text.
fn append_xstring(mut input: &str, output: &mut String) -> Result<(), MailMergeError> {
    while let Some(index) = input.find('_') {
        output.push_str(&input[..index]);
        input = &input[index..];
        let mut units = std::iter::from_fn(|| {
            let (token, rest) = input.split_at_checked(7)?;
            let digits = token.strip_prefix("_x")?.strip_suffix('_')?;
            if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            let unit = u16::from_str_radix(digits, 16).ok()?;
            input = rest;
            Some(unit)
        })
        .peekable();
        if units.peek().is_none() {
            output.push('_');
            input = &input[1..];
            continue;
        }
        for character in char::decode_utf16(units) {
            let character = character.map_err(|_| {
                MailMergeError::InvalidXlsx("unpaired surrogate in SpreadsheetML string".into())
            })?;
            // Escapes bypass the XML reader's character checks. Keep values
            // representable in the generated WordprocessingML.
            if !matches!(character, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..) {
                return Err(MailMergeError::InvalidXlsx(
                    "SpreadsheetML string contains an invalid XML character".into(),
                ));
            }
            output.push(character);
        }
    }
    output.push_str(input);
    Ok(())
}

fn element_text(node: Node<'_, '_>) -> String {
    let mut output = String::new();
    for child in node.children() {
        if child.is_text() {
            output.push_str(child.text().unwrap_or(""));
        }
    }
    output
}

fn parse_styles_dom(part: &str, document: &XmlDocument<'_>) -> Result<Styles, MailMergeError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(SPREADSHEETML_NS)
        || root.tag_name().name() != "styleSheet"
    {
        return Err(MailMergeError::InvalidXml {
            part: part.to_string(),
            detail: "root element is not a SpreadsheetML styleSheet".to_string(),
        });
    }
    let mut custom_formats: BTreeMap<u32, NumberFormatKind> = BTreeMap::new();
    let mut xf_num_fmt_ids: Vec<u32> = Vec::new();
    let mut seen_cell_xfs = false;
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(SPREADSHEETML_NS) {
            continue;
        }
        match child.tag_name().name() {
            "numFmts" => {
                for num_fmt in child.children().filter(Node::is_element) {
                    if num_fmt.tag_name().namespace() != Some(SPREADSHEETML_NS)
                        || num_fmt.tag_name().name() != "numFmt"
                    {
                        continue;
                    }
                    let id = num_fmt.attribute("numFmtId").ok_or_else(|| {
                        MailMergeError::InvalidXlsx(
                            "styles.xml numFmt without numFmtId".to_string(),
                        )
                    })?;
                    let id = parse_u32_attr(id, "styles.xml numFmt")?;
                    let code = num_fmt.attribute("formatCode").ok_or_else(|| {
                        MailMergeError::InvalidXlsx(
                            "styles.xml numFmt without formatCode".to_string(),
                        )
                    })?;
                    if custom_formats
                        .insert(id, classify_format(id, Some(code)))
                        .is_some()
                    {
                        return Err(MailMergeError::InvalidXlsx(format!(
                            "duplicate numFmtId {id}"
                        )));
                    }
                }
            }
            "cellXfs" => {
                if seen_cell_xfs {
                    return Err(MailMergeError::InvalidXlsx("duplicate cellXfs".into()));
                }
                seen_cell_xfs = true;
                for xf in child.children().filter(Node::is_element) {
                    if xf.tag_name().namespace() != Some(SPREADSHEETML_NS)
                        || xf.tag_name().name() != "xf"
                    {
                        continue;
                    }
                    let num_fmt_id = match xf.attribute("numFmtId") {
                        Some(value) => parse_u32_attr(value, "styles.xml cellXfs/xf")?,
                        None => 0,
                    };
                    xf_num_fmt_ids.push(num_fmt_id);
                }
            }
            _ => {}
        }
    }
    let formats = xf_num_fmt_ids
        .into_iter()
        .map(|id| {
            custom_formats
                .get(&id)
                .copied()
                .unwrap_or_else(|| classify_format(id, None))
        })
        .collect();
    Ok(Styles { formats })
}

fn classify_format(num_fmt_id: u32, custom: Option<&str>) -> NumberFormatKind {
    if num_fmt_id == 49 {
        return NumberFormatKind::Text;
    }
    if let Some(code) = custom {
        let trimmed = code.trim();
        if trimmed == "@" {
            return NumberFormatKind::Text;
        }
        return classify_format_code(code).unwrap_or(NumberFormatKind::General);
    }
    // Match the localized clock formats in spreadsheet/src/format.rs.
    match num_fmt_id {
        14..=17 | 22 | 27..=31 | 36 | 50..=54 | 57..=58 => NumberFormatKind::Date,
        18..=21 | 32..=35 | 45 | 47 | 55..=56 => NumberFormatKind::Time,
        46 => NumberFormatKind::Duration,
        _ => NumberFormatKind::General,
    }
}

fn classify_format_code(code: &str) -> Option<NumberFormatKind> {
    let mut in_quote = false;
    let mut in_bracket = false;
    let mut bracket_content = String::new();
    let mut characters = code.chars();
    let mut has_date = false;
    let mut after_hour = false;
    let mut pending_month = false;
    let mut has_time = false;
    let mut has_elapsed = false;
    while let Some(character) = characters.next() {
        if in_quote {
            if character == '"' {
                in_quote = false;
            }
            continue;
        }
        if in_bracket {
            if character == ']' {
                in_bracket = false;
                let token = bracket_content.trim().to_ascii_lowercase();
                if !token.is_empty() && token.chars().all(|inner| matches!(inner, 'h' | 'm' | 's'))
                {
                    has_time = true;
                    has_elapsed = true;
                    after_hour = token.starts_with('h');
                    if token.starts_with('s') {
                        pending_month = false;
                    }
                }
                bracket_content.clear();
            } else {
                bracket_content.push(character);
            }
            continue;
        }
        match character {
            '"' => in_quote = true,
            '[' => {
                in_bracket = true;
                bracket_content.clear();
            }
            '\\' | '_' | '*' => {
                let _ = characters.next();
            }
            'y' | 'Y' | 'd' | 'D' => has_date = true,
            'a' | 'A' => {
                // Consume the M's in AM/PM as part of the clock marker.
                for suffix in ["M/PM", "/P"] {
                    if characters
                        .as_str()
                        .get(..suffix.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
                    {
                        let _ = characters.nth(suffix.len() - 1);
                        has_time = true;
                        break;
                    }
                }
            }
            'h' | 'H' => {
                has_time = true;
                has_date |= pending_month;
                after_hour = true;
            }
            's' | 'S' => {
                has_time = true;
                pending_month = false;
                after_hour = false;
            }
            'm' | 'M' => {
                // Excel treats m/mm as minutes only after hours or before
                // seconds. Defer the latter decision until the next token.
                let mut width = 1usize;
                while characters.as_str().starts_with(['m', 'M']) {
                    let _ = characters.next();
                    width += 1;
                }
                has_date |= pending_month || width >= 3;
                pending_month = !after_hour;
                after_hour = false;
            }
            ';' => {
                has_date |= pending_month;
                pending_month = false;
                after_hour = false;
            }
            _ => {}
        }
    }
    if has_date || pending_month {
        Some(NumberFormatKind::Date)
    } else if has_elapsed {
        Some(NumberFormatKind::Duration)
    } else if has_time {
        Some(NumberFormatKind::Time)
    } else {
        parse_zero_padded_format(code).map(|width| NumberFormatKind::ZeroPadded { width })
    }
}

fn parse_zero_padded_format(code: &str) -> Option<usize> {
    let mut sections: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut in_bracket = false;
    let mut escaped = false;
    for (index, character) in code.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quote {
            if character == '"' {
                in_quote = false;
            }
            continue;
        }
        if in_bracket {
            if character == ']' {
                in_bracket = false;
            }
            continue;
        }
        match character {
            '"' => in_quote = true,
            '[' => in_bracket = true,
            '\\' | '_' | '*' => escaped = true,
            ';' => {
                sections.push(&code[start..index]);
                start = index + character.len_utf8();
                if sections.len() >= 4 {
                    return None;
                }
            }
            _ => {}
        }
    }
    if in_quote || in_bracket || escaped {
        return None;
    }
    sections.push(&code[start..]);

    let is_all_zeros = |section: &str| !section.is_empty() && section.bytes().all(|b| b == b'0');
    let positive = sections.first()?.trim();
    if positive.len() < 2 || !is_all_zeros(positive) {
        return None;
    }
    let width = positive.len();
    if let Some(negative) = sections.get(1) {
        let negative = negative.trim();
        let digits = negative.strip_prefix('-')?;
        if digits.len() != width || !is_all_zeros(digits) {
            return None;
        }
    }
    if let Some(zero) = sections.get(2) {
        let zero = zero.trim();
        if zero.len() != width || !is_all_zeros(zero) {
            return None;
        }
    }
    if let Some(text) = sections.get(3) {
        if text.trim() != "@" {
            return None;
        }
    }
    Some(width)
}

fn parse_worksheet_dom(
    part: &str,
    document: &XmlDocument<'_>,
    sheet_name: &str,
    context: &mut CellContext<'_>,
) -> Result<Vec<SheetRow>, MailMergeError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(SPREADSHEETML_NS)
        || root.tag_name().name() != "worksheet"
    {
        return Err(MailMergeError::InvalidXml {
            part: part.to_string(),
            detail: "root element is not a SpreadsheetML worksheet".to_string(),
        });
    }
    let mut sheet_stale = false;
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(SPREADSHEETML_NS)
            || child.tag_name().name() != "sheetCalcPr"
        {
            continue;
        }
        if let Some(value) = child.attribute("fullCalcOnLoad") {
            let enabled = parse_bool_attr(value).ok_or_else(|| {
                MailMergeError::InvalidXlsx(format!(
                    "worksheet {sheet_name:?} sheetCalcPr/@fullCalcOnLoad is not a boolean: {value:?}"
                ))
            })?;
            if enabled {
                sheet_stale = true;
            }
        }
    }
    if sheet_stale {
        context.sheet_stale = true;
    }
    let mut data_blocks = root
        .children()
        .filter(|child| child.has_tag_name((SPREADSHEETML_NS, "sheetData")));
    let sheet_data = data_blocks
        .next()
        .ok_or_else(|| MailMergeError::EmptySheet(sheet_name.to_string()))?;
    if data_blocks.next().is_some() {
        return Err(MailMergeError::InvalidXlsx(format!(
            "worksheet {sheet_name:?} has duplicate sheetData"
        )));
    }
    let mut rows: Vec<SheetRow> = Vec::new();
    let mut formula_ranges: Vec<FormulaRange> = Vec::new();
    let mut previous_row = 0usize;
    for row_node in sheet_data.children().filter(Node::is_element) {
        if row_node.tag_name().namespace() != Some(SPREADSHEETML_NS)
            || row_node.tag_name().name() != "row"
        {
            continue;
        }
        let row_index = match row_node.attribute("r") {
            Some(value) => {
                let parsed = parse_usize_attr(value, "worksheet row r")?;
                if parsed == 0 {
                    return Err(MailMergeError::InvalidXlsx(format!(
                        "worksheet {sheet_name:?} has row index 0"
                    )));
                }
                if parsed <= previous_row {
                    return Err(MailMergeError::InvalidXlsx(format!(
                        "worksheet {sheet_name:?} row numbers must increase ({parsed} after {previous_row})"
                    )));
                }
                parsed
            }
            None => previous_row.checked_add(1).ok_or_else(|| {
                MailMergeError::InvalidXlsx(format!(
                    "worksheet {sheet_name:?} row index overflow after {previous_row}"
                ))
            })?,
        };
        previous_row = row_index;
        if rows.len() > context.limits.max_rows {
            return Err(MailMergeError::TooManyRows {
                rows: rows.len(),
                limit: context.limits.max_rows,
            });
        }
        let mut cells: BTreeMap<usize, Cell> = BTreeMap::new();
        let mut next_column = 0usize;
        for cell_node in row_node.children().filter(Node::is_element) {
            if cell_node.tag_name().namespace() != Some(SPREADSHEETML_NS)
                || cell_node.tag_name().name() != "c"
            {
                continue;
            }
            let (column_index, cell_ref) = match cell_node.attribute("r") {
                Some(reference) => {
                    let (column, row) = parse_cell_reference(reference)?;
                    if row != row_index {
                        return Err(MailMergeError::InvalidXlsx(format!(
                            "cell {reference:?} is in row {row} but appears in row {row_index}"
                        )));
                    }
                    (column, reference.to_string())
                }
                None => {
                    let column = next_column;
                    let reference = format!("{}{}", column_letters(column), row_index);
                    (column, reference)
                }
            };
            if column_index >= context.limits.max_columns {
                return Err(MailMergeError::TooManyColumns {
                    columns: column_index.saturating_add(1),
                    limit: context.limits.max_columns,
                });
            }
            next_column = column_index.saturating_add(1);
            if cells.contains_key(&column_index) {
                return Err(MailMergeError::InvalidXlsx(format!(
                    "duplicate cell reference {cell_ref} in worksheet {sheet_name:?}"
                )));
            }
            let style_index = match cell_node.attribute("s") {
                Some(value) => parse_u32_attr(value, &format!("cell {cell_ref} style"))?,
                None => 0,
            };
            let mut formula: Option<RawFormula> = None;
            let mut cached: Option<String> = None;
            let mut inline: Option<String> = None;
            for child in cell_node.children().filter(Node::is_element) {
                if child.tag_name().namespace() != Some(SPREADSHEETML_NS) {
                    continue;
                }
                match child.tag_name().name() {
                    "f" => {
                        if formula.is_some() {
                            return Err(MailMergeError::InvalidXlsx(format!(
                                "cell {cell_ref} has duplicate f element"
                            )));
                        }
                        let kind = child.attribute("t").map(str::to_string);
                        let calculate_cell = match child.attribute("ca") {
                            Some(value) => parse_bool_attr(value).ok_or_else(|| {
                                MailMergeError::InvalidXlsx(format!(
                                    "cell {cell_ref} formula ca is not a boolean: {value:?}"
                                ))
                            })?,
                            None => false,
                        };
                        let formula_text = element_text(child);
                        let range = match child.attribute("ref") {
                            Some(reference) => Some(parse_formula_range(
                                reference,
                                &cell_ref,
                                &formula_text,
                                context.limits,
                            )?),
                            None => None,
                        };
                        formula = Some(RawFormula {
                            text: formula_text,
                            kind,
                            calculate_cell,
                            range,
                        });
                    }
                    "v" => {
                        if cached.is_some() {
                            return Err(MailMergeError::InvalidXlsx(format!(
                                "cell {cell_ref} has duplicate v element"
                            )));
                        }
                        cached = Some(element_text(child));
                    }
                    "is" => {
                        if inline.is_some() {
                            return Err(MailMergeError::InvalidXlsx(format!(
                                "cell {cell_ref} has duplicate is element"
                            )));
                        }
                        inline = Some(collect_rich_text(child)?);
                    }
                    _ => {}
                }
            }
            let mut raw_cell = RawCell {
                cell_type: cell_node.attribute("t").map(str::to_string),
                style_index,
                formula,
                cached,
                inline,
            };
            if let Some(range) = raw_cell
                .formula
                .as_mut()
                .and_then(|formula| formula.range.take())
            {
                formula_ranges.push(range);
            }
            let cell = build_cell(&cell_ref, row_index, column_index + 1, raw_cell, context)?;
            cells.insert(column_index, cell);
        }
        rows.push(SheetRow { row_index, cells });
    }
    let limits = context.limits;
    apply_formula_ranges(
        &mut rows,
        &formula_ranges,
        limits,
        &mut context.materialized,
    )?;
    Ok(rows)
}

fn parse_usize_attr(value: &str, context: &str) -> Result<usize, MailMergeError> {
    value.trim().parse::<usize>().map_err(|_| {
        MailMergeError::InvalidXlsx(format!("{context}: invalid unsigned integer {value:?}"))
    })
}

fn parse_cell_reference(reference: &str) -> Result<(usize, usize), MailMergeError> {
    let bytes = reference.as_bytes();
    let mut index = 0usize;
    let mut column = 0usize;
    while let Some(byte) = bytes.get(index) {
        if !byte.is_ascii_alphabetic() {
            break;
        }
        let upper = byte.to_ascii_uppercase();
        let digit = usize::from(upper.saturating_sub(b'A')) + 1;
        column = column
            .checked_mul(26)
            .and_then(|value| value.checked_add(digit))
            .ok_or_else(|| {
                MailMergeError::InvalidXlsx(format!(
                    "cell reference {reference:?} column overflows"
                ))
            })?;
        index += 1;
        if index > 8 {
            return Err(MailMergeError::InvalidXlsx(format!(
                "cell reference {reference:?} column is too long"
            )));
        }
    }
    if index == 0 || index == bytes.len() {
        return Err(MailMergeError::InvalidXlsx(format!(
            "invalid cell reference {reference:?}"
        )));
    }
    let row_text = reference.get(index..).ok_or_else(|| {
        MailMergeError::InvalidXlsx(format!("invalid cell reference {reference:?}"))
    })?;
    if !row_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MailMergeError::InvalidXlsx(format!(
            "invalid cell reference {reference:?}"
        )));
    }
    let row = row_text.parse::<usize>().map_err(|_| {
        MailMergeError::InvalidXlsx(format!("invalid cell reference {reference:?}"))
    })?;
    if row == 0 {
        return Err(MailMergeError::InvalidXlsx(format!(
            "invalid cell reference {reference:?}"
        )));
    }
    Ok((column - 1, row))
}

fn parse_range_cell_reference(reference: &str) -> Result<(usize, usize), MailMergeError> {
    let reference = reference.trim();
    let without_column_anchor = reference.strip_prefix('$').unwrap_or(reference);
    let column_end = without_column_anchor
        .bytes()
        .position(|byte| !byte.is_ascii_alphabetic())
        .unwrap_or(without_column_anchor.len());
    let row_part = without_column_anchor
        .get(column_end..)
        .unwrap_or("")
        .strip_prefix('$')
        .unwrap_or_else(|| without_column_anchor.get(column_end..).unwrap_or(""));
    let normalized = format!("{}{}", &without_column_anchor[..column_end], row_part);
    parse_cell_reference(&normalized)
}

fn parse_formula_range(
    reference: &str,
    cell_ref: &str,
    formula_text: &str,
    limits: &TableLimits,
) -> Result<FormulaRange, MailMergeError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(MailMergeError::InvalidXlsx(format!(
            "cell {cell_ref} formula ref is empty"
        )));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    let (start, end) = match parts.as_slice() {
        [single] => {
            let cell = parse_range_cell_reference(single).map_err(|_| {
                MailMergeError::InvalidXlsx(format!(
                    "cell {cell_ref} has invalid formula ref {reference:?}"
                ))
            })?;
            (cell, cell)
        }
        [first, second] => {
            let start = parse_range_cell_reference(first).map_err(|_| {
                MailMergeError::InvalidXlsx(format!(
                    "cell {cell_ref} has invalid formula ref {reference:?}"
                ))
            })?;
            let end = parse_range_cell_reference(second).map_err(|_| {
                MailMergeError::InvalidXlsx(format!(
                    "cell {cell_ref} has invalid formula ref {reference:?}"
                ))
            })?;
            (start, end)
        }
        _ => {
            return Err(MailMergeError::InvalidXlsx(format!(
                "cell {cell_ref} has invalid formula ref {reference:?}"
            )));
        }
    };
    let ((start_col, start_row), (end_col, end_row)) = (start, end);
    if start_row > end_row || start_col > end_col {
        return Err(MailMergeError::InvalidXlsx(format!(
            "cell {cell_ref} formula ref {reference:?} is not an ordered range"
        )));
    }
    let max_rows = limits.max_rows.saturating_add(1);
    if end_row > max_rows || end_col >= limits.max_columns {
        return Err(MailMergeError::InvalidXlsx(format!(
            "cell {cell_ref} formula ref {reference:?} exceeds worksheet limits"
        )));
    }
    let range_rows = end_row.saturating_sub(start_row).saturating_add(1);
    let range_columns = end_col.saturating_sub(start_col).saturating_add(1);
    let max_cells = max_rows.saturating_mul(limits.max_columns);
    let range_cells = range_rows.checked_mul(range_columns).ok_or_else(|| {
        MailMergeError::InvalidXlsx(format!(
            "cell {cell_ref} formula ref {reference:?} is oversized"
        ))
    })?;
    if range_cells > max_cells {
        return Err(MailMergeError::InvalidXlsx(format!(
            "cell {cell_ref} formula ref {reference:?} is oversized"
        )));
    }
    Ok(FormulaRange {
        reference: trimmed.to_string(),
        anchor_ref: cell_ref.to_string(),
        start_row,
        start_col,
        end_row,
        end_col,
        formula: formula_text.to_string(),
    })
}

fn apply_formula_ranges(
    rows: &mut [SheetRow],
    ranges: &[FormulaRange],
    limits: &TableLimits,
    materialized: &mut MaterializedBudget,
) -> Result<(), MailMergeError> {
    if ranges.is_empty() {
        return Ok(());
    }
    let max_work = limits
        .max_rows
        .saturating_add(1)
        .saturating_mul(limits.max_columns);
    let mut work = 0usize;
    for range in ranges {
        let reason = format!(
            "cell is covered by formula range {} anchored at {}; result requires confirmation",
            range.reference, range.anchor_ref
        );
        let start_index = rows.partition_point(|row| row.row_index < range.start_row);
        for row in rows[start_index..].iter_mut() {
            if row.row_index > range.end_row {
                break;
            }
            for column in range.start_col..=range.end_col {
                work = work.saturating_add(1);
                if work > max_work {
                    return Err(MailMergeError::InvalidXlsx(format!(
                        "formula range {} anchored at {} exceeds range work budget",
                        range.reference, range.anchor_ref
                    )));
                }
                match row.cells.entry(column) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        let bytes = range.formula.len().saturating_add(reason.len());
                        materialized.charge(bytes)?;
                        entry.insert(Cell {
                            value: CellValue::Empty,
                            formula: FormulaStatus::UnconfirmedFormula {
                                formula: range.formula.clone(),
                                reason: reason.clone(),
                            },
                        });
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        let cell = entry.get_mut();
                        if !matches!(
                            cell.formula,
                            FormulaStatus::Literal | FormulaStatus::ConfirmedValue { .. }
                        ) {
                            continue;
                        }
                        match &cell.value {
                            CellValue::Error(code) => {
                                let bytes = range.formula.len().saturating_add(code.len());
                                materialized.charge(bytes)?;
                                let code = code.clone();
                                cell.value = CellValue::Empty;
                                cell.formula = FormulaStatus::FormulaError {
                                    formula: range.formula.clone(),
                                    code,
                                };
                            }
                            _ => {
                                let bytes = range.formula.len().saturating_add(reason.len());
                                materialized.charge(bytes)?;
                                cell.value = CellValue::Empty;
                                cell.formula = FormulaStatus::UnconfirmedFormula {
                                    formula: range.formula.clone(),
                                    reason: reason.clone(),
                                };
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn column_letters(mut column: usize) -> String {
    let mut letters = Vec::new();
    loop {
        letters.push(b'A' + (column % 26) as u8);
        if column < 26 {
            break;
        }
        column = column / 26 - 1;
    }
    letters.reverse();
    String::from_utf8(letters).unwrap_or_default()
}

fn check_cell_size(
    row: usize,
    column: usize,
    bytes: usize,
    limits: &TableLimits,
) -> Result<(), MailMergeError> {
    if bytes > limits.max_cell_bytes {
        return Err(MailMergeError::CellTooLarge {
            row,
            column,
            bytes,
            limit: limits.max_cell_bytes,
        });
    }
    Ok(())
}

fn build_cell(
    cell_ref: &str,
    row_index: usize,
    column_one_based: usize,
    raw: RawCell,
    context: &mut CellContext<'_>,
) -> Result<Cell, MailMergeError> {
    let style_kind = context.styles.kind_for(raw.style_index, cell_ref)?;
    let RawCell {
        cell_type,
        style_index: _,
        formula,
        cached,
        inline,
    } = raw;
    if let Some(RawFormula {
        text: formula_text,
        kind: formula_kind,
        calculate_cell,
        range: _,
    }) = formula
    {
        return build_formula_cell(
            cell_ref,
            row_index,
            column_one_based,
            cell_type.as_deref(),
            style_kind,
            formula_text,
            formula_kind,
            calculate_cell,
            cached,
            context,
        );
    }
    let trimmed_cached = cached
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let value = match cell_type.as_deref() {
        None | Some("n") => match trimmed_cached {
            Some(raw_number) => match style_kind {
                NumberFormatKind::Date => {
                    check_cell_size(
                        row_index,
                        column_one_based,
                        raw_number.len(),
                        context.limits,
                    )?;
                    context.materialized.charge(raw_number.len())?;
                    parse_date_cell(
                        row_index,
                        column_one_based,
                        raw_number,
                        context.date_system,
                        context.limits,
                    )?
                }
                NumberFormatKind::Time => {
                    check_cell_size(
                        row_index,
                        column_one_based,
                        raw_number.len(),
                        context.limits,
                    )?;
                    context.materialized.charge(raw_number.len())?;
                    parse_time_cell(
                        row_index,
                        column_one_based,
                        raw_number,
                        context.date_system,
                        context.limits,
                        true,
                    )?
                }
                NumberFormatKind::Duration => {
                    check_cell_size(
                        row_index,
                        column_one_based,
                        raw_number.len(),
                        context.limits,
                    )?;
                    context.materialized.charge(raw_number.len())?;
                    parse_time_cell(
                        row_index,
                        column_one_based,
                        raw_number,
                        context.date_system,
                        context.limits,
                        false,
                    )?
                }
                NumberFormatKind::Text => {
                    check_cell_size(
                        row_index,
                        column_one_based,
                        raw_number.len(),
                        context.limits,
                    )?;
                    context.materialized.charge(raw_number.len())?;
                    CellValue::Text(raw_number.to_string())
                }
                NumberFormatKind::ZeroPadded { width } => {
                    parse_numeric_number(row_index, column_one_based, raw_number, context.limits)?;
                    match try_format_zero_padded(
                        raw_number,
                        width,
                        row_index,
                        column_one_based,
                        context.limits,
                    )? {
                        Some(formatted) => {
                            context.materialized.charge(formatted.len())?;
                            CellValue::Text(formatted)
                        }
                        None => {
                            context.materialized.charge(raw_number.len())?;
                            CellValue::Number {
                                raw: raw_number.to_string(),
                            }
                        }
                    }
                }
                NumberFormatKind::General => {
                    check_cell_size(
                        row_index,
                        column_one_based,
                        raw_number.len(),
                        context.limits,
                    )?;
                    context.materialized.charge(raw_number.len())?;
                    parse_numeric_number(row_index, column_one_based, raw_number, context.limits)?;
                    CellValue::Number {
                        raw: raw_number.to_string(),
                    }
                }
            },
            None => CellValue::Empty,
        },
        Some("s") => match trimmed_cached {
            Some(index_text) => {
                let index = index_text.parse::<usize>().map_err(|_| {
                    MailMergeError::InvalidXlsx(format!(
                        "cell {cell_ref} shared string index {index_text:?} is not an integer"
                    ))
                })?;
                let list = context.shared_strings.ok_or_else(|| {
                    MailMergeError::InvalidXlsx(format!(
                        "cell {cell_ref} uses a shared string, but no sharedStrings relationship is present in {WORKBOOK_RELS_PART}"
                    ))
                })?;
                let text = list.get(index).ok_or_else(|| {
                    MailMergeError::InvalidXlsx(format!(
                        "cell {cell_ref} shared string index {index} is out of range (count {})",
                        list.len()
                    ))
                })?;
                check_cell_size(row_index, column_one_based, text.len(), context.limits)?;
                context.materialized.charge(text.len())?;
                CellValue::Text(text.clone())
            }
            None => CellValue::Empty,
        },
        Some("inlineStr") => match inline {
            Some(text) => {
                check_cell_size(row_index, column_one_based, text.len(), context.limits)?;
                context.materialized.charge(text.len())?;
                CellValue::Text(text)
            }
            None => CellValue::Empty,
        },
        Some("str") => match cached {
            Some(text) => {
                check_cell_size(row_index, column_one_based, text.len(), context.limits)?;
                let mut decoded = String::new();
                append_xstring(&text, &mut decoded)?;
                context.materialized.charge(decoded.len())?;
                CellValue::Text(decoded)
            }
            None => CellValue::Empty,
        },
        Some("b") => match trimmed_cached {
            Some("1") => CellValue::Boolean(true),
            Some("0") => CellValue::Boolean(false),
            Some(other) => {
                return Err(MailMergeError::InvalidXlsx(format!(
                    "cell {cell_ref} boolean value {other:?} is not 0 or 1"
                )));
            }
            None => CellValue::Empty,
        },
        Some("e") => match trimmed_cached {
            Some(code) => {
                check_cell_size(row_index, column_one_based, code.len(), context.limits)?;
                context.materialized.charge(code.len())?;
                CellValue::Error(code.to_string())
            }
            None => CellValue::Empty,
        },
        Some("d") => match trimmed_cached {
            Some(iso) => {
                check_cell_size(row_index, column_one_based, iso.len(), context.limits)?;
                context.materialized.charge(iso.len())?;
                if !is_valid_iso_date_or_datetime(iso) {
                    return Err(MailMergeError::InvalidXlsx(format!(
                        "cell {cell_ref} date value {iso:?} is not a valid ISO 8601 date or datetime"
                    )));
                }
                CellValue::Date {
                    serial: None,
                    iso: iso.to_string(),
                    system: None,
                }
            }
            None => CellValue::Empty,
        },
        Some(other) => {
            return Err(MailMergeError::InvalidXlsx(format!(
                "cell {cell_ref} has unsupported cell type {other:?}"
            )));
        }
    };
    Ok(Cell::literal(value))
}

#[allow(clippy::too_many_arguments)]
fn build_formula_cell(
    cell_ref: &str,
    row_index: usize,
    column_one_based: usize,
    cell_type: Option<&str>,
    style_kind: NumberFormatKind,
    formula: String,
    formula_kind: Option<String>,
    calculate_cell: bool,
    cached: Option<String>,
    context: &mut CellContext<'_>,
) -> Result<Cell, MailMergeError> {
    check_cell_size(row_index, column_one_based, formula.len(), context.limits)?;
    context.materialized.charge(formula.len())?;
    let unconfirmed = |reason: &str| Cell {
        value: CellValue::Empty,
        formula: FormulaStatus::UnconfirmedFormula {
            formula: formula.clone(),
            reason: reason.to_string(),
        },
    };
    if let Some(kind) = formula_kind.as_deref() {
        if kind != "normal" {
            return Ok(unconfirmed(&format!(
                "formula kind {kind:?} is not a confirmed literal cache"
            )));
        }
    }
    if formula.trim().is_empty() {
        return Ok(unconfirmed("formula expression is empty"));
    }
    let trimmed_cached = cached
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if cell_type == Some("e") {
        let Some(cached_text) = trimmed_cached else {
            return Ok(unconfirmed("formula error has no cached error code"));
        };
        check_cell_size(
            row_index,
            column_one_based,
            cached_text.len(),
            context.limits,
        )?;
        context.materialized.charge(cached_text.len())?;
        return Ok(Cell {
            value: CellValue::Empty,
            formula: FormulaStatus::FormulaError {
                formula,
                code: cached_text.to_string(),
            },
        });
    }
    if calculate_cell {
        return Ok(unconfirmed(
            "cell requests recalculation on load; cached value is stale",
        ));
    }
    if context.policy == FormulaPolicy::RequireConfirmation {
        return Ok(unconfirmed("formula result requires explicit confirmation"));
    }
    let Some(cached_text) = trimmed_cached else {
        return Ok(unconfirmed("formula has no cached value"));
    };
    if matches!(cell_type, Some("str") | Some("inlineStr") | Some("s")) {
        return Ok(unconfirmed(
            "cached formula string result requires confirmation",
        ));
    }
    if context.sheet_stale {
        return Ok(unconfirmed(
            "worksheet requests full recalculation on load; cached value is stale",
        ));
    }
    if context.workbook_stale {
        return Ok(unconfirmed(
            "workbook requests full recalculation on load; cached value is stale",
        ));
    }
    let (value, display) = match cell_type {
        None | Some("n") => match style_kind {
            NumberFormatKind::Date => {
                check_cell_size(
                    row_index,
                    column_one_based,
                    cached_text.len(),
                    context.limits,
                )?;
                context.materialized.charge(cached_text.len())?;
                let value = parse_date_cell(
                    row_index,
                    column_one_based,
                    cached_text,
                    context.date_system,
                    context.limits,
                )?;
                let iso = match &value {
                    CellValue::Date { iso, .. } => iso.clone(),
                    _ => String::new(),
                };
                (value, iso)
            }
            NumberFormatKind::Time => {
                check_cell_size(
                    row_index,
                    column_one_based,
                    cached_text.len(),
                    context.limits,
                )?;
                context.materialized.charge(cached_text.len())?;
                let value = parse_time_cell(
                    row_index,
                    column_one_based,
                    cached_text,
                    context.date_system,
                    context.limits,
                    true,
                )?;
                let iso = match &value {
                    CellValue::Date { iso, .. } => iso.clone(),
                    _ => String::new(),
                };
                (value, iso)
            }
            NumberFormatKind::Duration => {
                check_cell_size(
                    row_index,
                    column_one_based,
                    cached_text.len(),
                    context.limits,
                )?;
                context.materialized.charge(cached_text.len())?;
                let value = parse_time_cell(
                    row_index,
                    column_one_based,
                    cached_text,
                    context.date_system,
                    context.limits,
                    false,
                )?;
                let iso = match &value {
                    CellValue::Date { iso, .. } => iso.clone(),
                    _ => String::new(),
                };
                (value, iso)
            }
            NumberFormatKind::Text => {
                check_cell_size(
                    row_index,
                    column_one_based,
                    cached_text.len(),
                    context.limits,
                )?;
                context.materialized.charge(cached_text.len())?;
                parse_numeric_number(row_index, column_one_based, cached_text, context.limits)?;
                (
                    CellValue::Text(cached_text.to_string()),
                    cached_text.to_string(),
                )
            }
            NumberFormatKind::ZeroPadded { width } => {
                parse_numeric_number(row_index, column_one_based, cached_text, context.limits)?;
                match try_format_zero_padded(
                    cached_text,
                    width,
                    row_index,
                    column_one_based,
                    context.limits,
                )? {
                    Some(formatted) => {
                        context.materialized.charge(formatted.len())?;
                        (CellValue::Text(formatted.clone()), formatted)
                    }
                    None => {
                        context.materialized.charge(cached_text.len())?;
                        (
                            CellValue::Number {
                                raw: cached_text.to_string(),
                            },
                            cached_text.to_string(),
                        )
                    }
                }
            }
            NumberFormatKind::General => {
                check_cell_size(
                    row_index,
                    column_one_based,
                    cached_text.len(),
                    context.limits,
                )?;
                context.materialized.charge(cached_text.len())?;
                parse_numeric_number(row_index, column_one_based, cached_text, context.limits)?;
                (
                    CellValue::Number {
                        raw: cached_text.to_string(),
                    },
                    cached_text.to_string(),
                )
            }
        },
        Some("b") => {
            let value = match cached_text {
                "1" => true,
                "0" => false,
                other => {
                    return Err(MailMergeError::InvalidXlsx(format!(
                        "formula cell {cell_ref} boolean value {other:?} is not 0 or 1"
                    )));
                }
            };
            (
                CellValue::Boolean(value),
                if value { "TRUE" } else { "FALSE" }.to_string(),
            )
        }
        Some("d") => {
            check_cell_size(
                row_index,
                column_one_based,
                cached_text.len(),
                context.limits,
            )?;
            context.materialized.charge(cached_text.len())?;
            if !is_valid_iso_date_or_datetime(cached_text) {
                return Err(MailMergeError::InvalidXlsx(format!(
                    "formula cell {cell_ref} date value {cached_text:?} is not a valid ISO 8601 date or datetime"
                )));
            }
            (
                CellValue::Date {
                    serial: None,
                    iso: cached_text.to_string(),
                    system: None,
                },
                cached_text.to_string(),
            )
        }
        Some(other) => {
            return Err(MailMergeError::InvalidXlsx(format!(
                "formula cell {cell_ref} has unsupported result type {other:?}"
            )));
        }
    };
    Ok(Cell {
        value,
        formula: FormulaStatus::ConfirmedValue {
            formula,
            value: display,
        },
    })
}

fn try_format_zero_padded(
    raw: &str,
    width: usize,
    row: usize,
    column: usize,
    limits: &TableLimits,
) -> Result<Option<String>, MailMergeError> {
    let (negative, unsigned) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let Some((mantissa, exponent)) = unsigned.split_once(['e', 'E']) else {
        let (int_part, frac_part) = match unsigned.split_once('.') {
            Some((int_part, frac_part)) => (int_part, Some(frac_part)),
            None => (unsigned, None),
        };
        if int_part.is_empty() || !int_part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok(None);
        }
        if let Some(frac) = frac_part {
            if !frac.bytes().all(|byte| byte == b'0') {
                return Ok(None);
            }
        }
        let significant = int_part.trim_start_matches('0');
        let (is_negative, digits) = if significant.is_empty() {
            (false, "0")
        } else {
            (negative, significant)
        };
        return format_zero_padded_digits(is_negative, digits, width, row, column, limits)
            .map(Some);
    };
    let Some(integer) = exact_scientific_integer(mantissa, exponent) else {
        return Ok(None);
    };
    format_zero_padded_digits(
        negative && integer != 0,
        &integer.to_string(),
        width,
        row,
        column,
        limits,
    )
    .map(Some)
}

// Preserve the existing 2^53 ceiling, but decide integrality and magnitude
// from the original digits. A finite f64 can already have rounded to an
// adjacent integer or underflowed to zero. Never expand an untrusted exponent.
fn exact_scientific_integer(mantissa: &str, exponent: &str) -> Option<u64> {
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let point = i64::try_from(whole.len())
        .ok()?
        .checked_add(exponent.parse().ok()?)?;
    let integer_len = usize::try_from(point.max(0)).ok()?;
    let mut digits = whole.bytes().chain(fraction.bytes());
    let integer = digits
        .by_ref()
        .take(integer_len)
        .try_fold(0u64, |n, digit| {
            if !digit.is_ascii_digit() {
                return None;
            }
            n.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        })?;
    if !digits.all(|digit| digit == b'0') {
        return None;
    }
    if integer == 0 {
        return Some(0);
    }
    let zeros = integer_len.saturating_sub(whole.len() + fraction.len());
    let scale = 10u64.checked_pow(u32::try_from(zeros).ok()?)?;
    integer.checked_mul(scale).filter(|&value| value <= 1 << 53)
}

fn format_zero_padded_digits(
    negative: bool,
    digits: &str,
    width: usize,
    row: usize,
    column: usize,
    limits: &TableLimits,
) -> Result<String, MailMergeError> {
    let padded_len = width.max(digits.len());
    let total_len =
        padded_len
            .checked_add(usize::from(negative))
            .ok_or(MailMergeError::CellTooLarge {
                row,
                column,
                bytes: usize::MAX,
                limit: limits.max_cell_bytes,
            })?;
    check_cell_size(row, column, total_len, limits)?;
    let zeros = padded_len.saturating_sub(digits.len());
    let mut formatted = String::with_capacity(total_len);
    if negative {
        formatted.push('-');
    }
    for _ in 0..zeros {
        formatted.push('0');
    }
    formatted.push_str(digits);
    Ok(formatted)
}

fn parse_numeric_number(
    row: usize,
    column: usize,
    raw: &str,
    limits: &TableLimits,
) -> Result<(), MailMergeError> {
    check_cell_size(row, column, raw.len(), limits)?;
    let parsed = raw.parse::<f64>().map_err(|_| {
        MailMergeError::InvalidXlsx(format!(
            "numeric cell at row {row} column {column} is not a number: {raw:?}"
        ))
    })?;
    if !parsed.is_finite() {
        return Err(MailMergeError::InvalidXlsx(format!(
            "numeric cell at row {row} column {column} is not finite: {raw:?}"
        )));
    }
    Ok(())
}

fn is_valid_iso_date_or_datetime(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return false;
    }
    let Some(year) = parse_four_digits(bytes, 0) else {
        return false;
    };
    let Some(month) = parse_two_digits(bytes, 5) else {
        return false;
    };
    let Some(day) = parse_two_digits(bytes, 8) else {
        return false;
    };
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    if day == 0 || day > days_in_month(year, month) {
        return false;
    }
    if bytes.len() == 10 {
        return true;
    }
    if bytes.get(10) != Some(&b'T') {
        return false;
    }
    let Some(hour) = parse_two_digits(bytes, 11) else {
        return false;
    };
    if bytes.get(13) != Some(&b':') {
        return false;
    }
    let Some(minute) = parse_two_digits(bytes, 14) else {
        return false;
    };
    if bytes.get(16) != Some(&b':') {
        return false;
    }
    let Some(second) = parse_two_digits(bytes, 17) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let mut cursor = 19;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let fraction_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        if cursor == fraction_start {
            return false;
        }
    }
    match bytes.get(cursor) {
        None => true,
        Some(b'Z') => cursor + 1 == bytes.len(),
        Some(b'+') | Some(b'-') => {
            if cursor + 6 != bytes.len() || bytes.get(cursor + 3) != Some(&b':') {
                return false;
            }
            let Some(offset_hour) = parse_two_digits(bytes, cursor + 1) else {
                return false;
            };
            let Some(offset_minute) = parse_two_digits(bytes, cursor + 4) else {
                return false;
            };
            offset_hour <= 23 && offset_minute <= 59
        }
        Some(_) => false,
    }
}

fn parse_two_digits(bytes: &[u8], offset: usize) -> Option<u32> {
    let high = *bytes.get(offset)?;
    let low = *bytes.get(offset + 1)?;
    if !high.is_ascii_digit() || !low.is_ascii_digit() {
        return None;
    }
    Some(u32::from(high - b'0') * 10 + u32::from(low - b'0'))
}

fn parse_four_digits(bytes: &[u8], offset: usize) -> Option<u32> {
    let mut value = 0u32;
    for index in offset..offset + 4 {
        let byte = *bytes.get(index)?;
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_date_cell(
    row: usize,
    column: usize,
    serial_text: &str,
    system: DateSystem,
    limits: &TableLimits,
) -> Result<CellValue, MailMergeError> {
    check_cell_size(row, column, serial_text.len(), limits)?;
    let serial = serial_text
        .parse::<f64>()
        .map_err(|_| MailMergeError::InvalidDateSerial {
            row,
            column: column.to_string(),
            serial: serial_text.to_string(),
        })?;
    let iso =
        excel_serial_to_iso(serial, system).ok_or_else(|| MailMergeError::InvalidDateSerial {
            row,
            column: column.to_string(),
            serial: serial_text.to_string(),
        })?;
    Ok(CellValue::Date {
        serial: Some(serial_text.to_string()),
        iso,
        system: Some(system),
    })
}

fn parse_time_cell(
    row: usize,
    column: usize,
    serial_text: &str,
    system: DateSystem,
    limits: &TableLimits,
    wrap_day: bool,
) -> Result<CellValue, MailMergeError> {
    check_cell_size(row, column, serial_text.len(), limits)?;
    let serial = serial_text
        .parse::<f64>()
        .map_err(|_| MailMergeError::InvalidDateSerial {
            row,
            column: column.to_string(),
            serial: serial_text.to_string(),
        })?;
    let iso = excel_serial_to_time(serial, wrap_day).ok_or_else(|| {
        MailMergeError::InvalidDateSerial {
            row,
            column: column.to_string(),
            serial: serial_text.to_string(),
        }
    })?;
    Ok(CellValue::Date {
        serial: Some(serial_text.to_string()),
        iso,
        system: Some(system),
    })
}

fn excel_serial_to_iso(serial: f64, system: DateSystem) -> Option<String> {
    if !serial.is_finite() {
        return None;
    }
    let whole_value = serial.floor();
    if !whole_value.is_finite() || whole_value.abs() > 3_000_000.0 {
        return None;
    }
    let whole = whole_value as i64;
    let base_days = match system {
        DateSystem::Excel1900 => {
            if !(1..=2_958_465).contains(&whole) || whole == 60 {
                return None;
            }
            if whole < 60 {
                days_from_civil(1899, 12, 31).checked_add(whole)?
            } else {
                days_from_civil(1899, 12, 30).checked_add(whole)?
            }
        }
        DateSystem::Excel1904 => {
            if whole < 0 {
                return None;
            }
            days_from_civil(1904, 1, 1).checked_add(whole)?
        }
    };
    let fraction = serial - whole_value;
    let rounded = (fraction * 86_400.0).round() as i64;
    let day_carry = rounded.div_euclid(86_400);
    let total_seconds = rounded.rem_euclid(86_400);
    let days = base_days.checked_add(day_carry)?;
    let (year, month, day) = civil_from_days(days);
    let minimum_year = match system {
        DateSystem::Excel1900 => 1900,
        DateSystem::Excel1904 => 1904,
    };
    if !(minimum_year..=9999).contains(&year) {
        return None;
    }
    if fraction > 1e-9 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
            total_seconds / 3600,
            (total_seconds % 3600) / 60,
            total_seconds % 60
        ))
    } else {
        Some(format!("{year:04}-{month:02}-{day:02}"))
    }
}

fn excel_serial_to_time(serial: f64, wrap_day: bool) -> Option<String> {
    if !serial.is_finite() || !(0.0..=3_000_000.0).contains(&serial) {
        return None;
    }
    let total_seconds = (serial * 86_400.0).round();
    if !total_seconds.is_finite() {
        return None;
    }
    let total_seconds = total_seconds as i64;
    let total_seconds = if wrap_day {
        total_seconds.rem_euclid(86_400)
    } else {
        total_seconds
    };
    Some(format!(
        "{:02}:{:02}:{:02}",
        total_seconds / 3600,
        (total_seconds % 3600) / 60,
        total_seconds % 60
    ))
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year as i32, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use roxmltree::Document as XmlDocument;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::{
        apply_formula_ranges, build_cell, civil_from_days, classify_format, classify_format_code,
        days_in_month, declared_entry_count, excel_serial_to_iso, excel_serial_to_time,
        inspect_zip, is_valid_iso_date_or_datetime, parse_cell_reference, parse_date_cell,
        parse_formula_range, parse_four_digits, parse_rels_dom, parse_shared_strings_dom,
        parse_styles_dom, parse_time_cell, parse_two_digits, parse_u32_attr, parse_usize_attr,
        parse_workbook_dom, parse_worksheet_dom, parse_xlsx, parse_xlsx_xml,
        parse_zero_padded_format, resolve_workbook_target, try_format_zero_padded, CellContext,
        FormulaPolicy, FormulaRange, MaterializedBudget, NumberFormatKind, RawCell, RawFormula,
        SheetRow, Styles, XlsxOptions, OFFICE_REL_NS, RELS_NS, SPREADSHEETML_NS,
    };
    use crate::mail_merge::{
        Cell, CellValue, DateSystem, FormulaStatus, MailMergeError, TableLimits,
    };

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default();
            for (name, bytes) in entries {
                writer.start_file(*name, options).expect("start entry");
                writer.write_all(bytes).expect("write entry");
            }
            writer.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    fn make_pkg(workbook_xml: &str, rels_xml: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        let mut entries: Vec<(&str, &[u8])> = vec![
            ("xl/workbook.xml", workbook_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
        ];
        for (name, body) in extra {
            entries.push((name, body.as_bytes()));
        }
        build_zip(&entries)
    }

    fn standard_workbook(sheet_name: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"{SPREADSHEETML_NS}\" xmlns:r=\"{OFFICE_REL_NS}\"><sheets><sheet name=\"{sheet_name}\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"
        )
    }

    fn standard_rels(rel_type: &str, target: &str, target_mode: Option<&str>) -> String {
        let mode_attr = target_mode
            .map(|mode| format!(" TargetMode=\"{mode}\""))
            .unwrap_or_default();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\"><Relationship Id=\"rId1\" Type=\"{rel_type}\" Target=\"{target}\"{mode_attr}/></Relationships>"
        )
    }

    #[test]
    fn preview_binds_decoded_recipients_and_keeps_month_only_dates() {
        use crate::mail_merge::{FieldMapping, MergeMapping, PreviewOutcome, RowDiagnostic};

        let rels = format!(
            r#"<Relationships xmlns="{RELS_NS}">
                <Relationship Id="rId1" Type="{OFFICE_REL_NS}/worksheet" Target="worksheets/data.xml"/>
                <Relationship Id="rId2" Type="{OFFICE_REL_NS}/sharedStrings" Target="sharedStrings.xml"/>
                <Relationship Id="rId3" Type="{OFFICE_REL_NS}/styles" Target="styles.xml"/>
            </Relationships>"#
        );
        let shared = format!(
            r#"<sst xmlns="{SPREADSHEETML_NS}">
                <si><t>user_x005F_x0041_@example.com</t></si>
            </sst>"#
        );
        let styles = format!(
            r#"<styleSheet xmlns="{SPREADSHEETML_NS}">
                <numFmts><numFmt numFmtId="164" formatCode="mmmm"/></numFmts>
                <cellXfs><xf numFmtId="0"/><xf numFmtId="164"/></cellXfs>
            </styleSheet>"#
        );
        let sheet = format!(
            r#"<worksheet xmlns="{SPREADSHEETML_NS}"><sheetData>
                <row><c t="str"><v>email</v></c><c t="str"><v>month</v></c></row>
                <row><c t="s"><v>0</v></c><c s="1"><v>45292</v></c></row>
                <row><c t="inlineStr"><is><r><t>other_x005f_x0041_</t></r>
                    <r><t>_x0040_example.com</t></r></is></c>
                    <c s="1"><f>45292+31</f><v>45323</v></c></row>
                <row><c t="str"><v>user_x005F_x0041_@example.com</v></c>
                    <c s="1"><v>45292</v></c></row>
            </sheetData></worksheet>"#
        );
        let bytes = make_pkg(
            &standard_workbook("Data"),
            &rels,
            &[
                ("xl/sharedStrings.xml", &shared),
                ("xl/styles.xml", &styles),
                ("xl/worksheets/data.xml", &sheet),
            ],
        );
        let table = parse_xlsx(&bytes, &XlsxOptions::new("Data")).expect("parse workbook");
        assert_eq!(
            table.rows[0].cells[1].value,
            CellValue::Date {
                serial: Some("45292".into()),
                iso: "2024-01-01".into(),
                system: Some(DateSystem::Excel1900),
            }
        );
        let mapping = MergeMapping::new(
            "{{month}}",
            "email",
            vec![FieldMapping::new("month", "month", true)],
        )
        .expect("mapping");
        let outcomes = mapping.preview_batch(&table);
        let [PreviewOutcome::Preview(first), PreviewOutcome::Preview(second), PreviewOutcome::Blocked { diagnostics, .. }] =
            outcomes.as_slice()
        else {
            panic!("expected two previews and a blocked duplicate");
        };
        assert_eq!(first.recipient, "user_x0041_@example.com");
        assert_eq!(first.rendered, "2024-01-01");
        assert_eq!(second.recipient, "other_x0041_@example.com");
        assert_eq!(second.rendered, "2024-02-01");
        assert!(matches!(
            diagnostics.as_slice(),
            [RowDiagnostic::DuplicateRecipient { first_row: 2, .. }]
        ));
    }

    #[test]
    fn xstring_decodes_utf16_once_per_text_element() {
        let xml = format!(
            r#"<sst xmlns="{SPREADSHEETML_NS}">
                <si><t>é&amp;_xD83D__xDE00__x000D__x000A__x12G4_</t></si>
                <si><r><t>_x00</t></r><r><t>41_</t></r></si>
                <si><t>_x00<!--split-->41_</t></si>
            </sst>"#
        );
        let doc = XmlDocument::parse(&xml).expect("xml");
        assert_eq!(
            parse_shared_strings_dom("xl/sharedStrings.xml", &doc).expect("shared strings"),
            ["é&\u{1f600}\r\n_x12G4_", "_x0041_", "A"]
        );
        for invalid in ["_xD800_", "_xDC00_", "_x0000_", "_xFFFF_"] {
            assert!(matches!(
                super::append_xstring(invalid, &mut String::new()),
                Err(MailMergeError::InvalidXlsx(_))
            ));
        }
    }

    #[test]
    fn parse_xlsx_rejects_bad_worksheet_relationships() {
        let wb = standard_workbook("Data");
        let opts = XlsxOptions::new("Data");

        // Missing relationship
        let rels_empty = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\"/>"
        );
        let err = parse_xlsx(&make_pkg(&wb, &rels_empty, &[]), &opts)
            .expect_err("missing worksheet relationship");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("is missing from xl/_rels/workbook.xml.rels")),
            "unexpected error: {err:?}"
        );

        // Wrong relationship type
        let rels_wrong_type = standard_rels(
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
            "styles.xml",
            None,
        );
        let err = parse_xlsx(&make_pkg(&wb, &rels_wrong_type, &[]), &opts)
            .expect_err("wrong relationship type");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("has type")),
            "unexpected error: {err:?}"
        );

        // External worksheet relationship
        let rels_external = standard_rels(
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",
            "worksheets/sheet1.xml",
            Some("External"),
        );
        let err = parse_xlsx(&make_pkg(&wb, &rels_external, &[]), &opts)
            .expect_err("external worksheet relationship");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("is external")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn worksheet_requires_one_internal_binding_and_one_recipient_grid() {
        let workbook = standard_workbook("Data");
        let opts = XlsxOptions::new("Data");
        let grid = |who: &str| {
            format!(
                "<sheetData><row><c t='inlineStr'><is><t>email</t></is></c></row>\
                 <row><c t='inlineStr'><is><t>{who}@example.org</t></is></c></row></sheetData>"
            )
        };
        let parse = |kind: &str, target: &str, data: &str| {
            let rels = standard_rels(kind, target, None);
            let xml = format!("<worksheet xmlns='{SPREADSHEETML_NS}'>{data}</worksheet>");
            let bytes = make_pkg(&workbook, &rels, &[("xl/worksheets/data.xml", &xml)]);
            parse_xlsx(&bytes, &opts)
        };
        let kind = format!("{OFFICE_REL_NS}/worksheet");
        let target = "/xl/worksheets/data.xml";
        let data = grid("first");
        assert!(parse(&kind, target, &data).is_ok());
        let conflicting = format!("{data}{}", grid("second"));
        for invalid in [
            parse("urn:other/worksheet", target, &data),
            parse(&kind, "//xl/worksheets/data.xml", &data),
            parse(&kind, target, &conflicting),
        ] {
            assert!(matches!(invalid, Err(MailMergeError::InvalidXlsx(_))));
        }
    }

    #[test]
    fn conflicting_date_systems_and_number_formats_are_rejected() -> Result<(), roxmltree::Error> {
        let workbook = format!(
            "<workbook xmlns='{SPREADSHEETML_NS}'>\
             <workbookPr date1904='1'/><workbookPr date1904='0'/></workbook>"
        );
        assert!(matches!(
            parse_workbook_dom(&XmlDocument::parse(&workbook)?),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("duplicate workbookPr")
        ));
        let styles = format!(
            "<styleSheet xmlns='{SPREADSHEETML_NS}'><numFmts>\
             <numFmt numFmtId='164' formatCode='yyyy-mm-dd'/>\
             <numFmt numFmtId='0164' formatCode='00000'/></numFmts>\
             <cellXfs><xf numFmtId='164'/></cellXfs></styleSheet>"
        );
        assert!(matches!(
            parse_styles_dom("xl/styles.xml", &XmlDocument::parse(&styles)?),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("duplicate numFmtId 164")
        ));
        let tables = format!(
            "<styleSheet xmlns='{SPREADSHEETML_NS}'>\
             <cellXfs><xf numFmtId='14'/></cellXfs><cellXfs><xf numFmtId='0'/></cellXfs>\
             </styleSheet>"
        );
        assert!(matches!(
            parse_styles_dom("xl/styles.xml", &XmlDocument::parse(&tables)?),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("duplicate cellXfs")
        ));
        Ok(())
    }

    #[test]
    fn parse_xlsx_validates_sheet_headers_and_row_limits() {
        let wb = standard_workbook("Data");
        let rels = standard_rels(
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",
            "worksheets/sheet1.xml",
            Some("Internal"),
        );
        let opts = XlsxOptions::new("Data");

        // Empty sheetData (no rows)
        let empty_sheet =
            format!("<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData/></worksheet>");
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &empty_sheet)]),
            &opts,
        )
        .expect_err("empty sheet");
        assert_eq!(err, MailMergeError::EmptySheet("Data".to_string()));

        // Header row is row 2 instead of row 1
        let row2_sheet = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>Name</t></is></c></row></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &row2_sheet)]),
            &opts,
        )
        .expect_err("header row not 1");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("header row must be row 1, found row 2")),
            "unexpected error: {err:?}"
        );

        // Header row with zero cells
        let no_cells_sheet = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"/></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &no_cells_sheet)]),
            &opts,
        )
        .expect_err("empty header row");
        assert_eq!(err, MailMergeError::EmptySheet("Data".to_string()));

        // Header row with gap before B1
        let gap_sheet = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"><c r=\"B1\" t=\"inlineStr\"><is><t>Name</t></is></c></row></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &gap_sheet)]),
            &opts,
        )
        .expect_err("header gap");
        assert_eq!(err, MailMergeError::EmptyHeader { column: 1 });

        let mut bounded = opts.clone();
        bounded.limits.max_materialized_bytes = std::mem::size_of::<String>() + 4;
        let sparse = make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &gap_sheet)]);
        assert!(matches!(
            parse_xlsx(&sparse, &bounded),
            Err(MailMergeError::MaterializedTooLarge { bytes, limit })
                if bytes == 4 + 2 * std::mem::size_of::<String>()
                    && limit == bounded.limits.max_materialized_bytes
        ));

        // Header row with explicit empty literal cell
        let empty_cell_sheet = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"><c r=\"A1\"/><c r=\"B1\" t=\"inlineStr\"><is><t>Name</t></is></c></row></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(
                &wb,
                &rels,
                &[("xl/worksheets/sheet1.xml", &empty_cell_sheet)],
            ),
            &opts,
        )
        .expect_err("empty literal header cell");
        assert_eq!(err, MailMergeError::EmptyHeader { column: 1 });

        // Header cell with unconfirmed formula
        let formula_header = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"><c r=\"A1\"><f>1+1</f></c></row></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &formula_header)]),
            &opts,
        )
        .expect_err("formula header cell");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("not a confirmed literal")),
            "unexpected error: {err:?}"
        );

        // Header cell exceeding max_cell_bytes
        let mut small_cell_opts = XlsxOptions::new("Data");
        small_cell_opts.limits.max_cell_bytes = 2;
        let long_header = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>Name</t></is></c></row></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &long_header)]),
            &small_cell_opts,
        )
        .expect_err("oversized header cell");
        assert_eq!(
            err,
            MailMergeError::CellTooLarge {
                row: 1,
                column: 1,
                bytes: 4,
                limit: 2,
            }
        );

        // TooManyRows caught in parse_xlsx post-check (header + 2 data rows when max_rows == 1)
        let mut one_row_opts = XlsxOptions::new("Data");
        one_row_opts.limits.max_rows = 1;
        let two_data_rows = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>Name</t></is></c></row><row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>A</t></is></c></row><row r=\"3\"><c r=\"A3\" t=\"inlineStr\"><is><t>B</t></is></c></row></sheetData></worksheet>"
        );
        let err = parse_xlsx(
            &make_pkg(&wb, &rels, &[("xl/worksheets/sheet1.xml", &two_data_rows)]),
            &one_row_opts,
        )
        .expect_err("too many rows");
        assert_eq!(err, MailMergeError::TooManyRows { rows: 2, limit: 1 });
    }

    #[test]
    fn styles_and_materialized_budget_error_paths() {
        let empty = Styles::default();
        assert_eq!(
            empty.kind_for(0, "A1").expect("style 0"),
            NumberFormatKind::General
        );
        let err = empty
            .kind_for(2, "B1")
            .expect_err("non-zero style on empty");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("define no cell formats")),
            "unexpected error: {err:?}"
        );

        let one = Styles {
            formats: vec![NumberFormatKind::General],
        };
        let err = one.kind_for(5, "C1").expect_err("out of bounds style");
        assert!(
            matches!(err, MailMergeError::InvalidXlsx(ref msg) if msg.contains("missing style index 5")),
            "unexpected error: {err:?}"
        );

        let mut budget = MaterializedBudget::new(10);
        let err = budget
            .charge_capacity(None)
            .expect_err("overflow capacity charge");
        assert_eq!(
            err,
            MailMergeError::MaterializedTooLarge {
                bytes: usize::MAX,
                limit: 10,
            }
        );
    }

    #[test]
    fn workbook_relationship_ids_cannot_be_empty_or_contain_whitespace() {
        for id in ["", "r Id1"] {
            let xml = standard_rels("worksheet", "worksheets/data.xml", None).replace("rId1", id);
            let doc = XmlDocument::parse(&xml).expect("relationship XML");
            assert!(matches!(
                parse_rels_dom(&doc),
                Err(MailMergeError::InvalidXml { detail, .. }) if detail == "invalid relationship Id"
            ));
        }
    }

    #[test]
    fn workbook_parts_cannot_differ_only_by_ascii_case() {
        let bytes = build_zip(&[
            ("xl/workbook.xml", b"first"),
            ("XL/Workbook.xml", b"second"),
        ]);
        assert!(matches!(
            inspect_zip(&bytes, &TableLimits::default()),
            Err(MailMergeError::DuplicateEntry(name)) if name == "XL/Workbook.xml"
        ));
    }

    #[test]
    fn xml_zip_and_attr_error_paths() {
        let limits = TableLimits::default();
        let err = parse_xlsx_xml("xl/test.xml", "<broken>", &limits).expect_err("bad xml");
        assert!(matches!(err, MailMergeError::InvalidXml { part, .. } if part == "xl/test.xml"));

        let err = parse_u32_attr("nope", "ctx").expect_err("bad u32");
        assert_eq!(
            err,
            MailMergeError::InvalidXlsx("ctx: invalid unsigned integer \"nope\"".to_string())
        );

        let err = parse_usize_attr("nope", "ctx").expect_err("bad usize");
        assert_eq!(
            err,
            MailMergeError::InvalidXlsx("ctx: invalid unsigned integer \"nope\"".to_string())
        );

        assert_eq!(declared_entry_count(b"not a zip"), None);

        let err = inspect_zip(b"not a zip", &limits).expect_err("invalid zip");
        assert!(matches!(err, MailMergeError::InvalidZip(_)));

        let two_entries = build_zip(&[("a.xml", b"a"), ("b.xml", b"b")]);
        let one_entry_limit = TableLimits {
            max_zip_entries: 1,
            ..TableLimits::default()
        };
        let err = inspect_zip(&two_entries, &one_entry_limit).expect_err("too many entries");
        assert_eq!(
            err,
            MailMergeError::TooManyEntries {
                declared: 2,
                limit: 1,
            }
        );
    }

    #[test]
    fn workbook_rels_shared_strings_and_styles_dom_errors() {
        // Workbook wrong root
        let doc = XmlDocument::parse("<other/>").expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXml { .. })
        ));

        // Workbook invalid date1904, calcPr attributes, non-SpreadsheetML children, bad sheets
        let bad_date1904 = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><other:x xmlns:other=\"urn:x\"/><workbookPr date1904=\"maybe\"/></workbook>"
        );
        let doc = XmlDocument::parse(&bad_date1904).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("date1904")
        ));

        let bad_calc_bool = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><calcPr fullCalcOnLoad=\"maybe\"/></workbook>"
        );
        let doc = XmlDocument::parse(&bad_calc_bool).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("fullCalcOnLoad")
        ));

        let bad_calc_completed = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><calcPr calcCompleted=\"maybe\"/></workbook>"
        );
        let doc = XmlDocument::parse(&bad_calc_completed).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("calcCompleted")
        ));

        let bad_calc_on_save = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><calcPr calcOnSave=\"maybe\"/></workbook>"
        );
        let doc = XmlDocument::parse(&bad_calc_on_save).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("calcOnSave")
        ));

        let no_name = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><other/><sheets><other/><sheet sheetId=\"1\"/></sheets></workbook>"
        );
        let doc = XmlDocument::parse(&no_name).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("without name")
        ));

        let empty_name = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><sheets><sheet name=\"  \" sheetId=\"1\"/></sheets></workbook>"
        );
        let doc = XmlDocument::parse(&empty_name).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("empty name")
        ));

        let missing_rid = format!(
            "<workbook xmlns=\"{SPREADSHEETML_NS}\"><sheets><sheet name=\"S1\" sheetId=\"1\"/></sheets></workbook>"
        );
        let doc = XmlDocument::parse(&missing_rid).expect("xml");
        assert!(matches!(
            parse_workbook_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("missing r:id")
        ));

        // Rels wrong root & bad attributes
        let doc = XmlDocument::parse("<other/>").expect("xml");
        assert!(matches!(
            parse_rels_dom(&doc),
            Err(MailMergeError::InvalidXml { .. })
        ));

        for (xml, expected) in [
            (
                format!("<Relationships xmlns=\"{RELS_NS}\"><other/><Relationship Type=\"t\" Target=\"x\"/></Relationships>"),
                "without Id",
            ),
            (
                format!("<Relationships xmlns=\"{RELS_NS}\"><Relationship Id=\"r1\" Target=\"x\"/></Relationships>"),
                "without Type",
            ),
            (
                format!("<Relationships xmlns=\"{RELS_NS}\"><Relationship Id=\"r1\" Type=\"t\"/></Relationships>"),
                "without Target",
            ),
        ] {
            let doc = XmlDocument::parse(&xml).expect("xml");
            assert!(matches!(
                parse_rels_dom(&doc),
                Err(MailMergeError::InvalidXml { detail, .. }) if detail.contains(expected)
            ));
        }

        let bad_mode = format!(
            "<Relationships xmlns=\"{RELS_NS}\"><Relationship Id=\"r1\" Type=\"t\" Target=\"x\" TargetMode=\"Weird\"/></Relationships>"
        );
        let doc = XmlDocument::parse(&bad_mode).expect("xml");
        assert!(matches!(
            parse_rels_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("unknown TargetMode")
        ));

        let dup_id = format!(
            "<Relationships xmlns=\"{RELS_NS}\"><Relationship Id=\"r1\" Type=\"t\" Target=\"a.xml\"/><Relationship Id=\"r1\" Type=\"t\" Target=\"b.xml\"/></Relationships>"
        );
        let doc = XmlDocument::parse(&dup_id).expect("xml");
        assert!(matches!(
            parse_rels_dom(&doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("duplicate relationship id")
        ));

        // resolve_workbook_target edge cases
        assert!(matches!(
            resolve_workbook_target("sheet", "../../a.xml"),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("escapes the package root")
        ));
        assert!(matches!(
            resolve_workbook_target("sheet", "../"),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("resolves to nothing")
        ));
        assert!(matches!(
            resolve_workbook_target("sheet", "/docProps/app.xml"),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("resolves outside xl/*.xml")
        ));
        assert_eq!(
            resolve_workbook_target("sheet", "worksheets/./sheet1.xml").expect("valid target"),
            "xl/worksheets/sheet1.xml"
        );

        // Shared strings wrong root & phonetic nodes
        let doc = XmlDocument::parse("<other/>").expect("xml");
        assert!(matches!(
            parse_shared_strings_dom("xl/sharedStrings.xml", &doc),
            Err(MailMergeError::InvalidXml { .. })
        ));
        let sst = format!(
            "<sst xmlns=\"{SPREADSHEETML_NS}\"><other/><si><t>Hello</t><rPh><t>skip</t></rPh><phoneticPr/><r><t> World</t></r><other/></si></sst>"
        );
        let doc = XmlDocument::parse(&sst).expect("xml");
        assert_eq!(
            parse_shared_strings_dom("xl/sharedStrings.xml", &doc).expect("sst"),
            vec!["Hello World".to_string()]
        );

        // Styles wrong root, missing attrs, defaults, unknown elements
        let doc = XmlDocument::parse("<other/>").expect("xml");
        assert!(matches!(
            parse_styles_dom("xl/styles.xml", &doc),
            Err(MailMergeError::InvalidXml { .. })
        ));
        let missing_id = format!(
            "<styleSheet xmlns=\"{SPREADSHEETML_NS}\"><numFmts><numFmt formatCode=\"00\"/></numFmts></styleSheet>"
        );
        let doc = XmlDocument::parse(&missing_id).expect("xml");
        assert!(matches!(
            parse_styles_dom("xl/styles.xml", &doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("without numFmtId")
        ));
        let missing_code = format!(
            "<styleSheet xmlns=\"{SPREADSHEETML_NS}\"><numFmts><numFmt numFmtId=\"164\"/></numFmts></styleSheet>"
        );
        let doc = XmlDocument::parse(&missing_code).expect("xml");
        assert!(matches!(
            parse_styles_dom("xl/styles.xml", &doc),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("without formatCode")
        ));
        let valid_styles = format!(
            "<styleSheet xmlns=\"{SPREADSHEETML_NS}\"><other:x xmlns:other=\"urn:x\"/><fonts/><numFmts><other/><numFmt numFmtId=\"164\" formatCode=\"000\"/></numFmts><cellXfs><other/><xf/></cellXfs></styleSheet>"
        );
        let doc = XmlDocument::parse(&valid_styles).expect("xml");
        let parsed = parse_styles_dom("xl/styles.xml", &doc).expect("styles");
        assert_eq!(parsed.formats, vec![NumberFormatKind::General]);
    }

    #[test]
    fn number_format_classification_and_zero_padding_edge_cases() {
        assert_eq!(classify_format(49, None), NumberFormatKind::Text);
        for code in [
            "m",
            "MM",
            "mmm",
            "mmmm",
            "MMMMM",
            "[$-409]mmmm h:mm",
            "mm hh:mm",
        ] {
            assert_eq!(
                classify_format_code(code),
                Some(NumberFormatKind::Date),
                "{code}"
            );
        }
        for code in ["mm:ss", "h:mm AM/PM", "HH:MM:SS", "AM/PM", "a/p"] {
            assert_eq!(
                classify_format_code(code),
                Some(NumberFormatKind::Time),
                "{code}"
            );
        }
        assert_eq!(
            classify_format_code("[mm]"),
            Some(NumberFormatKind::Duration)
        );
        assert_eq!(classify_format_code(r#"0 "mm" \m"#), None);
        assert_eq!(
            classify_format_code("[h]:mm:ss"),
            Some(NumberFormatKind::Duration)
        );
        assert_eq!(classify_format_code("hh:mm"), Some(NumberFormatKind::Time));
        assert_eq!(classify_format_code("\\a\"d\"[Red]000"), None);
        assert_eq!(
            classify_format_code("000"),
            Some(NumberFormatKind::ZeroPadded { width: 3 })
        );
        assert_eq!(parse_zero_padded_format("00;00;00;00;00"), None);
        assert_eq!(parse_zero_padded_format("\"00\""), None);
        assert_eq!(parse_zero_padded_format("\\00"), None);
        assert_eq!(parse_zero_padded_format("[Red]00"), None);
        assert_eq!(parse_zero_padded_format("00;-0"), None);
        assert_eq!(parse_zero_padded_format("00;-00;0"), None);
        assert_eq!(parse_zero_padded_format("00;-00;00;bad"), None);

        let limits = TableLimits::default();
        assert_eq!(
            try_format_zero_padded("+42", 5, 2, 1, &limits).expect("plus sign"),
            Some("00042".to_string())
        );
        assert_eq!(
            try_format_zero_padded("12a", 5, 2, 1, &limits).expect("non digit"),
            None
        );
        assert_eq!(
            try_format_zero_padded("1e999", 5, 2, 1, &limits).expect("infinite sci"),
            None
        );
        assert_eq!(
            try_format_zero_padded("0e5", 4, 2, 1, &limits).expect("zero sci"),
            Some("0000".to_string())
        );
        assert_eq!(
            try_format_zero_padded("1.5e0", 4, 2, 1, &limits).expect("fractional sci"),
            None
        );
        assert_eq!(
            try_format_zero_padded("1e20", 4, 2, 1, &limits).expect("beyond 2^53"),
            None
        );
    }

    #[test]
    fn worksheet_dom_and_formula_range_errors() {
        let styles = Styles::default();
        let limits = TableLimits::default();
        fn make_ctx<'a>(styles: &'a Styles, lim: &'a TableLimits) -> CellContext<'a> {
            CellContext {
                shared_strings: None,
                styles,
                date_system: DateSystem::Excel1900,
                workbook_stale: false,
                sheet_stale: false,
                policy: FormulaPolicy::AcceptFreshCachedValues,
                limits: lim,
                materialized: MaterializedBudget::new(lim.max_materialized_bytes),
            }
        }

        // Wrong root
        let doc = XmlDocument::parse("<other/>").expect("xml");
        let mut ctx = make_ctx(&styles, &limits);
        assert!(matches!(
            parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx),
            Err(MailMergeError::InvalidXml { .. })
        ));

        // Invalid sheetCalcPr/@fullCalcOnLoad
        let xml = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetCalcPr fullCalcOnLoad=\"maybe\"/><sheetData/></worksheet>"
        );
        let doc = XmlDocument::parse(&xml).expect("xml");
        let mut ctx = make_ctx(&styles, &limits);
        assert!(matches!(
            parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("fullCalcOnLoad")
        ));

        // Missing sheetData
        let xml = format!("<worksheet xmlns=\"{SPREADSHEETML_NS}\"/>");
        let doc = XmlDocument::parse(&xml).expect("xml");
        let mut ctx = make_ctx(&styles, &limits);
        assert_eq!(
            parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx).err(),
            Some(MailMergeError::EmptySheet("S1".to_string()))
        );

        // Row 0, non-increasing row, wrong cell row, dup cell, dup <f>, unknown tags
        for (body, expected) in [
            ("<row r=\"0\"/>", "row index 0"),
            ("<row r=\"2\"/><row r=\"2\"/>", "row numbers must increase"),
            (
                "<row r=\"1\"><c r=\"A2\"/></row>",
                "is in row 2 but appears in row 1",
            ),
            (
                "<row r=\"1\"><c r=\"A1\"/><c r=\"A1\"/></row>",
                "duplicate cell reference A1",
            ),
            (
                "<row r=\"1\"><c r=\"A1\"><f>1</f><f>2</f><other/></c></row>",
                "duplicate f element",
            ),
        ] {
            let xml = format!(
                "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><other/>{body}</sheetData></worksheet>"
            );
            let doc = XmlDocument::parse(&xml).expect("xml");
            let mut ctx = make_ctx(&styles, &limits);
            assert!(
                matches!(
                    parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx),
                    Err(MailMergeError::InvalidXlsx(ref msg)) if msg.contains(expected)
                ),
                "body={body} expected={expected}"
            );
        }

        // Unknown child nodes inside row/cell are ignored
        let xml = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><other/><row r=\"1\"><other/><c r=\"A1\"><other/></c></row></sheetData></worksheet>"
        );
        let doc = XmlDocument::parse(&xml).expect("xml");
        let mut ctx = make_ctx(&styles, &limits);
        assert_eq!(
            parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx)
                .expect("valid")
                .len(),
            1
        );

        // Too many rows inside parse_worksheet_dom
        let row_limits = TableLimits {
            max_rows: 0,
            ..TableLimits::default()
        };
        let xml = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"/><row r=\"2\"/></sheetData></worksheet>"
        );
        let doc = XmlDocument::parse(&xml).expect("xml");
        let mut ctx = make_ctx(&styles, &row_limits);
        assert_eq!(
            parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx).err(),
            Some(MailMergeError::TooManyRows { rows: 1, limit: 0 })
        );

        // Too many columns inside parse_worksheet_dom
        let col_limits = TableLimits {
            max_columns: 1,
            ..TableLimits::default()
        };
        let xml = format!(
            "<worksheet xmlns=\"{SPREADSHEETML_NS}\"><sheetData><row r=\"1\"><c r=\"B1\"/></row></sheetData></worksheet>"
        );
        let doc = XmlDocument::parse(&xml).expect("xml");
        let mut ctx = make_ctx(&styles, &col_limits);
        assert_eq!(
            parse_worksheet_dom("xl/worksheets/sheet1.xml", &doc, "S1", &mut ctx).err(),
            Some(MailMergeError::TooManyColumns {
                columns: 2,
                limit: 1
            })
        );

        // Cell reference errors
        assert!(parse_cell_reference("ABCDEFGHI1").is_err());
        assert!(parse_cell_reference("123").is_err());
        assert!(parse_cell_reference("A1B").is_err());
        assert!(parse_cell_reference("A99999999999999999999999").is_err());
        assert!(parse_cell_reference("A0").is_err());

        // Formula range errors and single-cell range
        assert!(parse_formula_range("", "A1", "1", &limits).is_err());
        let single = parse_formula_range("B2", "B2", "1", &limits).expect("single cell range");
        assert_eq!(single.start_row, 2);
        assert_eq!(single.end_col, 1);
        assert!(parse_formula_range("bad:B2", "A1", "1", &limits).is_err());
        assert!(parse_formula_range("A1:bad", "A1", "1", &limits).is_err());
        assert!(parse_formula_range("B2:A1", "A1", "1", &limits).is_err());
        let tiny = TableLimits {
            max_rows: 1,
            max_columns: 1,
            ..TableLimits::default()
        };
        assert!(parse_formula_range("A1:C3", "A1", "1", &tiny).is_err());

        // apply_formula_ranges: break after end_row, work budget exceeded, error cell demotion
        let mut rows = vec![
            SheetRow {
                row_index: 1,
                cells: [(0usize, Cell::literal(CellValue::Error("#N/A".to_string())))]
                    .into_iter()
                    .collect(),
            },
            SheetRow {
                row_index: 2,
                cells: Default::default(),
            },
        ];
        let range = FormulaRange {
            reference: "A1:A1".to_string(),
            anchor_ref: "A1".to_string(),
            start_row: 1,
            start_col: 0,
            end_row: 1,
            end_col: 0,
            formula: "1/0".to_string(),
        };
        let mut budget = MaterializedBudget::new(1024);
        apply_formula_ranges(&mut rows, &[range], &limits, &mut budget).expect("apply range");
        assert_eq!(
            rows[0].cells.get(&0).map(|c| &c.formula),
            Some(&FormulaStatus::FormulaError {
                formula: "1/0".to_string(),
                code: "#N/A".to_string(),
            })
        );

        let range_work = FormulaRange {
            reference: "A1:A2".to_string(),
            anchor_ref: "A1".to_string(),
            start_row: 1,
            start_col: 0,
            end_row: 2,
            end_col: 0,
            formula: "1".to_string(),
        };
        let tight_limits = TableLimits {
            max_rows: 0,
            max_columns: 1,
            ..TableLimits::default()
        };
        let err = apply_formula_ranges(&mut rows, &[range_work], &tight_limits, &mut budget)
            .expect_err("work budget exceeded");
        assert!(matches!(err, MailMergeError::InvalidXlsx(msg) if msg.contains("work budget")));
    }

    #[test]
    fn literal_and_formula_cell_variants() {
        let styles = Styles {
            formats: vec![
                NumberFormatKind::General,
                NumberFormatKind::Date,
                NumberFormatKind::Time,
                NumberFormatKind::Duration,
                NumberFormatKind::ZeroPadded { width: 4 },
            ],
        };
        let shared = vec!["Alpha".to_string()];
        let limits = TableLimits::default();
        let mut ctx = CellContext {
            shared_strings: Some(&shared),
            styles: &styles,
            date_system: DateSystem::Excel1900,
            workbook_stale: false,
            sheet_stale: false,
            policy: FormulaPolicy::AcceptFreshCachedValues,
            limits: &limits,
            materialized: MaterializedBudget::new(limits.max_materialized_bytes),
        };

        // Shared string bad index & out of range & empty
        assert!(matches!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("s".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: Some("abc".to_string()),
                    inline: None,
                },
                &mut ctx,
            ),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("not an integer")
        ));
        assert!(matches!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("s".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: Some("5".to_string()),
                    inline: None,
                },
                &mut ctx,
            ),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("out of range")
        ));
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("s".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: None,
                    inline: None,
                },
                &mut ctx,
            )
            .expect("empty s")
            .value,
            CellValue::Empty
        );

        // inlineStr None, str Some/None, b Some/invalid/None, e Some/None, d Some/invalid/None
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("inlineStr".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: None,
                    inline: None,
                },
                &mut ctx,
            )
            .expect("empty inlineStr")
            .value,
            CellValue::Empty
        );
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("str".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: Some("raw".to_string()),
                    inline: None,
                },
                &mut ctx,
            )
            .expect("str value")
            .value,
            CellValue::Text("raw".to_string())
        );
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("str".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: None,
                    inline: None,
                },
                &mut ctx,
            )
            .expect("empty str")
            .value,
            CellValue::Empty
        );
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("b".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: Some("1".to_string()),
                    inline: None,
                },
                &mut ctx,
            )
            .expect("bool true")
            .value,
            CellValue::Boolean(true)
        );
        assert!(build_cell(
            "A1",
            1,
            1,
            RawCell {
                cell_type: Some("b".to_string()),
                style_index: 0,
                formula: None,
                cached: Some("2".to_string()),
                inline: None,
            },
            &mut ctx,
        )
        .is_err());
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("b".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: None,
                    inline: None,
                },
                &mut ctx,
            )
            .expect("empty b")
            .value,
            CellValue::Empty
        );
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("e".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: Some("#REF!".to_string()),
                    inline: None,
                },
                &mut ctx,
            )
            .expect("literal error")
            .value,
            CellValue::Error("#REF!".to_string())
        );
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("e".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: None,
                    inline: None,
                },
                &mut ctx,
            )
            .expect("empty e")
            .value,
            CellValue::Empty
        );
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("d".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: Some("2024-06-15".to_string()),
                    inline: None,
                },
                &mut ctx,
            )
            .expect("iso date")
            .value,
            CellValue::Date {
                serial: None,
                iso: "2024-06-15".to_string(),
                system: None,
            }
        );
        assert!(build_cell(
            "A1",
            1,
            1,
            RawCell {
                cell_type: Some("d".to_string()),
                style_index: 0,
                formula: None,
                cached: Some("2024-99-99".to_string()),
                inline: None,
            },
            &mut ctx,
        )
        .is_err());
        assert_eq!(
            build_cell(
                "A1",
                1,
                1,
                RawCell {
                    cell_type: Some("d".to_string()),
                    style_index: 0,
                    formula: None,
                    cached: None,
                    inline: None,
                },
                &mut ctx,
            )
            .expect("empty d")
            .value,
            CellValue::Empty
        );

        // Formula cells: empty expression, error without code, Date, Time, Duration, ZeroPadded fallback, bool false/invalid, unsupported type
        let empty_formula = build_cell(
            "A2",
            2,
            1,
            RawCell {
                cell_type: None,
                style_index: 0,
                formula: Some(RawFormula {
                    text: "   ".to_string(),
                    kind: Some("normal".to_string()),
                    calculate_cell: false,
                    range: None,
                }),
                cached: Some("1".to_string()),
                inline: None,
            },
            &mut ctx,
        )
        .expect("empty formula");
        assert!(matches!(
            empty_formula.formula,
            FormulaStatus::UnconfirmedFormula { reason, .. } if reason.contains("empty")
        ));

        let err_no_code = build_cell(
            "A2",
            2,
            1,
            RawCell {
                cell_type: Some("e".to_string()),
                style_index: 0,
                formula: Some(RawFormula {
                    text: "1/0".to_string(),
                    kind: None,
                    calculate_cell: false,
                    range: None,
                }),
                cached: None,
                inline: None,
            },
            &mut ctx,
        )
        .expect("error formula without code");
        assert!(matches!(
            err_no_code.formula,
            FormulaStatus::UnconfirmedFormula { reason, .. } if reason.contains("no cached error code")
        ));

        for (style_index, cached, expected_iso) in [
            (1, "45000", "2023-03-15"),
            (2, "0.5", "12:00:00"),
            (3, "1.5", "36:00:00"),
        ] {
            let cell = build_cell(
                "A2",
                2,
                1,
                RawCell {
                    cell_type: None,
                    style_index,
                    formula: Some(RawFormula {
                        text: "A1".to_string(),
                        kind: None,
                        calculate_cell: false,
                        range: None,
                    }),
                    cached: Some(cached.to_string()),
                    inline: None,
                },
                &mut ctx,
            )
            .expect("confirmed temporal formula");
            assert_eq!(
                cell.formula,
                FormulaStatus::ConfirmedValue {
                    formula: "A1".to_string(),
                    value: expected_iso.to_string(),
                }
            );
        }

        // Formula ZeroPadded fallback to raw number (fractional value)
        let zp_fallback = build_cell(
            "A2",
            2,
            1,
            RawCell {
                cell_type: Some("n".to_string()),
                style_index: 4,
                formula: Some(RawFormula {
                    text: "1.5".to_string(),
                    kind: None,
                    calculate_cell: false,
                    range: None,
                }),
                cached: Some("1.5".to_string()),
                inline: None,
            },
            &mut ctx,
        )
        .expect("zero padded formula fallback");
        assert_eq!(
            zp_fallback.value,
            CellValue::Number {
                raw: "1.5".to_string()
            }
        );

        // Formula boolean false and invalid boolean
        let bool_false = build_cell(
            "A2",
            2,
            1,
            RawCell {
                cell_type: Some("b".to_string()),
                style_index: 0,
                formula: Some(RawFormula {
                    text: "FALSE()".to_string(),
                    kind: None,
                    calculate_cell: false,
                    range: None,
                }),
                cached: Some("0".to_string()),
                inline: None,
            },
            &mut ctx,
        )
        .expect("bool false formula");
        assert_eq!(bool_false.value, CellValue::Boolean(false));
        assert!(build_cell(
            "A2",
            2,
            1,
            RawCell {
                cell_type: Some("b".to_string()),
                style_index: 0,
                formula: Some(RawFormula {
                    text: "B()".to_string(),
                    kind: None,
                    calculate_cell: false,
                    range: None,
                }),
                cached: Some("yes".to_string()),
                inline: None,
            },
            &mut ctx,
        )
        .is_err());

        // Formula unsupported result type
        assert!(matches!(
            build_cell(
                "A2",
                2,
                1,
                RawCell {
                    cell_type: Some("z".to_string()),
                    style_index: 0,
                    formula: Some(RawFormula {
                        text: "X()".to_string(),
                        kind: None,
                        calculate_cell: false,
                        range: None,
                    }),
                    cached: Some("1".to_string()),
                    inline: None,
                },
                &mut ctx,
            ),
            Err(MailMergeError::InvalidXlsx(msg)) if msg.contains("unsupported result type")
        ));
    }

    #[test]
    fn iso_date_and_excel_serial_helpers_edge_cases() {
        assert!(!is_valid_iso_date_or_datetime("abcd-01-01"));
        assert!(!is_valid_iso_date_or_datetime("2024-ab-01"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-ab"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01Taa:00:00"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01T00:aa:00"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01T00:00:aa"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01T00:00:00."));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01T00:00:00+aa:00"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01T00:00:00+00:aa"));
        assert!(!is_valid_iso_date_or_datetime("2024-01-01T00:00:00X"));
        assert!(is_valid_iso_date_or_datetime(
            "2024-04-30T12:34:56.78+02:00"
        ));

        assert_eq!(parse_two_digits(b"a1", 0), None);
        assert_eq!(parse_four_digits(b"12a4", 0), None);
        assert_eq!(days_in_month(2024, 4), 30);
        assert_eq!(days_in_month(2024, 13), 0);

        let limits = TableLimits::default();
        assert!(matches!(
            parse_date_cell(2, 1, "bad", DateSystem::Excel1900, &limits),
            Err(MailMergeError::InvalidDateSerial { serial, .. }) if serial == "bad"
        ));
        assert!(matches!(
            parse_time_cell(2, 1, "bad", DateSystem::Excel1900, &limits, true),
            Err(MailMergeError::InvalidDateSerial { serial, .. }) if serial == "bad"
        ));
        assert!(matches!(
            parse_time_cell(2, 1, "-1", DateSystem::Excel1900, &limits, true),
            Err(MailMergeError::InvalidDateSerial { serial, .. }) if serial == "-1"
        ));

        assert_eq!(excel_serial_to_iso(f64::NAN, DateSystem::Excel1900), None);
        assert_eq!(
            excel_serial_to_iso(5_000_000.0, DateSystem::Excel1900),
            None
        );
        assert_eq!(
            excel_serial_to_iso(30.0, DateSystem::Excel1900),
            Some("1900-01-30".to_string())
        );
        assert_eq!(excel_serial_to_iso(-1.0, DateSystem::Excel1904), None);
        assert_eq!(
            excel_serial_to_iso(2_958_465.999999, DateSystem::Excel1900),
            None
        );

        assert_eq!(excel_serial_to_time(f64::INFINITY, true), None);
        assert_eq!(excel_serial_to_time(-0.5, false), None);

        assert_eq!(civil_from_days(-719_469), (0, 2, 29));
    }
}
