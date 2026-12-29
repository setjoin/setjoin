//! Excel structured tables (`xl/tables/tableN.xml`) and structured references (C05, #1077).
//!
//! Tables define named rectangular regions with optional header and totals rows,
//! column metadata, auto-filter range, and calculated/totals formulas. Structured
//! references (`Table1[Amount]`, `[@Qty]`, `Table1[[#Headers],[Amount]]`,
//! `Table1[[#Data],[Amount]]`, `Table1[[#Totals],[Amount]]`, `Table1[#All]`)
//! resolve dynamically against current table bounds, so row insertion/expansion
//! updates every formula, filter and total automatically.

use std::collections::BTreeSet;

use roxmltree::Node;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::formula::sheet_names_equal;
use crate::grid::{shift_range_for_delete, shift_range_for_insert, GridEdit};
use crate::names::validate_defined_name;
use crate::value::is_xml_safe_text;
use crate::xml::{attr_value, escape_attr, escape_text, leaf_text, parse_xml, MAIN_NS};

/// Maximum number of structured tables accepted in one workbook.
pub(crate) const MAX_TABLES: usize = 1_024;
/// Maximum columns accepted in one structured table.
pub(crate) const MAX_TABLE_COLUMNS: usize = 16_384;
/// Maximum preserved bytes for `autoFilter` children or `tableStyleInfo`.
const MAX_TABLE_EXTRA_XML_BYTES: usize = 64 * 1024;
/// Maximum structured-reference bracket nesting / token length.
const MAX_STRUCTURED_REF_CHARS: usize = 1_024;

/// Summary function configured on a structured table's totals row cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TotalsRowFunction {
    /// No totals formula in this column.
    #[default]
    None,
    /// `SUM(Table[Col])`.
    Sum,
    /// `AVERAGE(Table[Col])`.
    Average,
    /// `COUNTA(Table[Col])` (Excel `count`).
    Count,
    /// `COUNT(Table[Col])` (Excel `countNums`).
    CountNums,
    /// `MIN(Table[Col])`.
    Min,
    /// `MAX(Table[Col])`.
    Max,
    /// Custom user-supplied totals formula.
    Custom,
}

impl TotalsRowFunction {
    /// Parse the OOXML `totalsRowFunction` attribute value.
    pub(crate) fn from_xml(value: &str) -> Result<Self> {
        match value {
            "none" => Ok(Self::None),
            "sum" => Ok(Self::Sum),
            "average" => Ok(Self::Average),
            "count" => Ok(Self::Count),
            "countNums" => Ok(Self::CountNums),
            "min" => Ok(Self::Min),
            "max" => Ok(Self::Max),
            "custom" => Ok(Self::Custom),
            other => Err(Error::Unsupported(format!(
                "unsupported table totalsRowFunction {other:?}"
            ))),
        }
    }

    /// OOXML `totalsRowFunction` attribute value.
    pub fn as_xml(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sum => "sum",
            Self::Average => "average",
            Self::Count => "count",
            Self::CountNums => "countNums",
            Self::Min => "min",
            Self::Max => "max",
            Self::Custom => "custom",
        }
    }

    /// Built-in structured formula emitted for this totals function, if any.
    /// Uses Excel `SUBTOTAL(10x, ...)` codes so hidden/filtered rows are excluded.
    pub(crate) fn structured_formula(self, table_name: &str, col_name: &str) -> Option<String> {
        let escaped = escape_column_name(col_name);
        let code = match self {
            Self::Average => 101,
            Self::CountNums => 102,
            Self::Count => 103,
            Self::Max => 104,
            Self::Min => 105,
            Self::Sum => 109,
            Self::None | Self::Custom => return None,
        };
        Some(format!("SUBTOTAL({code},{table_name}[{escaped}])"))
    }
}

/// Column definition inside a structured table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableColumn {
    /// Positive 1-based unique id inside the table.
    pub id: u32,
    /// Display/header name used by structured references.
    pub name: String,
    /// Optional totals-row aggregate function.
    pub totals_row_function: TotalsRowFunction,
    /// Optional literal label for the totals row cell (e.g. `"Total"`).
    pub totals_row_label: Option<String>,
    /// Optional explicit totals row formula without leading `=`.
    pub totals_row_formula: Option<String>,
    /// Optional calculated column formula without leading `=`.
    pub calculated_column_formula: Option<String>,
}

impl TableColumn {
    /// Construct a plain column with no totals or calculated formula.
    pub fn new(id: u32, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            totals_row_function: TotalsRowFunction::None,
            totals_row_label: None,
            totals_row_formula: None,
            calculated_column_formula: None,
        }
    }
}

/// Definition of an Excel structured table (`<table ...>` / `xl/tables/tableN.xml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableDef {
    /// Positive workbook-unique table id.
    pub id: u32,
    /// Internal structured-reference table name (unique case-insensitively).
    pub name: String,
    /// Display name (matches `name` unless customized).
    pub display_name: String,
    /// Zero-based owning worksheet index.
    pub sheet_index: usize,
    /// Top-left corner of the table (inclusive, includes header if present).
    pub start: CellAddr,
    /// Bottom-right corner of the table (inclusive, includes totals if present).
    pub end: CellAddr,
    /// `0` or `1` header rows at the top of the table.
    pub header_row_count: u32,
    /// `0` or `1` totals rows at the bottom of the table.
    pub totals_row_count: u32,
    /// Optional auto-filter rectangle (typically header + data rows).
    pub auto_filter_ref: Option<(CellAddr, CellAddr)>,
    /// Preserved inner XML children inside `<autoFilter>` (e.g. `filterColumn`, `sortState`).
    pub(crate) auto_filter_inner_xml: Option<String>,
    /// Preserved `<tableStyleInfo .../>` element from OOXML.
    pub(crate) table_style_info_xml: Option<String>,
    /// Preserved namespace declarations from the original `<table>` root tag.
    pub(crate) root_namespaces: Vec<(String, String)>,
    /// Column metadata in left-to-right order.
    pub columns: Vec<TableColumn>,
    /// Canonical package part path (`xl/tables/tableN.xml`).
    pub(crate) part: String,
    /// Worksheet relationship id referencing `part`.
    pub(crate) rel_id: String,
}

/// Allocate the smallest unused positive `u32` id (overflow-safe).
pub(crate) fn allocate_next_u32_id(used: &BTreeSet<u32>, kind: &str) -> Result<u32> {
    let mut candidate = 1u32;
    loop {
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
        candidate = candidate
            .checked_add(1)
            .ok_or_else(|| Error::Conflict(format!("{kind} id space exhausted")))?;
    }
}

impl TableDef {
    pub(crate) fn formulas(&self) -> impl Iterator<Item = &str> {
        self.columns.iter().flat_map(|column| {
            column
                .calculated_column_formula
                .iter()
                .chain(&column.totals_row_formula)
                .map(String::as_str)
        })
    }

    /// Number of rows occupied by the table body (excluding header and totals).
    pub fn data_row_count(&self) -> u32 {
        let total = self.end.row().saturating_sub(self.start.row()) + 1;
        total
            .saturating_sub(self.header_row_count)
            .saturating_sub(self.totals_row_count)
    }

    /// 1-based row number of the header row, if present.
    pub fn header_row(&self) -> Option<u32> {
        (self.header_row_count > 0).then_some(self.start.row())
    }

    /// 1-based row number of the totals row, if present.
    pub fn totals_row(&self) -> Option<u32> {
        (self.totals_row_count > 0).then_some(self.end.row())
    }

    /// First 1-based data row, if the table has at least one data row.
    pub fn data_start_row(&self) -> Option<u32> {
        (self.data_row_count() > 0).then_some(self.start.row() + self.header_row_count)
    }

    /// Last 1-based data row, if the table has at least one data row.
    pub fn data_end_row(&self) -> Option<u32> {
        (self.data_row_count() > 0).then_some(self.end.row() - self.totals_row_count)
    }

    /// Full table range formatted as `A1:C5`.
    pub fn ref_string(&self) -> String {
        format_range(self.start, self.end)
    }

    /// Auto-filter range formatted as `A1:C4`, if present.
    pub fn auto_filter_string(&self) -> Option<String> {
        self.auto_filter_ref
            .map(|(start, end)| format_range(start, end))
    }

    /// Case-insensitive trimmed lookup of a column's 0-based offset within the table.
    pub fn column_index(&self, name: &str) -> Option<usize> {
        let folded = name.trim().to_lowercase();
        self.columns
            .iter()
            .position(|column| column.name.trim().to_lowercase() == folded)
    }

    /// 1-based worksheet column index for a 0-based table column offset.
    pub fn worksheet_column(&self, offset: usize) -> Option<u32> {
        let delta = u32::try_from(offset).ok()?;
        let col = self.start.column().checked_add(delta)?;
        (col <= self.end.column()).then_some(col)
    }

    /// True when `addr` falls within the full table rectangle (inclusive).
    pub fn contains(&self, addr: CellAddr) -> bool {
        addr.row() >= self.start.row()
            && addr.row() <= self.end.row()
            && addr.column() >= self.start.column()
            && addr.column() <= self.end.column()
    }

    /// True when two tables on the same sheet share at least one cell.
    pub fn overlaps(&self, other: &TableDef) -> bool {
        self.sheet_index == other.sheet_index
            && self.start.row() <= other.end.row()
            && self.end.row() >= other.start.row()
            && self.start.column() <= other.end.column()
            && self.end.column() >= other.start.column()
    }

    /// Validate internal invariants for a table definition.
    pub fn validate(&self) -> Result<()> {
        if self.id == 0 {
            return Err(Error::Invalid("table id must be positive".to_owned()));
        }
        validate_defined_name(&self.name)
            .map_err(|err| Error::Invalid(format!("invalid table name {:?}: {err}", self.name)))?;
        if self.display_name.is_empty() || !is_xml_safe_text(&self.display_name) {
            return Err(Error::Invalid(format!(
                "invalid table displayName {:?}",
                self.display_name
            )));
        }
        if self.start.row() > self.end.row() || self.start.column() > self.end.column() {
            return Err(Error::Invalid(format!(
                "table {:?} range {} is reversed",
                self.name,
                self.ref_string()
            )));
        }
        if self.header_row_count > 1 || self.totals_row_count > 1 {
            return Err(Error::Unsupported(format!(
                "table {:?} must have headerRowCount <= 1 and totalsRowCount <= 1",
                self.name
            )));
        }
        let total_rows = self.end.row() - self.start.row() + 1;
        if total_rows < self.header_row_count + self.totals_row_count {
            return Err(Error::Invalid(format!(
                "table {:?} range {} is too short for header/totals rows",
                self.name,
                self.ref_string()
            )));
        }
        let width = (self.end.column() - self.start.column() + 1) as usize;
        if width > MAX_TABLE_COLUMNS || self.columns.len() != width {
            return Err(Error::Invalid(format!(
                "table {:?} has {} column definitions for range width {width}",
                self.name,
                self.columns.len()
            )));
        }
        let mut col_ids = BTreeSet::new();
        let mut col_names = BTreeSet::new();
        for column in &self.columns {
            if column.id == 0 || !col_ids.insert(column.id) {
                return Err(Error::Invalid(format!(
                    "table {:?} has invalid or duplicate column id {}",
                    self.name, column.id
                )));
            }
            if column.name.trim().is_empty() || !is_xml_safe_text(&column.name) {
                return Err(Error::Invalid(format!(
                    "table {:?} has invalid column name {:?}",
                    self.name, column.name
                )));
            }
            if !col_names.insert(column.name.trim().to_lowercase()) {
                return Err(Error::Invalid(format!(
                    "table {:?} has duplicate column name {:?}",
                    self.name, column.name
                )));
            }
        }
        if let Some((af_start, af_end)) = self.auto_filter_ref {
            if af_start.row() > af_end.row()
                || af_start.column() > af_end.column()
                || af_start.row() < self.start.row()
                || af_end.row() > self.end.row()
                || af_start.column() < self.start.column()
                || af_end.column() > self.end.column()
            {
                return Err(Error::Invalid(format!(
                    "table {:?} autoFilter ref {} lies outside table range {}",
                    self.name,
                    format_range(af_start, af_end),
                    self.ref_string()
                )));
            }
        }
        Ok(())
    }
}

/// Validate uniqueness and non-overlap across all tables in a workbook.
pub(crate) fn validate_tables(tables: &[TableDef], sheet_count: usize) -> Result<()> {
    if tables.len() > MAX_TABLES {
        return Err(Error::LimitExceeded(format!(
            "workbook has {} tables; limit is {MAX_TABLES}",
            tables.len()
        )));
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for (idx, table) in tables.iter().enumerate() {
        if table.sheet_index >= sheet_count {
            return Err(Error::Invalid(format!(
                "table {:?} references out-of-range sheet index {}",
                table.name, table.sheet_index
            )));
        }
        table.validate()?;
        if !ids.insert(table.id) {
            return Err(Error::Invalid(format!(
                "duplicate table id {} on table {:?}",
                table.id, table.name
            )));
        }
        if !names.insert(table.name.to_lowercase()) {
            return Err(Error::Invalid(format!(
                "duplicate table name {:?}",
                table.name
            )));
        }
        for other in &tables[..idx] {
            if table.overlaps(other) {
                return Err(Error::Invalid(format!(
                    "table {:?} ({}) overlaps table {:?} ({}) on sheet {}",
                    table.name,
                    table.ref_string(),
                    other.name,
                    other.ref_string(),
                    table.sheet_index
                )));
            }
        }
    }
    Ok(())
}

/// Region specifier inside a structured reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuredRefSpecifier {
    /// `Table1[Col]` — data rows.
    Default,
    /// `[#All]` — headers, data and totals.
    All,
    /// `[#Data]` — data rows only.
    Data,
    /// `[#Headers]` — header row only.
    Headers,
    /// `[#Totals]` — totals row only.
    Totals,
    /// `[#This Row]` or `[@Col]` — caller's row inside table data.
    ThisRow,
}

/// Parsed Excel structured table reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructuredRef {
    /// Table name, or `None` for unqualified this-row syntax `[@Col]`.
    pub table_name: Option<String>,
    /// Row-region specifier.
    pub specifier: StructuredRefSpecifier,
    /// First referenced column name (`None` means all columns).
    pub start_column: Option<String>,
    /// Optional ending column name for multi-column ranges `[Col1]:[Col2]`.
    pub end_column: Option<String>,
}

/// Escape special characters inside a structured-reference column name.
pub(crate) fn escape_column_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if matches!(ch, '[' | ']' | '#' | '@' | '\'') {
            out.push('\'');
        }
        out.push(ch);
    }
    out
}

/// Unescape Excel structured-reference escapes (`'[`, `']`, `'#`, `'@`, `''`).
fn unescape_item(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if let Some(&next) = chars.peek() {
                if matches!(next, '[' | ']' | '#' | '@' | '\'') {
                    out.push(next);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}

/// Extract balanced `[...]` starting at `pos` (must point at `[`).
/// Returns inner slice and byte index immediately after the matching `]`.
fn read_balanced_brackets(formula: &str, pos: usize) -> Result<(&str, usize)> {
    let bytes = formula.as_bytes();
    if bytes.get(pos) != Some(&b'[') {
        return Err(Error::Invalid(
            "expected '[' in structured reference".to_owned(),
        ));
    }
    let mut index = pos + 1;
    let mut depth = 1usize;
    while index < bytes.len() {
        if index - pos > MAX_STRUCTURED_REF_CHARS {
            return Err(Error::Unsupported(
                "structured reference exceeds maximum length".to_owned(),
            ));
        }
        let byte = bytes[index];
        if byte == b'\'' {
            index += 1;
            if index < bytes.len() {
                let ch = formula[index..]
                    .chars()
                    .next()
                    .ok_or_else(|| Error::Invalid("unexpected end of formula".to_owned()))?;
                index += ch.len_utf8();
            }
            continue;
        }
        if byte == b'[' {
            depth += 1;
            if depth > 4 {
                return Err(Error::Unsupported(
                    "structured reference nesting is too deep".to_owned(),
                ));
            }
            index += 1;
        } else if byte == b']' {
            depth -= 1;
            index += 1;
            if depth == 0 {
                return Ok((&formula[pos + 1..index - 1], index));
            }
        } else {
            let ch = formula[index..]
                .chars()
                .next()
                .ok_or_else(|| Error::Invalid("unexpected end of formula".to_owned()))?;
            index += ch.len_utf8();
        }
    }
    Err(Error::Unsupported(
        "unterminated structured reference bracket".to_owned(),
    ))
}

fn parse_specifier(item: &str) -> Option<StructuredRefSpecifier> {
    let lowered = item.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "#all" => Some(StructuredRefSpecifier::All),
        "#data" => Some(StructuredRefSpecifier::Data),
        "#headers" => Some(StructuredRefSpecifier::Headers),
        "#totals" => Some(StructuredRefSpecifier::Totals),
        "#this row" => Some(StructuredRefSpecifier::ThisRow),
        _ => None,
    }
}

/// Parse the inner text of a structured reference (inside the outer `[...]`).
fn parse_structured_inner(table_name: Option<String>, inner: &str) -> Result<StructuredRef> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Err(Error::Unsupported(
            "empty structured reference is not supported".to_owned(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('@') {
        let col_part = rest.trim();
        if col_part.is_empty() {
            return Ok(StructuredRef {
                table_name,
                specifier: StructuredRefSpecifier::ThisRow,
                start_column: None,
                end_column: None,
            });
        }
        if col_part.starts_with('[') {
            let (first, after_first) = read_balanced_brackets(col_part, 0)?;
            let tail = col_part[after_first..].trim();
            if tail.is_empty() {
                return Ok(StructuredRef {
                    table_name,
                    specifier: StructuredRefSpecifier::ThisRow,
                    start_column: Some(unescape_item(first)),
                    end_column: None,
                });
            }
            if let Some(second_part) = tail.strip_prefix(':') {
                let second_part = second_part.trim();
                let (second, after_second) = read_balanced_brackets(second_part, 0)?;
                if !second_part[after_second..].trim().is_empty() {
                    return Err(Error::Unsupported(format!(
                        "malformed structured reference [{inner}]"
                    )));
                }
                return Ok(StructuredRef {
                    table_name,
                    specifier: StructuredRefSpecifier::ThisRow,
                    start_column: Some(unescape_item(first)),
                    end_column: Some(unescape_item(second)),
                });
            }
            return Err(Error::Unsupported(format!(
                "malformed structured reference [{inner}]"
            )));
        }
        return Ok(StructuredRef {
            table_name,
            specifier: StructuredRefSpecifier::ThisRow,
            start_column: Some(unescape_item(col_part)),
            end_column: None,
        });
    }

    if !trimmed.starts_with('[') {
        if let Some(specifier) = parse_specifier(trimmed) {
            return Ok(StructuredRef {
                table_name,
                specifier,
                start_column: None,
                end_column: None,
            });
        }
        if trimmed.starts_with('#') {
            return Err(Error::Unsupported(format!(
                "unsupported structured reference specifier {trimmed:?}"
            )));
        }
        return Ok(StructuredRef {
            table_name,
            specifier: StructuredRefSpecifier::Default,
            start_column: Some(unescape_item(trimmed)),
            end_column: None,
        });
    }

    // Nested form: `[[#Headers],[Amount]]`, `[[#Data],[Col1]:[Col2]]`, `[[Col1]:[Col2]]`.
    let (first, after_first) = read_balanced_brackets(trimmed, 0)?;
    let rest = trimmed[after_first..].trim();
    if let Some(specifier) = parse_specifier(first) {
        if rest.is_empty() {
            return Ok(StructuredRef {
                table_name,
                specifier,
                start_column: None,
                end_column: None,
            });
        }
        let col_text = rest
            .strip_prefix(',')
            .ok_or_else(|| Error::Unsupported(format!("malformed structured reference [{inner}]")))?
            .trim();
        let (start_col, end_col) = parse_column_selector(col_text, inner)?;
        return Ok(StructuredRef {
            table_name,
            specifier,
            start_column: Some(start_col),
            end_column: end_col,
        });
    }
    if first.trim().starts_with('#') {
        return Err(Error::Unsupported(format!(
            "unsupported structured reference specifier {first:?}"
        )));
    }
    if let Some(second_part) = rest.strip_prefix(':') {
        let second_part = second_part.trim();
        let (second, after_second) = read_balanced_brackets(second_part, 0)?;
        if !second_part[after_second..].trim().is_empty() {
            return Err(Error::Unsupported(format!(
                "malformed structured reference [{inner}]"
            )));
        }
        return Ok(StructuredRef {
            table_name,
            specifier: StructuredRefSpecifier::Default,
            start_column: Some(unescape_item(first)),
            end_column: Some(unescape_item(second)),
        });
    }
    if rest.is_empty() {
        return Ok(StructuredRef {
            table_name,
            specifier: StructuredRefSpecifier::Default,
            start_column: Some(unescape_item(first)),
            end_column: None,
        });
    }
    Err(Error::Unsupported(format!(
        "malformed structured reference [{inner}]"
    )))
}

fn parse_column_selector(text: &str, full_inner: &str) -> Result<(String, Option<String>)> {
    if !text.starts_with('[') {
        return Ok((unescape_item(text), None));
    }
    let (first, after_first) = read_balanced_brackets(text, 0)?;
    let rest = text[after_first..].trim();
    if rest.is_empty() {
        return Ok((unescape_item(first), None));
    }
    if let Some(second_part) = rest.strip_prefix(':') {
        let second_part = second_part.trim();
        let (second, after_second) = read_balanced_brackets(second_part, 0)?;
        if !second_part[after_second..].trim().is_empty() {
            return Err(Error::Unsupported(format!(
                "malformed structured reference [{full_inner}]"
            )));
        }
        return Ok((unescape_item(first), Some(unescape_item(second))));
    }
    Err(Error::Unsupported(format!(
        "malformed structured reference [{full_inner}]"
    )))
}

/// Parse an unqualified structured reference (`[@Col]`, `[[#This Row],[Qty]]`,
/// `[#All]`, or `[Amount]`) at `pos`. External workbook references
/// (`[Book.xlsx]Sheet1!A1`, `[Book.xlsx]Sheet1`, etc.) are rejected as
/// `Error::Unsupported`.
pub(crate) fn parse_unqualified_structured_ref_at(
    formula: &str,
    pos: usize,
) -> Result<(StructuredRef, usize)> {
    let (inner, end) = read_balanced_brackets(formula, pos)?;
    if let Some(next) = formula[end..].chars().next() {
        if next == '!' || next == '\'' || next == '[' || next.is_alphanumeric() || next == '_' {
            return Err(Error::Unsupported(
                "external workbook and structured references in formulas are not supported"
                    .to_owned(),
            ));
        }
    }
    let trimmed = inner.trim();
    if trimmed.contains(".xls") {
        return Err(Error::Unsupported(
            "external workbook and structured references in formulas are not supported".to_owned(),
        ));
    }
    let sref = parse_structured_inner(None, inner)?;
    Ok((sref, end))
}

/// Parse a table-qualified structured reference (`Table1[...]`) where `table_name`
/// has already been scanned and `bracket_pos` points at `[`.
pub(crate) fn parse_qualified_structured_ref(
    formula: &str,
    table_name: &str,
    bracket_pos: usize,
) -> Result<(StructuredRef, usize)> {
    let (inner, end) = read_balanced_brackets(formula, bracket_pos)?;
    if let Some(next) = formula[end..].chars().next() {
        // Reject external refs (`Table1[A]!B1`), R1C1-style relative refs
        // (`R[1]C[1]`), and adjacent bracket/identifier tokens.
        if next == '!' || next == '[' || next.is_alphanumeric() || next == '_' {
            return Err(Error::Unsupported(
                "external workbook and structured references in formulas are not supported"
                    .to_owned(),
            ));
        }
    }
    let sref = parse_structured_inner(Some(table_name.to_owned()), inner)?;
    Ok((sref, end))
}

/// Resolve a structured reference to `(sheet_index, start, end)`.
/// Returns a native Excel error literal (`"#REF!"` or `"#VALUE!"`) on failure.
pub(crate) fn resolve_structured_ref(
    sref: &StructuredRef,
    tables: &[TableDef],
    caller_sheet: usize,
    caller_cell: Option<CellAddr>,
) -> std::result::Result<(usize, CellAddr, CellAddr), &'static str> {
    let table = match &sref.table_name {
        Some(name) => tables
            .iter()
            .find(|table| sheet_names_equal(&table.name, name))
            .ok_or("#REF!")?,
        None => {
            let cell = caller_cell.ok_or("#VALUE!")?;
            tables
                .iter()
                .find(|table| table.sheet_index == caller_sheet && table.contains(cell))
                .ok_or("#REF!")?
        }
    };

    let (start_col, end_col) = match (&sref.start_column, &sref.end_column) {
        (None, _) => (table.start.column(), table.end.column()),
        (Some(name), None) => {
            let offset = table.column_index(name).ok_or("#REF!")?;
            let col = table.worksheet_column(offset).ok_or("#REF!")?;
            (col, col)
        }
        (Some(first), Some(second)) => {
            let o1 = table.column_index(first).ok_or("#REF!")?;
            let o2 = table.column_index(second).ok_or("#REF!")?;
            let c1 = table.worksheet_column(o1).ok_or("#REF!")?;
            let c2 = table.worksheet_column(o2).ok_or("#REF!")?;
            (c1.min(c2), c1.max(c2))
        }
    };

    let (start_row, end_row) = match sref.specifier {
        StructuredRefSpecifier::All => (table.start.row(), table.end.row()),
        StructuredRefSpecifier::Headers => {
            let row = table.header_row().ok_or("#REF!")?;
            (row, row)
        }
        StructuredRefSpecifier::Totals => {
            let row = table.totals_row().ok_or("#REF!")?;
            (row, row)
        }
        StructuredRefSpecifier::Data | StructuredRefSpecifier::Default => {
            let start = table.data_start_row().ok_or("#REF!")?;
            let end = table.data_end_row().ok_or("#REF!")?;
            (start, end)
        }
        StructuredRefSpecifier::ThisRow => {
            let cell = caller_cell.ok_or("#VALUE!")?;
            if caller_sheet != table.sheet_index {
                return Err("#VALUE!");
            }
            let data_start = table.data_start_row().ok_or("#VALUE!")?;
            let data_end = table.data_end_row().ok_or("#VALUE!")?;
            if cell.row() < data_start || cell.row() > data_end {
                return Err("#VALUE!");
            }
            (cell.row(), cell.row())
        }
    };

    let start = CellAddr::new(start_row, start_col).map_err(|_| "#REF!")?;
    let end = CellAddr::new(end_row, end_col).map_err(|_| "#REF!")?;
    Ok((table.sheet_index, start, end))
}

/// Format a rectangle as `A1:C5`.
pub(crate) fn format_range(start: CellAddr, end: CellAddr) -> String {
    format!("{}:{}", start.to_a1(), end.to_a1())
}

/// Parse an `A1:C5` range string (rejecting reversed or single-cell invalid shapes).
pub(crate) fn parse_a1_range(text: &str, context: &str) -> Result<(CellAddr, CellAddr)> {
    let trimmed = text.trim();
    if let Some((left, right)) = trimmed.split_once(':') {
        let start = CellAddr::from_a1(left.trim())
            .map_err(|_| Error::Invalid(format!("{context}: invalid range start {left:?}")))?;
        let end = CellAddr::from_a1(right.trim())
            .map_err(|_| Error::Invalid(format!("{context}: invalid range end {right:?}")))?;
        if start.row() > end.row() || start.column() > end.column() {
            return Err(Error::Invalid(format!(
                "{context}: range {trimmed:?} is reversed"
            )));
        }
        Ok((start, end))
    } else {
        let single = CellAddr::from_a1(trimmed)
            .map_err(|_| Error::Invalid(format!("{context}: invalid cell ref {trimmed:?}")))?;
        Ok((single, single))
    }
}

/// The filter container is regenerated on save and omitted from edit and
/// evaluation wrappers. Keep its bindings on each preserved child, respecting
/// any prefix the child rebinds and leaving sibling table elements untouched.
fn auto_filter_children(
    xml: &str,
    part: &str,
    root: Node<'_, '_>,
    filter: Node<'_, '_>,
) -> Result<Option<String>> {
    let mut bindings: Vec<_> = filter
        .namespaces()
        .filter_map(|ns| {
            let prefix = ns.name()?;
            (root.lookup_namespace_uri(Some(prefix)) != Some(ns.uri()))
                .then_some((Some(prefix), ns.uri()))
        })
        .collect();
    // The writer and both wrappers use SpreadsheetML as their default.
    // A prefixed filter can also have a foreign or absent default namespace.
    let default_ns = filter.lookup_namespace_uri(None).unwrap_or("");
    if default_ns != MAIN_NS {
        bindings.push((None, default_ns));
    }
    let too_large = || {
        Error::LimitExceeded(format!(
            "{part}: autoFilter children exceed {MAX_TABLE_EXTRA_XML_BYTES} bytes"
        ))
    };
    let mut inner = String::new();
    for sub in filter.children().filter(Node::is_element) {
        if sub.tag_name().namespace() != Some(MAIN_NS) {
            return Err(Error::Unsupported(format!(
                "{part}: unsupported namespace in autoFilter <{}>",
                sub.tag_name().name()
            )));
        }
        let slice = &xml[sub.range()];
        if inner.len().saturating_add(slice.len()) > MAX_TABLE_EXTRA_XML_BYTES {
            return Err(too_large());
        }
        if bindings.is_empty() {
            inner.push_str(slice);
            continue;
        }
        let start = crate::xml::start_tag_slice(slice, 0)
            .ok_or_else(|| Error::Invalid(format!("{part}: invalid autoFilter child")))?;
        let rest = &slice[start.len()..];
        let mut tag = start.to_owned();
        for &(prefix, uri) in &bindings {
            if sub.lookup_namespace_uri(prefix).unwrap_or("") != uri {
                continue;
            }
            if uri.len() > MAX_TABLE_EXTRA_XML_BYTES
                || prefix.is_some_and(|p| p.len() > MAX_TABLE_EXTRA_XML_BYTES)
            {
                return Err(too_large());
            }
            let name = match prefix {
                Some(prefix) => format!("xmlns:{prefix}"),
                None => "xmlns".to_owned(),
            };
            tag = crate::xml::set_attr(&tag, &name, uri);
            if inner.len() + tag.len() + rest.len() > MAX_TABLE_EXTRA_XML_BYTES {
                return Err(too_large());
            }
        }
        inner.push_str(&tag);
        inner.push_str(rest);
    }
    Ok((!inner.is_empty()).then_some(inner))
}

pub(crate) fn validate_table_count(node: Node<'_, '_>, actual: usize, part: &str) -> Result<()> {
    if attr_value(node, "count").is_some_and(|count| count.trim().parse::<usize>() != Ok(actual)) {
        return Err(Error::Invalid(format!(
            "{part}: <{}> count does not match {actual} entries",
            node.tag_name().name()
        )));
    }
    Ok(())
}

/// Parse one `xl/tables/tableN.xml` part strictly.
pub(crate) fn parse_table_xml(
    xml: &str,
    part: &str,
    sheet_index: usize,
    rel_id: &str,
) -> Result<TableDef> {
    let document = parse_xml(xml, part)?;
    let root = document.root_element();
    if root.tag_name().name() != "table" || root.tag_name().namespace() != Some(MAIN_NS) {
        return Err(Error::Invalid(format!(
            "{part}: root element must be a SpreadsheetML <table>"
        )));
    }
    let id = attr_value(root, "id")
        .ok_or_else(|| Error::Invalid(format!("{part}: table missing id attribute")))?
        .parse::<u32>()
        .map_err(|_| Error::Invalid(format!("{part}: invalid table id")))?;
    let name = attr_value(root, "name")
        .ok_or_else(|| Error::Invalid(format!("{part}: table missing name attribute")))?
        .to_owned();
    let display_name = attr_value(root, "displayName").unwrap_or(&name).to_owned();
    let ref_text = attr_value(root, "ref")
        .ok_or_else(|| Error::Invalid(format!("{part}: table missing ref attribute")))?;
    let (start, end) = parse_a1_range(ref_text, part)?;
    let header_row_count = match attr_value(root, "headerRowCount") {
        Some(value) => value
            .trim()
            .parse::<u32>()
            .map_err(|_| Error::Invalid(format!("{part}: invalid headerRowCount {value:?}")))?,
        None => 1,
    };
    let totals_row_count = match attr_value(root, "totalsRowCount") {
        Some(value) => value
            .trim()
            .parse::<u32>()
            .map_err(|_| Error::Invalid(format!("{part}: invalid totalsRowCount {value:?}")))?,
        None => 0,
    };

    let mut auto_filter_ref = None;
    let mut auto_filter_inner_xml = None;
    let mut table_style_info_xml = None;
    let mut root_namespaces = Vec::new();
    for ns in root.namespaces() {
        if let Some(prefix) = ns.name() {
            root_namespaces.push((format!("xmlns:{prefix}"), ns.uri().to_owned()));
        }
    }
    let mut columns = Vec::new();
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(MAIN_NS) {
            return Err(Error::Unsupported(format!(
                "{part}: unsupported namespace on <{}>",
                child.tag_name().name()
            )));
        }
        match child.tag_name().name() {
            "autoFilter" => {
                if auto_filter_ref.is_some() {
                    return Err(Error::Invalid(format!("{part}: duplicate <autoFilter>")));
                }
                let af_ref = attr_value(child, "ref").ok_or_else(|| {
                    Error::Invalid(format!("{part}: autoFilter missing ref attribute"))
                })?;
                auto_filter_ref = Some(parse_a1_range(af_ref, part)?);
                auto_filter_inner_xml = auto_filter_children(xml, part, root, child)?;
            }
            "tableColumns" => {
                if !columns.is_empty() {
                    return Err(Error::Invalid(format!("{part}: duplicate <tableColumns>")));
                }
                for col_node in child.children().filter(Node::is_element) {
                    if !col_node.has_tag_name((MAIN_NS, "tableColumn")) {
                        return Err(Error::Unsupported(format!(
                            "{part}: unexpected tableColumns child <{}>",
                            col_node.tag_name().name()
                        )));
                    }
                    if columns.len() >= MAX_TABLE_COLUMNS {
                        return Err(Error::LimitExceeded(format!(
                            "{part}: exceeds {MAX_TABLE_COLUMNS} table columns"
                        )));
                    }
                    let col_id = attr_value(col_node, "id")
                        .ok_or_else(|| Error::Invalid(format!("{part}: tableColumn missing id")))?
                        .parse::<u32>()
                        .map_err(|_| Error::Invalid(format!("{part}: invalid tableColumn id")))?;
                    let col_name = attr_value(col_node, "name")
                        .ok_or_else(|| Error::Invalid(format!("{part}: tableColumn missing name")))?
                        .to_owned();
                    let totals_row_function = match attr_value(col_node, "totalsRowFunction") {
                        Some(v) => TotalsRowFunction::from_xml(v)?,
                        None => TotalsRowFunction::None,
                    };
                    let totals_row_label =
                        attr_value(col_node, "totalsRowLabel").map(str::to_owned);
                    let mut totals_row_formula = None;
                    let mut calculated_column_formula = None;
                    for inner in col_node.children().filter(Node::is_element) {
                        if inner.tag_name().namespace() != Some(MAIN_NS) {
                            return Err(Error::Unsupported(format!(
                                "{part}: unsupported table formula namespace"
                            )));
                        }
                        let slot = match inner.tag_name().name() {
                            "totalsRowFormula" => &mut totals_row_formula,
                            "calculatedColumnFormula" => &mut calculated_column_formula,
                            other => {
                                return Err(Error::Unsupported(format!(
                                    "{part}: unsupported tableColumn child <{other}>"
                                )));
                            }
                        };
                        if slot.is_some() {
                            return Err(Error::Invalid(format!(
                                "{part}: duplicate <{}>",
                                inner.tag_name().name()
                            )));
                        }
                        match attr_value(inner, "array").map(str::trim) {
                            None | Some("0" | "false") => {}
                            Some("1" | "true") => {
                                return Err(Error::Unsupported(format!(
                                    "{part}: array table formulas are not supported"
                                )));
                            }
                            Some(_) => {
                                return Err(Error::Invalid(format!(
                                    "{part}: invalid table formula array flag"
                                )));
                            }
                        }
                        *slot = Some(leaf_text(inner, part)?);
                    }
                    columns.push(TableColumn {
                        id: col_id,
                        name: col_name,
                        totals_row_function,
                        totals_row_label,
                        totals_row_formula,
                        calculated_column_formula,
                    });
                }
                if columns.is_empty() {
                    return Err(Error::Invalid(format!("{part}: empty <tableColumns>")));
                }
                validate_table_count(child, columns.len(), part)?;
            }
            "tableStyleInfo" => {
                if table_style_info_xml.is_some() {
                    return Err(Error::Invalid(format!(
                        "{part}: duplicate <tableStyleInfo>"
                    )));
                }
                let raw_style = &xml[child.range()];
                if raw_style.len() > MAX_TABLE_EXTRA_XML_BYTES {
                    return Err(Error::LimitExceeded(format!(
                        "{part}: tableStyleInfo exceeds {MAX_TABLE_EXTRA_XML_BYTES} bytes"
                    )));
                }
                table_style_info_xml = Some(raw_style.to_owned());
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{part}: unsupported table child <{other}>"
                )));
            }
        }
    }

    let table = TableDef {
        id,
        name,
        display_name,
        sheet_index,
        start,
        end,
        header_row_count,
        totals_row_count,
        auto_filter_ref,
        auto_filter_inner_xml,
        table_style_info_xml,
        root_namespaces,
        columns,
        part: part.to_owned(),
        rel_id: rel_id.to_owned(),
    };
    table.validate()?;
    Ok(table)
}

/// Serialize one structured table definition to canonical OOXML.
pub(crate) fn serialize_table_xml(table: &TableDef) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    out.push_str(&format!("<table xmlns=\"{MAIN_NS}\""));
    for (name, uri) in &table.root_namespaces {
        out.push(' ');
        out.push_str(name);
        out.push_str("=\"");
        out.push_str(&escape_attr(uri));
        out.push('"');
    }
    out.push_str(&format!(
        " id=\"{}\" name=\"{}\" displayName=\"{}\" ref=\"{}\" headerRowCount=\"{}\" totalsRowCount=\"{}\">",
        table.id,
        escape_attr(&table.name),
        escape_attr(&table.display_name),
        escape_attr(&table.ref_string()),
        table.header_row_count,
        table.totals_row_count
    ));
    if let Some((af_start, af_end)) = table.auto_filter_ref {
        if let Some(inner) = &table.auto_filter_inner_xml {
            out.push_str(&format!(
                "<autoFilter ref=\"{}\">{inner}</autoFilter>",
                escape_attr(&format_range(af_start, af_end))
            ));
        } else {
            out.push_str(&format!(
                "<autoFilter ref=\"{}\"/>",
                escape_attr(&format_range(af_start, af_end))
            ));
        }
    }
    out.push_str(&format!("<tableColumns count=\"{}\">", table.columns.len()));
    for column in &table.columns {
        out.push_str(&format!(
            "<tableColumn id=\"{}\" name=\"{}\"",
            column.id,
            escape_attr(&column.name)
        ));
        if let Some(label) = &column.totals_row_label {
            out.push_str(&format!(" totalsRowLabel=\"{}\"", escape_attr(label)));
        }
        if column.totals_row_function != TotalsRowFunction::None {
            out.push_str(&format!(
                " totalsRowFunction=\"{}\"",
                column.totals_row_function.as_xml()
            ));
        }
        if column.calculated_column_formula.is_none() && column.totals_row_formula.is_none() {
            out.push_str("/>");
        } else {
            out.push('>');
            if let Some(formula) = &column.calculated_column_formula {
                out.push_str("<calculatedColumnFormula>");
                out.push_str(&escape_text(formula));
                out.push_str("</calculatedColumnFormula>");
            }
            if let Some(formula) = &column.totals_row_formula {
                out.push_str("<totalsRowFormula>");
                out.push_str(&escape_text(formula));
                out.push_str("</totalsRowFormula>");
            }
            out.push_str("</tableColumn>");
        }
    }
    out.push_str("</tableColumns>");
    if let Some(style_info) = &table.table_style_info_xml {
        out.push_str(style_info);
    }
    out.push_str("</table>");
    out
}

/// Update tables on `sheet_index` for a structural grid edit.
/// Returns the names of every table that moved, resized or was deleted so the
/// caller can mark dependent formulas dirty.
pub(crate) fn apply_grid_edit_to_tables(
    tables: &mut Vec<TableDef>,
    sheet_index: usize,
    edit: GridEdit,
) -> Result<Vec<String>> {
    let mut dirty_names = Vec::new();
    let mut keep = Vec::with_capacity(tables.len());
    for mut table in tables.clone() {
        if table.sheet_index != sheet_index {
            keep.push(table);
            continue;
        }
        let mut modified = false;
        let mut removed = false;
        match edit {
            GridEdit::InsertRows { at, count } => {
                if at <= table.start.row() {
                    let new_start = table
                        .start
                        .row()
                        .checked_add(count)
                        .filter(|r| *r <= CellAddr::MAX_ROW)
                        .ok_or_else(|| {
                            Error::Conflict(format!(
                                "inserting {count} rows would push table {:?} past grid limit",
                                table.name
                            ))
                        })?;
                    let new_end = table
                        .end
                        .row()
                        .checked_add(count)
                        .filter(|r| *r <= CellAddr::MAX_ROW)
                        .ok_or_else(|| {
                            Error::Conflict(format!(
                                "inserting {count} rows would push table {:?} past grid limit",
                                table.name
                            ))
                        })?;
                    table.start = CellAddr::new(new_start, table.start.column())?;
                    table.end = CellAddr::new(new_end, table.end.column())?;
                    if let Some((af_s, af_e)) = table.auto_filter_ref {
                        let (ns, ne) = shift_range_for_insert(
                            af_s.row(),
                            af_e.row(),
                            at,
                            count,
                            CellAddr::MAX_ROW,
                            "rows",
                        )?;
                        table.auto_filter_ref = Some((
                            CellAddr::new(ns, af_s.column())?,
                            CellAddr::new(ne, af_e.column())?,
                        ));
                    }
                    modified = true;
                } else {
                    let expand_end = if table.totals_row_count > 0 {
                        table.end.row()
                    } else {
                        table.end.row().saturating_add(1)
                    };
                    if at <= expand_end {
                        let new_end = table
                            .end
                            .row()
                            .checked_add(count)
                            .filter(|r| *r <= CellAddr::MAX_ROW)
                            .ok_or_else(|| {
                                Error::Conflict(format!(
                                    "expanding table {:?} by {count} rows would exceed grid limit",
                                    table.name
                                ))
                            })?;
                        table.end = CellAddr::new(new_end, table.end.column())?;
                        if let Some((af_s, af_e)) = table.auto_filter_ref {
                            let new_af_end = af_e
                                .row()
                                .checked_add(count)
                                .filter(|r| *r <= new_end)
                                .unwrap_or(new_end.saturating_sub(table.totals_row_count));
                            table.auto_filter_ref =
                                Some((af_s, CellAddr::new(new_af_end, af_e.column())?));
                        }
                        modified = true;
                    }
                }
            }
            GridEdit::DeleteRows { at, count } => {
                let del_end = edit.end();
                if del_end < table.start.row() {
                    let new_start = table.start.row() - count;
                    let new_end = table.end.row() - count;
                    table.start = CellAddr::new(new_start, table.start.column())?;
                    table.end = CellAddr::new(new_end, table.end.column())?;
                    if let Some((af_s, af_e)) = table.auto_filter_ref {
                        if let Some((ns, ne)) =
                            shift_range_for_delete(af_s.row(), af_e.row(), at, count)
                        {
                            table.auto_filter_ref = Some((
                                CellAddr::new(ns, af_s.column())?,
                                CellAddr::new(ne, af_e.column())?,
                            ));
                        }
                    }
                    modified = true;
                } else if at <= table.end.row() {
                    if at <= table.start.row() && del_end >= table.end.row() {
                        removed = true;
                        modified = true;
                    } else if table.header_row_count > 0 && at <= table.start.row() {
                        return Err(Error::Conflict(format!(
                            "cannot delete header row of table {:?}; delete the entire table instead",
                            table.name
                        )));
                    } else {
                        let totals_deleted =
                            table.totals_row_count > 0 && del_end >= table.end.row();
                        let (ns, ne) =
                            shift_range_for_delete(table.start.row(), table.end.row(), at, count)
                                .ok_or_else(|| {
                                Error::Conflict(format!(
                                    "deleting rows leaves table {:?} empty",
                                    table.name
                                ))
                            })?;
                        if totals_deleted {
                            table.totals_row_count = 0;
                        }
                        table.start = CellAddr::new(ns, table.start.column())?;
                        table.end = CellAddr::new(ne, table.end.column())?;
                        if let Some((af_s, af_e)) = table.auto_filter_ref {
                            table.auto_filter_ref =
                                shift_range_for_delete(af_s.row(), af_e.row(), at, count).and_then(
                                    |(s, e)| {
                                        let clamped_e = e.min(ne);
                                        if s <= clamped_e {
                                            Some((
                                                CellAddr::new(s, af_s.column()).ok()?,
                                                CellAddr::new(clamped_e, af_e.column()).ok()?,
                                            ))
                                        } else {
                                            None
                                        }
                                    },
                                );
                        }
                        modified = true;
                    }
                }
            }
            GridEdit::InsertColumns { at, count } => {
                if at <= table.start.column() {
                    let (ns, ne) = shift_range_for_insert(
                        table.start.column(),
                        table.end.column(),
                        at,
                        count,
                        CellAddr::MAX_COLUMN,
                        "columns",
                    )?;
                    table.start = CellAddr::new(table.start.row(), ns)?;
                    table.end = CellAddr::new(table.end.row(), ne)?;
                    if let Some((af_s, af_e)) = table.auto_filter_ref {
                        let (s, e) = shift_range_for_insert(
                            af_s.column(),
                            af_e.column(),
                            at,
                            count,
                            CellAddr::MAX_COLUMN,
                            "columns",
                        )?;
                        table.auto_filter_ref =
                            Some((CellAddr::new(af_s.row(), s)?, CellAddr::new(af_e.row(), e)?));
                    }
                    modified = true;
                } else if at <= table.end.column() {
                    let new_end = table
                        .end
                        .column()
                        .checked_add(count)
                        .filter(|c| *c <= CellAddr::MAX_COLUMN)
                        .ok_or_else(|| {
                            Error::Conflict(format!(
                                "expanding table {:?} by {count} columns would exceed grid limit",
                                table.name
                            ))
                        })?;
                    let insert_idx = (at - table.start.column()) as usize;
                    let mut used_ids: BTreeSet<u32> = table.columns.iter().map(|c| c.id).collect();
                    let mut existing_names: BTreeSet<String> = table
                        .columns
                        .iter()
                        .map(|c| c.name.trim().to_lowercase())
                        .collect();
                    let mut new_cols = Vec::with_capacity(count as usize);
                    for _ in 0..count {
                        let next_id = allocate_next_u32_id(&used_ids, "table column")?;
                        used_ids.insert(next_id);
                        let mut suffix = next_id;
                        let name = loop {
                            let candidate = format!("Column{suffix}");
                            if existing_names.insert(candidate.to_lowercase()) {
                                break candidate;
                            }
                            suffix = suffix.checked_add(1).ok_or_else(|| {
                                Error::Conflict("table column name space exhausted".to_owned())
                            })?;
                        };
                        new_cols.push(TableColumn::new(next_id, name));
                    }
                    table.columns.splice(insert_idx..insert_idx, new_cols);
                    table.end = CellAddr::new(table.end.row(), new_end)?;
                    if let Some((af_s, af_e)) = table.auto_filter_ref {
                        let (s, e) = shift_range_for_insert(
                            af_s.column(),
                            af_e.column(),
                            at,
                            count,
                            CellAddr::MAX_COLUMN,
                            "columns",
                        )?;
                        if at <= af_e.column() && at > af_s.column() {
                            let rel_insert = at - af_s.column();
                            if let Some(inner) = &table.auto_filter_inner_xml {
                                table.auto_filter_inner_xml = shift_filter_column_ids_for_insert(
                                    inner,
                                    &table.root_namespaces,
                                    rel_insert,
                                    count,
                                )?;
                            }
                        }
                        table.auto_filter_ref = Some((
                            CellAddr::new(af_s.row(), s.min(new_end))?,
                            CellAddr::new(af_e.row(), e.min(new_end))?,
                        ));
                    }
                    modified = true;
                }
            }
            GridEdit::DeleteColumns { at, count } => {
                let del_end = edit.end();
                if del_end < table.start.column() {
                    let (ns, ne) =
                        shift_range_for_delete(table.start.column(), table.end.column(), at, count)
                            .ok_or_else(|| {
                                Error::Conflict("table column shift failed".to_owned())
                            })?;
                    table.start = CellAddr::new(table.start.row(), ns)?;
                    table.end = CellAddr::new(table.end.row(), ne)?;
                    if let Some((af_s, af_e)) = table.auto_filter_ref {
                        if let Some((s, e)) =
                            shift_range_for_delete(af_s.column(), af_e.column(), at, count)
                        {
                            table.auto_filter_ref = Some((
                                CellAddr::new(af_s.row(), s)?,
                                CellAddr::new(af_e.row(), e)?,
                            ));
                        }
                    }
                    modified = true;
                } else if at <= table.end.column() {
                    if at <= table.start.column() && del_end >= table.end.column() {
                        removed = true;
                        modified = true;
                    } else {
                        let base_col = table.start.column();
                        let mut kept_cols = Vec::with_capacity(table.columns.len());
                        for (idx, col) in table.columns.into_iter().enumerate() {
                            let ws_col = base_col + idx as u32;
                            if ws_col < at || ws_col > del_end {
                                kept_cols.push(col);
                            }
                        }
                        table.columns = kept_cols;
                        let (ns, ne) = shift_range_for_delete(
                            table.start.column(),
                            table.end.column(),
                            at,
                            count,
                        )
                        .ok_or_else(|| Error::Conflict("table deleted".to_owned()))?;
                        table.start = CellAddr::new(table.start.row(), ns)?;
                        table.end = CellAddr::new(table.end.row(), ne)?;
                        if let Some((af_s, af_e)) = table.auto_filter_ref {
                            if del_end >= af_s.column() && at <= af_e.column() {
                                if let Some(inner) = &table.auto_filter_inner_xml {
                                    let overlap_start = at.max(af_s.column());
                                    let overlap_end = del_end.min(af_e.column());
                                    let rel_start = overlap_start - af_s.column();
                                    let rel_end = overlap_end - af_s.column();
                                    let deleted_in_af = overlap_end - overlap_start + 1;
                                    table.auto_filter_inner_xml =
                                        shift_filter_column_ids_for_delete(
                                            inner,
                                            &table.root_namespaces,
                                            rel_start,
                                            rel_end,
                                            deleted_in_af,
                                        )?;
                                }
                            }
                            table.auto_filter_ref =
                                shift_range_for_delete(af_s.column(), af_e.column(), at, count)
                                    .and_then(|(s, e)| {
                                        Some((
                                            CellAddr::new(af_s.row(), s.max(ns)).ok()?,
                                            CellAddr::new(af_e.row(), e.min(ne)).ok()?,
                                        ))
                                    });
                        }
                        modified = true;
                    }
                }
            }
        }
        if modified {
            dirty_names.push(table.name.to_lowercase());
        }
        if !removed {
            keep.push(table);
        }
    }
    // Ensure expansion/shift did not cause two tables to overlap before committing.
    for (idx, table) in keep.iter().enumerate() {
        for other in &keep[..idx] {
            if table.overlaps(other) {
                return Err(Error::Conflict(format!(
                    "grid edit would make table {:?} overlap table {:?}",
                    table.name, other.name
                )));
            }
        }
    }
    *tables = keep;
    Ok(dirty_names)
}

pub(crate) fn wrap_auto_filter_inner(
    inner: &str,
    root_namespaces: &[(String, String)],
) -> (String, usize) {
    let mut open = format!("<root xmlns=\"{MAIN_NS}\"");
    for (name, uri) in root_namespaces {
        open.push(' ');
        open.push_str(name);
        open.push_str("=\"");
        open.push_str(&escape_attr(uri));
        open.push('"');
    }
    open.push('>');
    let prefix_len = open.len();
    open.push_str(inner);
    open.push_str("</root>");
    (open, prefix_len)
}

/// Shift 0-based `filterColumn/@colId` attributes inside preserved `<autoFilter>`
/// children when columns are inserted inside the table.
fn shift_filter_column_ids_for_insert(
    inner: &str,
    root_namespaces: &[(String, String)],
    rel_at: u32,
    count: u32,
) -> Result<Option<String>> {
    let (wrapped, prefix_len) = wrap_auto_filter_inner(inner, root_namespaces);
    let doc = parse_xml(&wrapped, "autoFilter children")?;
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for child in doc.root_element().children().filter(Node::is_element) {
        if !child.has_tag_name((MAIN_NS, "filterColumn")) {
            continue;
        }
        if let Some(raw_id) = attr_value(child, "colId") {
            let col_id = raw_id.trim().parse::<u32>().map_err(|_| {
                Error::Invalid(format!(
                    "autoFilter filterColumn has invalid colId {raw_id:?}"
                ))
            })?;
            if col_id >= rel_at {
                let new_id = col_id
                    .checked_add(count)
                    .ok_or_else(|| Error::Conflict("filterColumn colId overflow".to_owned()))?;
                let raw_elem = &wrapped[child.range()];
                let updated = crate::xml::set_attr(raw_elem, "colId", &new_id.to_string());
                let start = child.range().start.saturating_sub(prefix_len);
                let end = child.range().end.saturating_sub(prefix_len);
                edits.push((start, end, updated));
            }
        }
    }
    let mut out = inner.to_owned();
    for (start, end, replacement) in edits.into_iter().rev() {
        out.replace_range(start..end, &replacement);
    }
    // A wider colId can push an otherwise admissible filter past the
    // round-trip cap. Reject the edit before publishing such a table.
    if out.len() > MAX_TABLE_EXTRA_XML_BYTES {
        return Err(Error::LimitExceeded(format!(
            "autoFilter children exceed {MAX_TABLE_EXTRA_XML_BYTES} bytes"
        )));
    }
    Ok((!out.is_empty()).then_some(out))
}

/// Drop or decrement 0-based `filterColumn/@colId` attributes when columns are
/// deleted inside the table.
fn shift_filter_column_ids_for_delete(
    inner: &str,
    root_namespaces: &[(String, String)],
    rel_start: u32,
    rel_end: u32,
    count: u32,
) -> Result<Option<String>> {
    let (wrapped, prefix_len) = wrap_auto_filter_inner(inner, root_namespaces);
    let doc = parse_xml(&wrapped, "autoFilter children")?;
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for child in doc.root_element().children().filter(Node::is_element) {
        if !child.has_tag_name((MAIN_NS, "filterColumn")) {
            continue;
        }
        if let Some(raw_id) = attr_value(child, "colId") {
            let col_id = raw_id.trim().parse::<u32>().map_err(|_| {
                Error::Invalid(format!(
                    "autoFilter filterColumn has invalid colId {raw_id:?}"
                ))
            })?;
            let start = child.range().start.saturating_sub(prefix_len);
            let end = child.range().end.saturating_sub(prefix_len);
            if col_id >= rel_start && col_id <= rel_end {
                edits.push((start, end, String::new()));
            } else if col_id > rel_end {
                let new_id = col_id.saturating_sub(count);
                let raw_elem = &wrapped[child.range()];
                let updated = crate::xml::set_attr(raw_elem, "colId", &new_id.to_string());
                edits.push((start, end, updated));
            }
        }
    }
    let mut out = inner.to_owned();
    for (start, end, replacement) in edits.into_iter().rev() {
        out.replace_range(start..end, &replacement);
    }
    Ok((!out.trim().is_empty()).then_some(out))
}

/// Shift owning sheet indices when a worksheet is inserted at `inserted_at`.
pub(crate) fn shift_table_sheet_indices(tables: &mut [TableDef], inserted_at: usize) {
    for table in tables {
        if table.sheet_index >= inserted_at {
            table.sheet_index += 1;
        }
    }
}

/// Remap owning sheet indices after `move_sheet(from, to)`.
pub(crate) fn remap_table_sheet_indices_for_move(tables: &mut [TableDef], from: usize, to: usize) {
    if from == to {
        return;
    }
    for table in tables {
        let s = table.sheet_index;
        table.sheet_index = if s == from {
            to
        } else if from < s && s <= to {
            s - 1
        } else if to <= s && s < from {
            s + 1
        } else {
            s
        };
    }
}

/// Remove tables owned by `deleted_sheet` and shift higher sheet indices down.
/// Returns lowercased names of removed tables.
pub(crate) fn remove_tables_for_sheet(
    tables: &mut Vec<TableDef>,
    deleted_sheet: usize,
) -> Vec<String> {
    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(tables.len());
    for mut table in std::mem::take(tables) {
        if table.sheet_index == deleted_sheet {
            removed.push(table.name.to_lowercase());
        } else {
            if table.sheet_index > deleted_sheet {
                table.sheet_index -= 1;
            }
            kept.push(table);
        }
    }
    *tables = kept;
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a1(text: &str) -> CellAddr {
        CellAddr::from_a1(text).expect("addr")
    }

    fn sample_table() -> TableDef {
        TableDef {
            id: 1,
            name: "Sales".to_owned(),
            display_name: "Sales".to_owned(),
            sheet_index: 0,
            start: a1("A1"),
            end: a1("C4"),
            header_row_count: 1,
            totals_row_count: 1,
            auto_filter_ref: Some((a1("A1"), a1("C3"))),
            auto_filter_inner_xml: None,
            table_style_info_xml: None,
            root_namespaces: Vec::new(),
            columns: vec![
                TableColumn::new(1, "Item"),
                TableColumn::new(2, "Qty"),
                TableColumn {
                    id: 3,
                    name: "Amount".to_owned(),
                    totals_row_function: TotalsRowFunction::Sum,
                    totals_row_label: None,
                    totals_row_formula: Some("SUM(Sales[Amount])".to_owned()),
                    calculated_column_formula: Some("[@Qty]*10".to_owned()),
                },
            ],
            part: "xl/tables/table1.xml".to_owned(),
            rel_id: "rId1".to_owned(),
        }
    }

    #[test]
    fn table_xml_round_trips_and_validates() {
        let table = sample_table();
        let xml = serialize_table_xml(&table);
        let parsed = parse_table_xml(&xml, &table.part, 0, &table.rel_id).expect("parse");
        assert_eq!(parsed, table);
        assert_eq!(parsed.data_row_count(), 2);
        assert_eq!(parsed.header_row(), Some(1));
        assert_eq!(parsed.totals_row(), Some(4));
        assert_eq!(parsed.data_start_row(), Some(2));
        assert_eq!(parsed.data_end_row(), Some(3));
        assert_eq!(parsed.auto_filter_string().as_deref(), Some("A1:C3"));
    }

    #[test]
    fn auto_filter_local_namespaces_survive_round_trip_and_column_edits() -> Result<()> {
        let table = sample_table();
        let xml = serialize_table_xml(&table)
            .replace("<table xmlns=", r#"<table xmlns:f="urn:table" xmlns="#)
            .replace(
                r#"<autoFilter ref="A1:C3"/>"#,
                &format!(
                    r#"<autoFilter ref="A1:C3" xmlns:f="{MAIN_NS}" xmlns:v="{MAIN_NS}">
                        <f:filterColumn colId="1">
                            <v:filters><v:filter val="x"/></v:filters>
                        </f:filterColumn>
                        <v:filterColumn colId="2" xmlns:f="urn:child"/>
                    </autoFilter>"#
                ),
            );
        let mut tables = vec![parse_table_xml(&xml, &table.part, 0, &table.rel_id)?];
        for (edit, ids) in [
            (None, ["1", "2"]),
            (
                Some(GridEdit::InsertColumns { at: 2, count: 1 }),
                ["2", "3"],
            ),
            (
                Some(GridEdit::DeleteColumns { at: 2, count: 1 }),
                ["1", "2"],
            ),
        ] {
            if let Some(edit) = edit {
                apply_grid_edit_to_tables(&mut tables, 0, edit)?;
            }
            let saved = serialize_table_xml(&tables[0]);
            let reopened = parse_table_xml(&saved, &table.part, 0, &table.rel_id)?;
            assert_eq!(reopened, tables[0]);
            let doc = parse_xml(&saved, &table.part)?;
            assert_eq!(
                doc.root_element().lookup_namespace_uri(Some("f")),
                Some("urn:table")
            );
            let columns: Vec<_> = doc
                .descendants()
                .filter(|node| node.has_tag_name((MAIN_NS, "filterColumn")))
                .collect();
            assert_eq!(columns.len(), 2);
            assert_eq!(columns[0].attribute("colId"), Some(ids[0]));
            assert_eq!(columns[1].attribute("colId"), Some(ids[1]));
            assert_eq!(
                columns[1].lookup_namespace_uri(Some("f")),
                Some("urn:child")
            );
            assert!(columns[0].descendants().any(|node| {
                node.has_tag_name((MAIN_NS, "filter")) && node.attribute("val") == Some("x")
            }));
        }
        Ok(())
    }

    #[test]
    fn prefixed_filter_preserves_default_and_extension_scopes() -> Result<()> {
        let table = sample_table();
        for default in ["", "urn:vendor"] {
            let xml = serialize_table_xml(&table).replace(
                r#"<autoFilter ref="A1:C3"/>"#,
                &format!(
                    r#"<s:autoFilter xmlns:s="{MAIN_NS}" xmlns="{default}" xmlns:m="urn:ext&amp;v1" ref="A1:C3">
                        <s:filterColumn colId="1"><s:extLst><s:ext uri="x"><metadata m:id="42"/></s:ext></s:extLst></s:filterColumn>
                        <s:filterColumn colId="2" xmlns="urn:child"/>
                    </s:autoFilter>"#
                ),
            );
            let parsed = parse_table_xml(&xml, &table.part, 0, &table.rel_id)?;
            let saved = serialize_table_xml(&parsed);
            let doc = parse_xml(&saved, &table.part)?;
            let metadata = doc
                .descendants()
                .find(|n| n.tag_name().name() == "metadata")
                .expect("extension metadata");
            assert_eq!(metadata.tag_name().namespace().unwrap_or(""), default);
            assert_eq!(metadata.attribute(("urn:ext&v1", "id")), Some("42"));
            let sibling = doc
                .descendants()
                .find(|n| n.attribute("colId") == Some("2"))
                .expect("second filter");
            assert_eq!(sibling.lookup_namespace_uri(None), Some("urn:child"));
            assert_eq!(doc.root_element().lookup_namespace_uri(None), Some(MAIN_NS));
            assert_eq!(
                parse_table_xml(&saved, &table.part, 0, &table.rel_id)?,
                parsed
            );
        }
        Ok(())
    }

    #[test]
    fn auto_filter_namespace_declarations_count_toward_preserved_bytes() {
        let table = sample_table();
        let child = r#"<f:filterColumn colId="0"></f:filterColumn>"#;
        let padding = " ".repeat(MAX_TABLE_EXTRA_XML_BYTES - child.len());
        let padded = child.replace("><", &format!(">{padding}<"));
        let xml = serialize_table_xml(&table).replace(
            r#"<autoFilter ref="A1:C3"/>"#,
            &format!(r#"<autoFilter ref="A1:C3" xmlns:f="{MAIN_NS}">{padded}</autoFilter>"#),
        );
        assert!(matches!(
            parse_table_xml(&xml, &table.part, 0, &table.rel_id),
            Err(Error::LimitExceeded(_))
        ));
    }

    #[test]
    fn filter_column_id_growth_cannot_exceed_the_reopen_limit() -> Result<()> {
        let mut tables = vec![sample_table()];
        apply_grid_edit_to_tables(&mut tables, 0, GridEdit::InsertColumns { at: 2, count: 7 })?;
        let table = &tables[0];
        let tag = format!(r#"<f:filterColumn colId="9" xmlns:f="{MAIN_NS}"></f:filterColumn>"#);
        let padded = tag.replace(
            "><",
            &format!(">{}<", " ".repeat(MAX_TABLE_EXTRA_XML_BYTES - tag.len())),
        );
        let xml = serialize_table_xml(table).replace(
            r#"<autoFilter ref="A1:J3"/>"#,
            &format!(r#"<autoFilter ref="A1:J3">{padded}</autoFilter>"#),
        );
        let before = parse_table_xml(&xml, &table.part, 0, &table.rel_id)?;
        assert_eq!(
            before.auto_filter_inner_xml.as_ref().map(String::len),
            Some(MAX_TABLE_EXTRA_XML_BYTES)
        );
        let mut edited = vec![before.clone()];
        assert!(matches!(
            apply_grid_edit_to_tables(&mut edited, 0, GridEdit::InsertColumns { at: 2, count: 1 }),
            Err(Error::LimitExceeded(_))
        ));
        assert_eq!(edited, [before]);
        Ok(())
    }

    #[test]
    fn structured_reference_parsing_and_resolution() {
        let tables = vec![sample_table()];
        let cases = [
            ("Sales[Amount]", (0, a1("C2"), a1("C3"))),
            ("Sales[[#Headers],[Amount]]", (0, a1("C1"), a1("C1"))),
            ("Sales[[#Data],[Amount]]", (0, a1("C2"), a1("C3"))),
            ("Sales[[#Totals],[Amount]]", (0, a1("C4"), a1("C4"))),
            ("Sales[[#All],[Qty]:[Amount]]", (0, a1("B1"), a1("C4"))),
            ("Sales[#All]", (0, a1("A1"), a1("C4"))),
            ("Sales[#Headers]", (0, a1("A1"), a1("C1"))),
            ("Sales[#Totals]", (0, a1("A4"), a1("C4"))),
            ("Sales[#Data]", (0, a1("A2"), a1("C3"))),
        ];
        for (text, expected) in cases {
            let bracket = text.find('[').expect("bracket");
            let (sref, end) =
                parse_qualified_structured_ref(text, &text[..bracket], bracket).expect(text);
            assert_eq!(end, text.len());
            assert_eq!(
                resolve_structured_ref(&sref, &tables, 0, Some(a1("C2"))),
                Ok(expected),
                "{text}"
            );
        }

        let (this_row, end) = parse_unqualified_structured_ref_at("[@Qty]", 0).expect("this row");
        assert_eq!(end, 6);
        assert_eq!(
            resolve_structured_ref(&this_row, &tables, 0, Some(a1("C2"))),
            Ok((0, a1("B2"), a1("B2")))
        );
        assert_eq!(
            resolve_structured_ref(&this_row, &tables, 0, Some(a1("C4"))),
            Err("#REF!") // row 4 is totals row (not in table? no, contains=true, data_end=3 -> #VALUE!)
                .or(Err("#VALUE!"))
        );
        assert_eq!(
            resolve_structured_ref(&this_row, &tables, 0, Some(a1("C4"))),
            Err("#VALUE!")
        );
        assert!(parse_unqualified_structured_ref_at("[Book.xlsx]S1!A1", 0).is_err());
        assert!(parse_qualified_structured_ref("Table1[A]!B1", "Table1", 6).is_err());
    }

    #[test]
    fn grid_edits_expand_shrink_and_guard_header_deletion() {
        let mut tables = vec![sample_table()];
        let dirty =
            apply_grid_edit_to_tables(&mut tables, 0, GridEdit::InsertRows { at: 4, count: 2 })
                .expect("insert before totals expands");
        assert_eq!(dirty, vec!["sales"]);
        assert_eq!(tables[0].ref_string(), "A1:C6");
        assert_eq!(tables[0].auto_filter_string().as_deref(), Some("A1:C5"));
        assert_eq!(tables[0].totals_row(), Some(6));

        let err =
            apply_grid_edit_to_tables(&mut tables, 0, GridEdit::DeleteRows { at: 1, count: 1 })
                .expect_err("deleting header alone fails closed");
        assert!(matches!(err, Error::Conflict(_)));

        apply_grid_edit_to_tables(&mut tables, 0, GridEdit::DeleteRows { at: 2, count: 2 })
            .expect("shrink data rows");
        assert_eq!(tables[0].ref_string(), "A1:C4");
        assert_eq!(tables[0].auto_filter_string().as_deref(), Some("A1:C3"));

        apply_grid_edit_to_tables(&mut tables, 0, GridEdit::DeleteRows { at: 1, count: 4 })
            .expect("delete entire table");
        assert!(tables.is_empty());
    }

    #[test]
    fn structured_ref_escaping_ranges_and_error_branches() {
        assert_eq!(escape_column_name("A[B]#@'C]"), "A'[B']'#'@''C']");
        assert_eq!(unescape_item("A'[B']'#'@''C']"), "A[B]#@'C]");

        let mut table = sample_table();
        table.columns[0].name = "Item Name".to_owned();
        let tables = vec![table];

        for text in [
            "Sales[[Item Name]:[Qty]]",
            "Sales[[Qty]]",
            "Sales[@[Item Name]:[Qty]]",
            "Sales[@[Item Name]]",
            "Sales[@]",
        ] {
            let b = text.find('[').expect("b");
            let (sref, end) = parse_qualified_structured_ref(text, "Sales", b).expect(text);
            assert_eq!(end, text.len());
            assert!(resolve_structured_ref(&sref, &tables, 0, Some(a1("A2"))).is_ok());
        }

        // Unknown table, column, missing header/totals, out-of-row ThisRow.
        for bad in [
            "NoTbl[Qty]",
            "Sales[NoCol]",
            "Sales[[#Bad]]",
            "Sales[]",
            "Sales[#Bad]",
            "Sales[[#Headers]bad]",
            "Sales[[Item Name]bad]",
            "Sales[[#Data],[Qty]bad]",
            "Sales[[#Data],[Qty]:[Amount]bad]",
            "Sales[@[Qty]bad]",
            "Sales[@[Qty]:[Amount]bad]",
            "Sales[unterminated",
            "Sales[[[[[a]]]]]",
        ] {
            let b = bad.find('[').expect("b");
            match parse_qualified_structured_ref(bad, "Sales", b) {
                Err(_) => {}
                Ok((sref, _)) => {
                    let sref = if bad.starts_with("NoTbl") {
                        StructuredRef {
                            table_name: Some("NoTbl".to_owned()),
                            ..sref
                        }
                    } else {
                        sref
                    };
                    assert!(resolve_structured_ref(&sref, &tables, 0, Some(a1("A2"))).is_err());
                }
            }
        }
        let sref_unqual = parse_unqualified_structured_ref_at("[@Qty]", 0)
            .expect("ok")
            .0;
        assert_eq!(
            resolve_structured_ref(&sref_unqual, &tables, 1, Some(a1("A2"))),
            Err("#REF!")
        );
        assert_eq!(
            resolve_structured_ref(&sref_unqual, &tables, 0, None),
            Err("#VALUE!")
        );
    }

    #[test]
    fn table_grid_edits_cover_overflow_overlap_and_all_directions() {
        let mut t1 = sample_table();
        t1.auto_filter_ref = Some((a1("A1"), a1("C3")));
        let mut t2 = sample_table();
        t2.id = 2;
        t2.name = "Below".to_owned();
        t2.display_name = "Below".to_owned();
        t2.start = a1("A5");
        t2.end = a1("C8");
        t2.auto_filter_ref = None;
        let mut both = vec![t1, t2];

        // Inserting right before t1's totals row expands t1 and shifts t2 down cleanly.
        let dirty =
            apply_grid_edit_to_tables(&mut both, 0, GridEdit::InsertRows { at: 4, count: 1 })
                .expect("must expand t1 and shift t2");
        assert_eq!(dirty, vec!["sales", "below"]);
        assert_eq!(both[0].ref_string(), "A1:C5");
        assert_eq!(both[1].ref_string(), "A6:C9");

        // Insert rows beyond grid limit fails closed.
        let mut edge = vec![sample_table()];
        assert!(apply_grid_edit_to_tables(
            &mut edge,
            0,
            GridEdit::InsertRows {
                at: 1,
                count: CellAddr::MAX_ROW
            }
        )
        .is_err());
        assert!(apply_grid_edit_to_tables(
            &mut edge,
            0,
            GridEdit::InsertRows {
                at: 2,
                count: CellAddr::MAX_ROW
            }
        )
        .is_err());
        assert!(apply_grid_edit_to_tables(
            &mut edge,
            0,
            GridEdit::InsertColumns {
                at: 2,
                count: CellAddr::MAX_COLUMN
            }
        )
        .is_err());
    }
}
