//! C08 detail import and print-area PDF export (`#1029`).
//!
//! This module is a pure, deterministic companion to the C01 XLSX slice:
//!
//! - [`parse_csv`] is a strict RFC 4180 CSV/detail importer with UTF-8/UTF-16
//!   BOM handling, an explicit delimiter, bounded rows/columns/fields, clear
//!   row/column diagnostics, leading-zero preservation, explicit column typing
//!   and safe treatment of formula-injection prefixes. A leading `=` becomes a
//!   literal text cell unless formula import is explicitly enabled.
//! - [`export_workbook_pdf`] lays out an explicit print area, a saved sheet
//!   area or the used range with portrait/landscape orientation, paper size,
//!   margins, percent or fit-to-pages scaling, manual row/column page breaks,
//!   repeated header rows/columns, custom header/footer templates and page
//!   numbering. Hidden rows and columns preserved from XLSX input are skipped.
//!   Fresh dynamic arrays include their spill followers in result view.
//!   PivotTable values use explicit report number formats when available.
//! - The PDF writer is pure Rust with no new dependencies. It emits a
//!   `%PDF-1.4` document with an exact cross-reference table, standard-14
//!   Helvetica family text and embedded width metrics. Text that does not fit
//!   a cell is clipped in the PDF but still emitted in full and reported in
//!   structured [`OverflowDiagnostic`] entries, so cells are never silently
//!   dropped.
//!
//! # Font and encoding boundary
//!
//! The writer uses the standard PDF Helvetica fonts with WinAnsi (CP1252)
//! encoding. It has no TrueType/OpenType parser or font bytes, so it cannot
//! embed a CJK font. Any character outside WinAnsi (for example Chinese,
//! Japanese or Korean text) fails [`export_workbook_pdf`] with a structured
//! [`PrintPdfError::UnsupportedText`] naming the sheet, cell and code point;
//! it never emits a corrupt PDF and never silently replaces or removes the
//! character. Cells outside the print area or in hidden rows/columns do not
//! trigger this error because they are not printed.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::address::CellAddr;
pub(crate) use crate::date::parse_iso_date;
use crate::date::ExcelDate;
use crate::eval::{self, Expr, RefShape};
use crate::format::HorizontalAlignment;
use crate::formula_security_guard::is_suspicious_literal;
use crate::model::{Sheet, Workbook, MAX_FORMULA_CHARS};
use crate::pivot::PivotSnapshot;
use crate::receipt::{hex_lower, Sha256};
use crate::value::CellValue;
use crate::CellLocation;

/// Charset used to decode CSV bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceEncoding {
    /// UTF-8 without a byte-order mark.
    Utf8,
    /// UTF-8 with a stripped `EF BB BF` byte-order mark.
    Utf8Bom,
    /// UTF-16 little-endian with a stripped BOM.
    Utf16Le,
    /// UTF-16 big-endian with a stripped BOM.
    Utf16Be,
}

/// Classification of one CSV diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsvDiagnosticKind {
    /// Malformed CSV syntax other than the specific variants below.
    Syntax,
    /// A quoted field reached end of input without its closing quote.
    UnterminatedQuote,
    /// A quote appeared inside an unquoted field.
    QuoteInUnquotedField,
    /// Text followed a closing quote before a delimiter or record end.
    UnexpectedCharacter,
    /// Input bytes could not be decoded with the detected encoding.
    Encoding,
    /// A record has a different field count from the first record.
    RaggedRow,
    /// A record exceeded the configured column bound.
    ColumnLimit,
    /// The input exceeded the configured row bound.
    RowLimit,
    /// A field exceeded the configured character bound.
    FieldLimit,
    /// The input bytes exceeded the configured byte bound.
    InputTooLarge,
    /// A declared column type could not parse a field.
    TypeConversion,
    /// A field contained a character XML 1.0 cannot represent.
    InvalidCharacter,
}

/// Structured CSV error/diagnostic with 1-based row and column (0 means the
/// input as a whole).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvDiagnostic {
    /// 1-based physical row (record) number, or 0 for whole-input errors.
    pub row: usize,
    /// 1-based field number within the row, or 0 for whole-input errors.
    pub column: usize,
    /// Machine-readable diagnostic class.
    pub kind: CsvDiagnosticKind,
    /// Human-readable explanation.
    pub message: String,
}

impl fmt::Display for CsvDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.row == 0 && self.column == 0 {
            write!(f, "CSV input: {}", self.message)
        } else {
            write!(
                f,
                "CSV row {}, column {}: {}",
                self.row, self.column, self.message
            )
        }
    }
}

/// Error returned by the C08 import and PDF functions.
#[derive(Debug)]
pub enum PrintPdfError {
    /// Structured CSV syntax, limit or type diagnostic.
    Csv(CsvDiagnostic),
    /// Invalid option, range or workbook input.
    Invalid(String),
    /// Well-formed input outside this module's supported profile.
    Unsupported(String),
    /// The input contains a character the pure-crate PDF font cannot encode.
    UnsupportedText {
        /// Worksheet being printed.
        sheet: String,
        /// Cell containing the character; `None` for header/footer text.
        cell: Option<CellAddr>,
        /// The first unsupported character.
        character: char,
    },
    /// A configured row/column/page/cell bound was exceeded.
    LimitExceeded(String),
    /// A print layout configuration is internally inconsistent.
    Layout(String),
    /// The PDF object writer detected an internal inconsistency.
    Pdf(String),
    /// The destination already exists or conflicts with current state.
    Conflict(String),
    /// Filesystem failure while saving a PDF.
    Io(std::io::Error),
}

impl fmt::Display for PrintPdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Csv(diagnostic) => write!(f, "{diagnostic}"),
            Self::Invalid(message) => write!(f, "invalid print/import input: {message}"),
            Self::Unsupported(message) => {
                write!(
                    f,
                    "unsupported print/import content (keep the original): {message}"
                )
            }
            Self::UnsupportedText {
                sheet,
                cell,
                character,
            } => {
                let location = match cell {
                    Some(address) => format!("cell {address}"),
                    None => "header/footer text".to_owned(),
                };
                write!(
                    f,
                    "unsupported PDF text: character U+{:04X} ({character:?}) in sheet {sheet:?}, {location}: \
                     the pure-crate PDF writer uses standard Helvetica WinAnsi encoding and does not embed \
                     CJK or other non-WinAnsi fonts",
                    u32::from(*character)
                )
            }
            Self::LimitExceeded(message) => write!(f, "print/import limit exceeded: {message}"),
            Self::Layout(message) => write!(f, "print layout error: {message}"),
            Self::Pdf(message) => write!(f, "PDF writer error: {message}"),
            Self::Conflict(message) => write!(f, "PDF save conflict: {message}"),
            Self::Io(error) => write!(f, "PDF I/O error: {error}"),
        }
    }
}

impl std::error::Error for PrintPdfError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for PrintPdfError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<crate::error::Error> for PrintPdfError {
    fn from(error: crate::error::Error) -> Self {
        match error {
            crate::error::Error::Invalid(message) => Self::Invalid(message),
            crate::error::Error::Unsupported(message) => Self::Unsupported(message),
            crate::error::Error::LimitExceeded(message) => Self::LimitExceeded(message),
            crate::error::Error::Conflict(message) => Self::Conflict(message),
            crate::error::Error::Io(error) => Self::Io(error),
        }
    }
}

fn csv_diagnostic(
    row: usize,
    column: usize,
    kind: CsvDiagnosticKind,
    message: impl Into<String>,
) -> PrintPdfError {
    PrintPdfError::Csv(CsvDiagnostic {
        row,
        column,
        kind,
        message: message.into(),
    })
}

/// Explicit column type for CSV import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnType {
    /// Infer per cell (numbers, strict ISO dates, otherwise text).
    Auto,
    /// Always keep the field as literal text, including leading zeros.
    Text,
    /// Parse a finite decimal number; leading zeros are numeric here.
    Number,
    /// Parse an exact-safe integer (`|n| <= 2^53 - 1`).
    Integer,
    /// Parse `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS` / `T` datetime.
    Date,
    /// Parse ASCII `true`/`false` case-insensitively.
    Boolean,
}

/// Per-cell classification produced by CSV import.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CellKind {
    /// Empty field.
    Empty,
    /// Literal text.
    Text,
    /// Integer number.
    Integer,
    /// Non-integer decimal number or exponent form.
    Decimal,
    /// ISO date/datetime converted to an Excel 1900 serial.
    Date,
    /// Boolean literal.
    Boolean,
    /// Formula (only when formula import was explicitly enabled).
    Formula,
}

impl CellKind {
    fn into_column_kind(self) -> ColumnKind {
        match self {
            Self::Empty => ColumnKind::Empty,
            Self::Text => ColumnKind::Text,
            Self::Integer => ColumnKind::Integer,
            Self::Decimal => ColumnKind::Decimal,
            Self::Date => ColumnKind::Date,
            Self::Boolean => ColumnKind::Boolean,
            Self::Formula => ColumnKind::Formula,
        }
    }
}

/// Inferred summary type of a whole column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnKind {
    /// No non-empty cells.
    Empty,
    /// All non-empty cells are text.
    Text,
    /// All non-empty cells are integers.
    Integer,
    /// Numeric mix of integers and decimals.
    Decimal,
    /// All non-empty cells are dates.
    Date,
    /// All non-empty cells are booleans.
    Boolean,
    /// All non-empty cells are formulas.
    Formula,
    /// More than one non-numeric category is present.
    Mixed,
}

/// One imported CSV cell.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportedCell {
    /// Exact field text after CSV unquoting and line-ending normalization.
    pub raw: String,
    /// Literal value; `Empty` for formula cells.
    pub value: CellValue,
    /// Full formula including the leading `=` when formula import is enabled.
    pub formula: Option<String>,
    /// Cell classification.
    pub kind: CellKind,
}

/// One imported CSV data row.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportedRow {
    /// 1-based physical CSV row number (header row included in the count).
    pub source_row: usize,
    /// Cells in column order.
    pub cells: Vec<ImportedCell>,
}

/// Per-column preview for the import UI.
#[derive(Clone, Debug, PartialEq)]
pub struct ColumnPreview {
    /// Zero-based column index.
    pub index: usize,
    /// Header text (or generated `Column N` when there is no header row).
    pub header: String,
    /// Declared import type for this column.
    pub declared_type: ColumnType,
    /// Inferred summary type over data rows.
    pub inferred: ColumnKind,
    /// Number of non-empty data cells.
    pub non_empty: usize,
    /// Number of cells whose numeric-looking leading zeros were preserved as text.
    pub leading_zeros_preserved: usize,
    /// Number of cells kept as literal text despite a formula-like prefix.
    pub formula_text_cells: usize,
    /// Up to three raw sample values from data rows.
    pub samples: Vec<String>,
}

/// Kind of non-fatal import warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportWarningKind {
    /// A leading `=` was kept as literal text because formulas are disabled.
    FormulaInjectionDisabled,
    /// A formula-injection-like prefix (`+`, `-`, `@`, whitespace/tab tricks)
    /// was kept as literal text.
    FormulaInjectionRisk,
    /// A canonical integer was too large for exact spreadsheet precision and
    /// was preserved as text instead of being rounded.
    NumberKeptAsText,
}

/// Non-fatal import warning with physical row and 1-based column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportWarning {
    /// 1-based physical CSV row number.
    pub row: usize,
    /// 1-based column number.
    pub column: usize,
    /// Machine-readable warning class.
    pub kind: ImportWarningKind,
    /// Human-readable explanation.
    pub message: String,
}

/// Result of parsing and typing a CSV/detail input.
#[derive(Clone, Debug, PartialEq)]
pub struct CsvImport {
    /// Delimiter byte used to parse the input.
    pub delimiter: u8,
    /// Detected input encoding.
    pub encoding: SourceEncoding,
    /// Whether the first record was treated as a header row.
    pub has_header: bool,
    /// Header labels (generated `Column N` when `has_header` is false).
    pub headers: Vec<String>,
    /// Data rows.
    pub rows: Vec<ImportedRow>,
    /// Per-column preview.
    pub columns: Vec<ColumnPreview>,
    /// Non-fatal warnings in row-major order.
    pub warnings: Vec<ImportWarning>,
}

impl CsvImport {
    /// Number of data columns.
    pub fn column_count(&self) -> usize {
        self.columns.len()
    }

    /// Number of data rows (header excluded).
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Convert the import into a single-sheet workbook positioned at A1.
    ///
    /// Header cells (when present) are plain text on row 1; data starts on row
    /// 2 when a header exists and row 1 otherwise. Formula cells are stored
    /// through [`Workbook::set_formula`] only when formula import was enabled.
    pub fn to_workbook(&self, sheet_name: &str) -> Result<Workbook, PrintPdfError> {
        let mut workbook = Workbook::with_sheet_name(sheet_name)?;
        let header_rows = if self.has_header { 1u32 } else { 0u32 };
        if self.has_header {
            for (index, header) in self.headers.iter().enumerate() {
                if header.is_empty() {
                    continue;
                }
                let column = u32::try_from(index + 1)
                    .map_err(|_| PrintPdfError::LimitExceeded("column overflow".to_owned()))?;
                let address = CellAddr::new(1, column)?;
                workbook.set_cell_value(0, address, CellValue::Text(header.clone()))?;
            }
        }
        for (row_index, row) in self.rows.iter().enumerate() {
            let raw_row = u32::try_from(row_index + 1)
                .map_err(|_| PrintPdfError::LimitExceeded("row overflow".to_owned()))?;
            let row_number = raw_row
                .checked_add(header_rows)
                .ok_or_else(|| PrintPdfError::LimitExceeded("row overflow".to_owned()))?;
            if row_number > CellAddr::MAX_ROW {
                return Err(PrintPdfError::LimitExceeded(format!(
                    "row {row_number} is outside the Excel grid"
                )));
            }
            for (column_index, cell) in row.cells.iter().enumerate() {
                let column = u32::try_from(column_index + 1)
                    .map_err(|_| PrintPdfError::LimitExceeded("column overflow".to_owned()))?;
                if column > CellAddr::MAX_COLUMN {
                    return Err(PrintPdfError::LimitExceeded(format!(
                        "column {column} is outside the Excel grid"
                    )));
                }
                if cell.value.is_empty() && cell.formula.is_none() {
                    continue;
                }
                let address = CellAddr::new(row_number, column)?;
                if let Some(formula) = &cell.formula {
                    workbook.set_formula(0, address, formula)?;
                } else {
                    workbook.set_cell_value(0, address, cell.value.clone())?;
                }
            }
        }
        Ok(workbook)
    }
}

/// Options for [`parse_csv`].
#[derive(Clone, Debug, PartialEq)]
pub struct CsvOptions {
    /// Single-byte delimiter (for example `,`, `;` or tab).
    pub delimiter: u8,
    /// Treat the first record as header labels.
    pub has_header: bool,
    /// Allow records with differing field counts; missing fields become empty
    /// cells and extra fields create generated columns.
    pub allow_ragged: bool,
    /// Convert fields starting with `=` into formulas. When false (default)
    /// they stay literal text and a warning is recorded.
    pub allow_formulas: bool,
    /// Maximum number of data rows (header excluded).
    pub max_rows: usize,
    /// Maximum number of columns in any record.
    pub max_columns: usize,
    /// Maximum number of Unicode scalar values in one field.
    pub max_field_chars: usize,
    /// Maximum input size in bytes before decoding.
    pub max_input_bytes: usize,
    /// Explicit per-column types; columns beyond the list use
    /// [`ColumnType::Auto`].
    pub column_types: Vec<ColumnType>,
}

impl CsvOptions {
    /// Build options with an explicit delimiter and conservative defaults.
    pub fn new(delimiter: u8) -> Result<Self, PrintPdfError> {
        let options = Self {
            delimiter,
            has_header: true,
            allow_ragged: false,
            allow_formulas: false,
            max_rows: 10_000,
            max_columns: 1_000,
            max_field_chars: 32_767,
            max_input_bytes: 64 * 1024 * 1024,
            column_types: Vec::new(),
        };
        validate_csv_options(&options)?;
        Ok(options)
    }

    /// Comma-delimited options.
    pub fn comma() -> Self {
        Self::new(b',').unwrap_or_else(|_| Self::fallback(b','))
    }

    /// Semicolon-delimited options.
    pub fn semicolon() -> Self {
        Self::new(b';').unwrap_or_else(|_| Self::fallback(b';'))
    }

    /// Tab-delimited options.
    pub fn tab() -> Self {
        Self::new(b'\t').unwrap_or_else(|_| Self::fallback(b'\t'))
    }

    fn fallback(delimiter: u8) -> Self {
        Self {
            delimiter,
            has_header: true,
            allow_ragged: false,
            allow_formulas: false,
            max_rows: 10_000,
            max_columns: 1_000,
            max_field_chars: 32_767,
            max_input_bytes: 64 * 1024 * 1024,
            column_types: Vec::new(),
        }
    }

    /// Set whether the first record is a header row.
    pub fn with_header(mut self, has_header: bool) -> Self {
        self.has_header = has_header;
        self
    }

    /// Set whether ragged records are accepted.
    pub fn with_allow_ragged(mut self, allow_ragged: bool) -> Self {
        self.allow_ragged = allow_ragged;
        self
    }

    /// Set whether leading `=` fields import as formulas.
    pub fn with_allow_formulas(mut self, allow_formulas: bool) -> Self {
        self.allow_formulas = allow_formulas;
        self
    }

    /// Set explicit per-column types.
    pub fn with_column_types(mut self, column_types: Vec<ColumnType>) -> Self {
        self.column_types = column_types;
        self
    }
}

fn validate_csv_options(options: &CsvOptions) -> Result<(), PrintPdfError> {
    let delimiter = options.delimiter;
    let ascii_printable = (0x21..=0x7E).contains(&delimiter) && delimiter != b'"';
    let allowed_tab = delimiter == b'\t';
    if !ascii_printable && !allowed_tab {
        return Err(PrintPdfError::Invalid(format!(
            "CSV delimiter 0x{delimiter:02X} must be a visible ASCII byte (not a double quote) or tab"
        )));
    }
    if options.max_rows == 0 {
        return Err(PrintPdfError::Invalid(
            "max_rows must be at least 1".to_owned(),
        ));
    }
    if options.max_columns == 0 {
        return Err(PrintPdfError::Invalid(
            "max_columns must be at least 1".to_owned(),
        ));
    }
    if options.max_field_chars == 0 {
        return Err(PrintPdfError::Invalid(
            "max_field_chars must be at least 1".to_owned(),
        ));
    }
    if options.max_input_bytes == 0 {
        return Err(PrintPdfError::Invalid(
            "max_input_bytes must be at least 1".to_owned(),
        ));
    }
    Ok(())
}

fn line_column_from_prefix(text: &str) -> (usize, usize) {
    let (mut row, mut column) = (1, 1);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if matches!(c, '\r' | '\n') {
            if c == '\r' {
                chars.next_if_eq(&'\n');
            }
            row += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (row, column)
}

fn decode_input(
    bytes: &[u8],
    max_input_bytes: usize,
) -> Result<(String, SourceEncoding), PrintPdfError> {
    if bytes.len() > max_input_bytes {
        return Err(csv_diagnostic(
            0,
            0,
            CsvDiagnosticKind::InputTooLarge,
            format!(
                "input is {} bytes; limit is {max_input_bytes} bytes",
                bytes.len()
            ),
        ));
    }
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(csv_diagnostic(
            0,
            0,
            CsvDiagnosticKind::Encoding,
            "UTF-32 input is not supported; use UTF-8 or UTF-16 with a BOM",
        ));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let text = decode_utf8(rest)?;
        return Ok((text, SourceEncoding::Utf8Bom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let text = decode_utf16(rest, true)?;
        return Ok((text, SourceEncoding::Utf16Le));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let text = decode_utf16(rest, false)?;
        return Ok((text, SourceEncoding::Utf16Be));
    }
    let text = decode_utf8(bytes)?;
    Ok((text, SourceEncoding::Utf8))
}

fn decode_utf8(bytes: &[u8]) -> Result<String, PrintPdfError> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_owned()),
        Err(error) => {
            let valid = bytes
                .get(..error.valid_up_to())
                .and_then(|prefix| std::str::from_utf8(prefix).ok())
                .unwrap_or("");
            let (row, column) = line_column_from_prefix(valid);
            Err(csv_diagnostic(
                row,
                column,
                CsvDiagnosticKind::Encoding,
                format!(
                    "invalid UTF-8 at byte {}; provide UTF-8 or a UTF-16 BOM input",
                    error.valid_up_to()
                ),
            ))
        }
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Result<String, PrintPdfError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(csv_diagnostic(
            0,
            0,
            CsvDiagnosticKind::Encoding,
            format!(
                "UTF-16 input has an odd byte length ({}) after its BOM",
                bytes.len()
            ),
        ));
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let unit = if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        };
        units.push(unit);
    }
    let mut text = String::new();
    for decoded in char::decode_utf16(units) {
        match decoded {
            Ok(character) => text.push(character),
            Err(error) => {
                let (row, column) = line_column_from_prefix(&text);
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::Encoding,
                    format!(
                        "unpaired UTF-16 surrogate 0x{:04X}",
                        error.unpaired_surrogate()
                    ),
                ));
            }
        }
    }
    Ok(text)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Terminator {
    Delimiter,
    Newline,
    Eof,
}

fn validate_field_text(
    text: &str,
    row: usize,
    column: usize,
    options: &CsvOptions,
) -> Result<(), PrintPdfError> {
    if text.chars().count() > options.max_field_chars {
        return Err(csv_diagnostic(
            row,
            column,
            CsvDiagnosticKind::FieldLimit,
            format!(
                "field has {} characters; limit is {}",
                text.chars().count(),
                options.max_field_chars
            ),
        ));
    }
    for character in text.chars() {
        let code = u32::from(character);
        let xml_safe = matches!(character, '\t' | '\n' | '\r')
            || matches!(code, 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF);
        if !xml_safe {
            return Err(csv_diagnostic(
                row,
                column,
                CsvDiagnosticKind::InvalidCharacter,
                format!("field contains unsupported character U+{code:04X}"),
            ));
        }
    }
    Ok(())
}

fn parse_field(
    bytes: &[u8],
    index: &mut usize,
    options: &CsvOptions,
    row: usize,
    column: usize,
) -> Result<(String, Terminator), PrintPdfError> {
    let delimiter = options.delimiter;
    let mut out: Vec<u8> = Vec::new();
    let terminator;
    if *index >= bytes.len() {
        terminator = Terminator::Eof;
    } else if bytes[*index] == b'"' {
        *index += 1;
        loop {
            if *index >= bytes.len() {
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::UnterminatedQuote,
                    "quoted field is missing its closing quote",
                ));
            }
            let byte = bytes[*index];
            match byte {
                b'"' => {
                    if bytes.get(*index + 1).copied() == Some(b'"') {
                        out.push(b'"');
                        *index += 2;
                    } else {
                        *index += 1;
                        break;
                    }
                }
                b'\r' => {
                    *index += 1;
                    if bytes.get(*index).copied() == Some(b'\n') {
                        *index += 1;
                    }
                    out.push(b'\n');
                }
                b'\n' => {
                    out.push(b'\n');
                    *index += 1;
                }
                other => {
                    out.push(other);
                    *index += 1;
                }
            }
        }
        if *index >= bytes.len() {
            terminator = Terminator::Eof;
        } else {
            match bytes[*index] {
                byte if byte == delimiter => {
                    *index += 1;
                    terminator = Terminator::Delimiter;
                }
                b'\r' => {
                    *index += 1;
                    if bytes.get(*index).copied() == Some(b'\n') {
                        *index += 1;
                    }
                    terminator = Terminator::Newline;
                }
                b'\n' => {
                    *index += 1;
                    terminator = Terminator::Newline;
                }
                _ => {
                    let unexpected = std::str::from_utf8(&bytes[*index..])
                        .ok()
                        .and_then(|text| text.chars().next())
                        .unwrap_or(char::REPLACEMENT_CHARACTER);
                    return Err(csv_diagnostic(
                        row,
                        column,
                        CsvDiagnosticKind::UnexpectedCharacter,
                        format!("unexpected character {unexpected:?} after closing quote"),
                    ));
                }
            }
        }
    } else {
        loop {
            if *index >= bytes.len() {
                terminator = Terminator::Eof;
                break;
            }
            let byte = bytes[*index];
            if byte == delimiter {
                *index += 1;
                terminator = Terminator::Delimiter;
                break;
            }
            if byte == b'\r' {
                *index += 1;
                if bytes.get(*index).copied() == Some(b'\n') {
                    *index += 1;
                }
                terminator = Terminator::Newline;
                break;
            }
            if byte == b'\n' {
                *index += 1;
                terminator = Terminator::Newline;
                break;
            }
            if byte == b'"' {
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::QuoteInUnquotedField,
                    "quote character inside an unquoted field; quote the field and double internal quotes",
                ));
            }
            out.push(byte);
            *index += 1;
        }
    }
    let text = String::from_utf8(out).map_err(|_| {
        csv_diagnostic(
            row,
            column,
            CsvDiagnosticKind::Encoding,
            "field bytes are not valid UTF-8",
        )
    })?;
    validate_field_text(&text, row, column, options)?;
    Ok((text, terminator))
}

fn parse_csv_records(
    text: &str,
    options: &CsvOptions,
    max_records: usize,
) -> Result<Vec<Vec<String>>, PrintPdfError> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut records: Vec<Vec<String>> = Vec::new();
    while index < bytes.len() {
        let row = records.len() + 1;
        let mut fields: Vec<String> = Vec::new();
        loop {
            let column = fields.len() + 1;
            if column > options.max_columns {
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::ColumnLimit,
                    format!("record has more than {} columns", options.max_columns),
                ));
            }
            let (field, terminator) = parse_field(bytes, &mut index, options, row, column)?;
            fields.push(field);
            match terminator {
                Terminator::Delimiter => continue,
                Terminator::Newline => break,
                Terminator::Eof => break,
            }
        }
        records.push(fields);
        if records.len() > max_records {
            return Err(csv_diagnostic(
                row,
                1,
                CsvDiagnosticKind::RowLimit,
                format!("data row limit of {} exceeded", options.max_rows),
            ));
        }
        // A trailing newline is not followed by an extra empty record.
        if index >= bytes.len() {
            break;
        }
    }
    Ok(records)
}

fn is_leading_zero_number(raw: &str) -> bool {
    matches!(parse_numeric_text(raw), NumericText::LeadingZero)
}

fn parse_numeric_text(raw: &str) -> NumericText {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return NumericText::NotNumber;
    }
    let mut index = 0usize;
    if bytes[0] == b'-' {
        index = 1;
    }
    let digit_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == digit_start {
        return NumericText::NotNumber;
    }
    let integer_digits = &bytes[digit_start..index];
    let has_fraction = index < bytes.len() && bytes[index] == b'.';
    if has_fraction {
        index += 1;
        let fraction_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == fraction_start {
            return NumericText::NotNumber;
        }
    }
    let mut has_exponent = false;
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        has_exponent = true;
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            index += 1;
        }
        let exponent_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == exponent_start {
            return NumericText::NotNumber;
        }
    }
    if index != bytes.len() {
        return NumericText::NotNumber;
    }
    if integer_digits.len() > 1 && integer_digits[0] == b'0' {
        return NumericText::LeadingZero;
    }
    if !has_fraction && !has_exponent {
        let parsed = match raw.parse::<i64>() {
            Ok(value) => value,
            Err(_) => return NumericText::PrecisionLost,
        };
        if parsed.unsigned_abs() > SAFE_INTEGER_LIMIT {
            return NumericText::PrecisionLost;
        }
        return NumericText::Integer(parsed);
    }
    match raw.parse::<f64>() {
        Ok(value) if value.is_finite() => NumericText::Decimal(value),
        _ => NumericText::PrecisionLost,
    }
}

const SAFE_INTEGER_LIMIT: u64 = 9_007_199_254_740_991;

enum NumericText {
    NotNumber,
    LeadingZero,
    PrecisionLost,
    Integer(i64),
    Decimal(f64),
}

fn literal_text_warning(raw: &str, allow_formulas: bool) -> Option<(ImportWarningKind, String)> {
    if raw.starts_with('=') && !allow_formulas {
        return Some((
            ImportWarningKind::FormulaInjectionDisabled,
            "leading '=' kept as literal text because formula import is not enabled".to_owned(),
        ));
    }
    if is_suspicious_literal(raw) {
        return Some((
            ImportWarningKind::FormulaInjectionRisk,
            "formula-injection-like prefix kept as literal text".to_owned(),
        ));
    }
    None
}

fn classify_cell(
    raw: &str,
    column_type: ColumnType,
    allow_formulas: bool,
    row: usize,
    column: usize,
) -> Result<(ImportedCell, Option<(ImportWarningKind, String)>), PrintPdfError> {
    if raw.is_empty() {
        return Ok((
            ImportedCell {
                raw: String::new(),
                value: CellValue::Empty,
                formula: None,
                kind: CellKind::Empty,
            },
            None,
        ));
    }
    let text_cell = |warning: Option<(ImportWarningKind, String)>| {
        Ok((
            ImportedCell {
                raw: raw.to_owned(),
                value: CellValue::Text(raw.to_owned()),
                formula: None,
                kind: CellKind::Text,
            },
            warning,
        ))
    };
    match column_type {
        ColumnType::Text => {
            return text_cell(literal_text_warning(raw, allow_formulas));
        }
        ColumnType::Number => {
            let trimmed = raw.trim();
            let value = match trimmed.parse::<f64>() {
                Ok(value) if value.is_finite() => value,
                _ => {
                    return Err(csv_diagnostic(
                        row,
                        column,
                        CsvDiagnosticKind::TypeConversion,
                        format!("cannot parse {raw:?} as a finite number"),
                    ));
                }
            };
            let kind = if trimmed.contains(['.', 'e', 'E']) {
                CellKind::Decimal
            } else {
                CellKind::Integer
            };
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Number(value),
                    formula: None,
                    kind,
                },
                None,
            ));
        }
        ColumnType::Integer => {
            let trimmed = raw.trim();
            let parsed = match trimmed.parse::<i64>() {
                Ok(value) => value,
                Err(_) => {
                    return Err(csv_diagnostic(
                        row,
                        column,
                        CsvDiagnosticKind::TypeConversion,
                        format!("cannot parse {raw:?} as an integer"),
                    ));
                }
            };
            if parsed.unsigned_abs() > SAFE_INTEGER_LIMIT {
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::TypeConversion,
                    format!(
                        "integer {parsed} exceeds exact spreadsheet integer precision (2^53 - 1)"
                    ),
                ));
            }
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Number(parsed as f64),
                    formula: None,
                    kind: CellKind::Integer,
                },
                None,
            ));
        }
        ColumnType::Date => {
            let date = parse_iso_date(raw.trim()).ok_or_else(|| {
                csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::TypeConversion,
                    format!(
                        "cannot parse {raw:?} as an ISO date (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)"
                    ),
                )
            })?;
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Date(date),
                    formula: None,
                    kind: CellKind::Date,
                },
                None,
            ));
        }
        ColumnType::Boolean => {
            let trimmed = raw.trim();
            let value = if trimmed.eq_ignore_ascii_case("true") {
                true
            } else if trimmed.eq_ignore_ascii_case("false") {
                false
            } else {
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::TypeConversion,
                    format!("cannot parse {raw:?} as a boolean (true/false)"),
                ));
            };
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Boolean(value),
                    formula: None,
                    kind: CellKind::Boolean,
                },
                None,
            ));
        }
        ColumnType::Auto => {}
    }

    if allow_formulas && raw.starts_with('=') {
        if raw[1..].trim().is_empty() {
            return Err(csv_diagnostic(
                row,
                column,
                CsvDiagnosticKind::TypeConversion,
                "formula is empty after the leading '='",
            ));
        }
        if crate::formula::normalize_formula(raw).chars().count() > MAX_FORMULA_CHARS {
            return Err(csv_diagnostic(
                row,
                column,
                CsvDiagnosticKind::TypeConversion,
                format!("formula exceeds {MAX_FORMULA_CHARS} characters"),
            ));
        }
        return Ok((
            ImportedCell {
                raw: raw.to_owned(),
                value: CellValue::Empty,
                formula: Some(raw.to_owned()),
                kind: CellKind::Formula,
            },
            None,
        ));
    }
    if let Some(date) = parse_iso_date(raw) {
        return Ok((
            ImportedCell {
                raw: raw.to_owned(),
                value: CellValue::Date(date),
                formula: None,
                kind: CellKind::Date,
            },
            None,
        ));
    }
    match parse_numeric_text(raw) {
        NumericText::Integer(value) => {
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Number(value as f64),
                    formula: None,
                    kind: CellKind::Integer,
                },
                None,
            ));
        }
        NumericText::Decimal(value) => {
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Number(value),
                    formula: None,
                    kind: CellKind::Decimal,
                },
                None,
            ));
        }
        NumericText::LeadingZero => {
            return text_cell(literal_text_warning(raw, allow_formulas));
        }
        NumericText::PrecisionLost => {
            return Ok((
                ImportedCell {
                    raw: raw.to_owned(),
                    value: CellValue::Text(raw.to_owned()),
                    formula: None,
                    kind: CellKind::Text,
                },
                Some((
                    ImportWarningKind::NumberKeptAsText,
                    "numeric text exceeds exact spreadsheet precision and is kept as text"
                        .to_owned(),
                )),
            ));
        }
        NumericText::NotNumber => {}
    }
    text_cell(literal_text_warning(raw, allow_formulas))
}

/// Parse CSV/detail bytes into a typed, previewable [`CsvImport`].
pub fn parse_csv(bytes: &[u8], options: &CsvOptions) -> Result<CsvImport, PrintPdfError> {
    validate_csv_options(options)?;
    let (text, encoding) = decode_input(bytes, options.max_input_bytes)?;
    let header_extra = usize::from(options.has_header);
    let max_records = options
        .max_rows
        .checked_add(header_extra)
        .ok_or_else(|| PrintPdfError::LimitExceeded("CSV row limit overflow".to_owned()))?;
    let records = parse_csv_records(&text, options, max_records)?;

    if !options.allow_ragged {
        let expected = records.first().map(Vec::len).unwrap_or(0);
        for (index, record) in records.iter().enumerate() {
            if record.len() != expected {
                let row = index + 1;
                let column = if record.len() > expected {
                    expected + 1
                } else {
                    record.len() + 1
                };
                return Err(csv_diagnostic(
                    row,
                    column,
                    CsvDiagnosticKind::RaggedRow,
                    format!(
                        "record has {} fields; expected {expected} fields (enable allow_ragged to pad)",
                        record.len()
                    ),
                ));
            }
        }
    }

    let column_count = records.iter().map(Vec::len).max().unwrap_or(0);
    let header_record: Vec<String> = if options.has_header {
        records.first().cloned().unwrap_or_default()
    } else {
        Vec::new()
    };
    let data_records: &[Vec<String>] = if options.has_header {
        records.get(1..).unwrap_or(&[])
    } else {
        &records
    };
    let mut headers = Vec::with_capacity(column_count);
    for index in 0..column_count {
        if options.has_header {
            headers.push(header_record.get(index).cloned().unwrap_or_default());
        } else {
            headers.push(format!("Column {}", index + 1));
        }
    }

    let mut warnings: Vec<ImportWarning> = Vec::new();
    let mut rows: Vec<ImportedRow> = Vec::with_capacity(data_records.len());
    for (data_index, record) in data_records.iter().enumerate() {
        let physical_row = data_index + 1 + header_extra;
        let mut cells = Vec::with_capacity(column_count);
        for column_index in 0..column_count {
            let raw = record.get(column_index).cloned().unwrap_or_default();
            let column_type = options
                .column_types
                .get(column_index)
                .copied()
                .unwrap_or(ColumnType::Auto);
            let (cell, warning) = classify_cell(
                &raw,
                column_type,
                options.allow_formulas,
                physical_row,
                column_index + 1,
            )?;
            if let Some((kind, message)) = warning {
                warnings.push(ImportWarning {
                    row: physical_row,
                    column: column_index + 1,
                    kind,
                    message,
                });
            }
            cells.push(cell);
        }
        rows.push(ImportedRow {
            source_row: physical_row,
            cells,
        });
    }

    let mut columns = Vec::with_capacity(column_count);
    for (column_index, header) in headers.iter().enumerate() {
        let declared_type = options
            .column_types
            .get(column_index)
            .copied()
            .unwrap_or(ColumnType::Auto);
        let mut non_empty = 0usize;
        let mut leading_zeros_preserved = 0usize;
        let mut formula_text_cells = 0usize;
        let mut samples: Vec<String> = Vec::new();
        let mut kinds: BTreeSet<CellKind> = BTreeSet::new();
        for row in &rows {
            let Some(cell) = row.cells.get(column_index) else {
                continue;
            };
            if cell.kind != CellKind::Empty {
                non_empty += 1;
                kinds.insert(cell.kind);
                if samples.len() < 3 {
                    samples.push(cell.raw.clone());
                }
            }
            if cell.kind == CellKind::Text && is_leading_zero_number(&cell.raw) {
                leading_zeros_preserved += 1;
            }
            if cell.kind == CellKind::Text && is_suspicious_literal(&cell.raw) {
                formula_text_cells += 1;
            }
        }
        let inferred = infer_column_kind(&kinds);
        columns.push(ColumnPreview {
            index: column_index,
            header: if header.is_empty() {
                format!("Column {}", column_index + 1)
            } else {
                header.clone()
            },
            declared_type,
            inferred,
            non_empty,
            leading_zeros_preserved,
            formula_text_cells,
            samples,
        });
    }

    Ok(CsvImport {
        delimiter: options.delimiter,
        encoding,
        has_header: options.has_header,
        headers,
        rows,
        columns,
        warnings,
    })
}

fn infer_column_kind(kinds: &BTreeSet<CellKind>) -> ColumnKind {
    let mut iter = kinds.iter();
    let Some(first) = iter.next().copied() else {
        return ColumnKind::Empty;
    };
    let rest: Vec<CellKind> = iter.copied().collect();
    if rest.is_empty() {
        return first.into_column_kind();
    }
    if matches!(first, CellKind::Integer | CellKind::Decimal)
        && rest
            .iter()
            .all(|kind| matches!(kind, CellKind::Integer | CellKind::Decimal))
    {
        return ColumnKind::Decimal;
    }
    ColumnKind::Mixed
}

/// Convenience: parse CSV bytes and convert them into a new workbook sheet.
pub fn import_csv_to_workbook(
    bytes: &[u8],
    options: &CsvOptions,
    sheet_name: &str,
) -> Result<Workbook, PrintPdfError> {
    let imported = parse_csv(bytes, options)?;
    imported.to_workbook(sheet_name)
}

/// Inclusive rectangular A1 range used as a print area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellRange {
    start: CellAddr,
    end: CellAddr,
}

impl CellRange {
    /// Build a normalized range from two corners (reversed corners are swapped).
    pub fn new(start: CellAddr, end: CellAddr) -> Self {
        let start_row = start.row().min(end.row());
        let end_row = start.row().max(end.row());
        let start_column = start.column().min(end.column());
        let end_column = start.column().max(end.column());
        Self {
            start: CellAddr::new(start_row, start_column).unwrap_or(start),
            end: CellAddr::new(end_row, end_column).unwrap_or(end),
        }
    }

    /// Parse `A1:D10` or a single-cell address such as `B2`.
    pub fn parse(text: &str) -> Result<Self, PrintPdfError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(PrintPdfError::Invalid(
                "print range must not be empty".to_owned(),
            ));
        }
        let mut parts = trimmed.split(':');
        let first = parts.next().unwrap_or("");
        let second = parts.next();
        if parts.next().is_some() {
            return Err(PrintPdfError::Invalid(format!("invalid A1 range {text:?}")));
        }
        let start = CellAddr::from_a1(first.trim())
            .map_err(|_| PrintPdfError::Invalid(format!("invalid A1 range {text:?}")))?;
        let end = match second {
            Some(second) => CellAddr::from_a1(second.trim())
                .map_err(|_| PrintPdfError::Invalid(format!("invalid A1 range {text:?}")))?,
            None => start,
        };
        Ok(Self::new(start, end))
    }

    /// First corner (top-left after normalization).
    pub fn start(&self) -> CellAddr {
        self.start
    }

    /// Last corner (bottom-right after normalization).
    pub fn end(&self) -> CellAddr {
        self.end
    }

    /// Number of rows in the range.
    pub fn row_count(&self) -> u64 {
        u64::from(self.end.row()) - u64::from(self.start.row()) + 1
    }

    /// Number of columns in the range.
    pub fn column_count(&self) -> u64 {
        u64::from(self.end.column()) - u64::from(self.start.column()) + 1
    }

    /// True when `address` lies inside the range.
    pub fn contains(&self, address: CellAddr) -> bool {
        address.row() >= self.start.row()
            && address.row() <= self.end.row()
            && address.column() >= self.start.column()
            && address.column() <= self.end.column()
    }
}

/// Paper size for PDF pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperSize {
    /// ISO A4 (595.28 x 841.89 pt portrait).
    A4,
    /// US Letter (612 x 792 pt portrait).
    Letter,
}

impl PaperSize {
    /// Portrait width and height in PDF points.
    pub fn dimensions(self) -> (f64, f64) {
        match self {
            Self::A4 => (595.28, 841.89),
            Self::Letter => (612.0, 792.0),
        }
    }
}

/// Page orientation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    /// Taller than wide.
    Portrait,
    /// Wider than tall.
    Landscape,
}

/// Page margins in PDF points. `header`/`footer` are the distances from the
/// page edge to the header/footer baseline and must not exceed `top`/`bottom`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Margins {
    /// Top content margin.
    pub top: f64,
    /// Right content margin.
    pub right: f64,
    /// Bottom content margin.
    pub bottom: f64,
    /// Left content margin.
    pub left: f64,
    /// Distance from the top edge to the header baseline.
    pub header: f64,
    /// Distance from the bottom edge to the footer baseline.
    pub footer: f64,
}

impl Default for Margins {
    fn default() -> Self {
        Self {
            top: 36.0,
            right: 36.0,
            bottom: 36.0,
            left: 36.0,
            header: 18.0,
            footer: 18.0,
        }
    }
}

/// Print scaling mode.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Scaling {
    /// Fixed percentage (`100.0` = unmodified size).
    Percent(f64),
    /// Shrink to at most the given number of pages wide and/or tall.
    FitToPages {
        /// Maximum pages across; `None` leaves width unscaled.
        wide: Option<u32>,
        /// Maximum pages down; `None` leaves height unscaled.
        tall: Option<u32>,
    },
}

impl Scaling {
    /// Shrink to at most `wide` pages across.
    pub fn fit_to_width(wide: u32) -> Self {
        Self::FitToPages {
            wide: Some(wide),
            tall: None,
        }
    }

    /// Shrink to at most `tall` pages down.
    pub fn fit_to_height(tall: u32) -> Self {
        Self::FitToPages {
            wide: None,
            tall: Some(tall),
        }
    }

    /// Shrink to at most `wide` pages across and `tall` pages down.
    pub fn fit_to_pages(wide: u32, tall: u32) -> Self {
        Self::FitToPages {
            wide: Some(wide),
            tall: Some(tall),
        }
    }
}

/// Placement of the `Page X of Y` numbering string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageNumbering {
    /// No page numbering string.
    None,
    /// Right-aligned in the top margin.
    Header,
    /// Right-aligned in the bottom margin.
    Footer,
}

/// Deterministic source identity recorded in the PDF `/Info` dictionary.
///
/// Callers that know their upstream document identity (for example a Drive
/// file id and revision) can supply it through [`PrintSettings::source_binding`].
/// When omitted, the exporter computes a canonical SHA-256 digest of the
/// workbook content and print settings and records it with no label/revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceBinding {
    /// Optional human-readable source label (for example a file name).
    pub label: Option<String>,
    /// Optional upstream document revision/version token.
    pub revision: Option<String>,
    /// Lowercase hex SHA-256 digest (or caller-supplied version token) of the
    /// source document. Must not be empty.
    pub sha256: String,
}

/// Configuration for [`export_workbook_pdf`].
#[derive(Clone, Debug, PartialEq)]
pub struct PrintSettings {
    /// Sheet name to print (case-insensitive); `None` uses the active sheet.
    pub sheet_name: Option<String>,
    /// Paper size.
    pub paper: PaperSize,
    /// Portrait or landscape.
    pub orientation: Orientation,
    /// Page margins and header/footer baselines in PDF points.
    pub margins: Margins,
    /// Overrides the sheet-local `_xlnm.Print_Area`. Without either, the
    /// used range includes current PivotTable reports and visible spill results.
    pub area: Option<CellRange>,
    /// Scaling mode.
    pub scaling: Scaling,
    /// Rows before which a manual page break occurs (1-based body rows).
    pub row_breaks: Vec<u32>,
    /// Columns before which a manual page break occurs (1-based body columns).
    pub column_breaks: Vec<u32>,
    /// Inclusive repeated header row range `(first, last)`.
    pub repeat_rows: Option<(u32, u32)>,
    /// Inclusive repeated header column range `(first, last)`.
    pub repeat_columns: Option<(u32, u32)>,
    /// Page numbering placement.
    pub page_numbering: PageNumbering,
    /// Optional top-margin text; supports `{page}`, `{pages}` and `{sheet}`.
    pub header_template: Option<String>,
    /// Optional bottom-margin text; supports `{page}`, `{pages}` and `{sheet}`.
    pub footer_template: Option<String>,
    /// Draw light cell grid lines.
    pub show_grid_lines: bool,
    /// Unscaled column width in points (all columns share this width).
    pub column_width: f64,
    /// Unscaled row height in points.
    pub row_height: f64,
    /// Unscaled cell font size in points.
    pub font_size: f64,
    /// Maximum pages allowed before returning a limit error.
    pub max_pages: usize,
    /// Maximum grid cell positions rendered across all pages.
    pub max_printed_cells: usize,
    /// Optional caller-supplied source identity. When `None`, the exporter
    /// computes a canonical SHA-256 digest of the workbook content and
    /// settings; the effective binding is written into the PDF `/Info`
    /// dictionary and returned on [`PdfExport`]/[`PrintDiagnostics`].
    pub source_binding: Option<SourceBinding>,
}

impl Default for PrintSettings {
    fn default() -> Self {
        Self {
            sheet_name: None,
            paper: PaperSize::A4,
            orientation: Orientation::Portrait,
            margins: Margins::default(),
            area: None,
            scaling: Scaling::Percent(100.0),
            row_breaks: Vec::new(),
            column_breaks: Vec::new(),
            repeat_rows: None,
            repeat_columns: None,
            page_numbering: PageNumbering::Footer,
            header_template: None,
            footer_template: None,
            show_grid_lines: true,
            column_width: 72.0,
            row_height: 20.0,
            font_size: 10.0,
            max_pages: 10_000,
            max_printed_cells: 1_000_000,
            source_binding: None,
        }
    }
}

/// Kind of clipped/overflowing text recorded in the diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowKind {
    /// A cell's text exceeded its cell rectangle.
    CellText,
    /// Header template text exceeded the content width.
    Header,
    /// Footer or page-numbering text exceeded the content width.
    Footer,
}

/// Structured clipping/overflow diagnostic for one rendered text item.
#[derive(Clone, Debug, PartialEq)]
pub struct OverflowDiagnostic {
    /// What overflowed.
    pub kind: OverflowKind,
    /// Worksheet name.
    pub sheet: String,
    /// Cell address, or `None` for header/footer text.
    pub cell: Option<CellAddr>,
    /// 1-based page number where the overflow occurred.
    pub page: usize,
    /// Full text that was emitted (clipped visually in the PDF).
    pub text: String,
    /// Available cell/content width in points.
    pub available_width: f64,
    /// Measured required width in points.
    pub required_width: f64,
    /// Available cell/content height in points.
    pub available_height: f64,
    /// Measured required height in points.
    pub required_height: f64,
    /// Text width exceeded the available width.
    pub clipped_horizontal: bool,
    /// Text height exceeded the available height.
    pub clipped_vertical: bool,
    /// The cell rectangle extended outside the page content box and was
    /// clipped by the page edge (for example an oversized column).
    pub clipped_by_page_edge: bool,
}

/// Diagnostics produced alongside (or instead of, on error) a PDF export.
#[derive(Clone, Debug, PartialEq)]
pub struct PrintDiagnostics {
    /// Printed worksheet name.
    pub sheet_name: String,
    /// Number of PDF pages.
    pub page_count: usize,
    /// Page width in PDF points after orientation.
    pub page_width: f64,
    /// Page height in PDF points after orientation.
    pub page_height: f64,
    /// Effective scale factor applied to widths, heights and font size.
    pub effective_scale: f64,
    /// Effective print area (explicit, saved, used range or A1 on an empty sheet).
    pub print_area: CellRange,
    /// Number of rendered non-empty cell occurrences across all pages
    /// (repeated headers counted once per page).
    pub printed_cells: usize,
    /// Number of non-empty cells omitted because they were outside the print
    /// area/repeat bands or in hidden rows/columns.
    pub excluded_cells: usize,
    /// Hidden rows intersecting the print area or repeated row range.
    pub hidden_rows: Vec<u32>,
    /// Hidden columns intersecting the print area or repeated column range.
    pub hidden_columns: Vec<u32>,
    /// Rendered formula cells, including those printed as calculated results.
    /// Show Formulas and unverified or stale results display the formula source.
    pub formula_cells: Vec<CellAddr>,
    /// Cell and header/footer clipping/overflow diagnostics in render order.
    pub overflows: Vec<OverflowDiagnostic>,
    /// Effective source identity carried into the PDF `/Info` dictionary.
    pub source_binding: SourceBinding,
}

/// Successful PDF export: deterministic bytes plus structured diagnostics.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfExport {
    /// Complete `%PDF-1.4` document bytes.
    pub bytes: Vec<u8>,
    /// Layout, clipping and overflow diagnostics.
    pub diagnostics: PrintDiagnostics,
    /// Effective source identity carried into the PDF `/Info` dictionary.
    pub source_binding: SourceBinding,
}

impl PdfExport {
    /// Number of pages in the exported PDF.
    pub fn page_count(&self) -> usize {
        self.diagnostics.page_count
    }

    /// Write the PDF to a path that must not already exist.
    ///
    /// Mirrors the XLSX no-clobber contract: the complete document is built
    /// before any file operation, an existing destination is refused, a
    /// same-directory temp file is written and synced, then published no-clobber
    /// and removed on failure.
    pub fn save_new(&self, path: impl AsRef<Path>) -> Result<(), PrintPdfError> {
        let destination = path.as_ref();
        match std::fs::symlink_metadata(destination) {
            Ok(_) => {
                return Err(PrintPdfError::Conflict(format!(
                    "destination already exists and is never overwritten: {}",
                    destination.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(PrintPdfError::Io(error)),
        }
        let file_name = destination.file_name().ok_or_else(|| {
            PrintPdfError::Conflict("destination path has no file name".to_owned())
        })?;
        let parent = match destination.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if !parent.is_dir() {
            return Err(PrintPdfError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("destination directory does not exist: {}", parent.display()),
            )));
        }
        let mut temp_path: Option<PathBuf> = None;
        let mut file: Option<std::fs::File> = None;
        for attempt in 0..64u32 {
            let candidate = parent.join(format!(
                ".{}.{}.{}.tmp",
                file_name.to_string_lossy(),
                std::process::id(),
                attempt
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(handle) => {
                    temp_path = Some(candidate);
                    file = Some(handle);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(PrintPdfError::Io(error)),
            }
        }
        let (temp_path, mut handle) = match (temp_path, file) {
            (Some(temp_path), Some(handle)) => (temp_path, handle),
            _ => {
                return Err(PrintPdfError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "could not allocate a temporary output file name",
                )));
            }
        };
        let write_result = handle
            .write_all(&self.bytes)
            .and_then(|_| handle.sync_all());
        drop(handle);
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(PrintPdfError::Io(error));
        }
        match std::fs::hard_link(&temp_path, destination) {
            Ok(()) => {
                let _ = std::fs::remove_file(&temp_path);
                Ok(())
            }
            Err(error) => {
                let _ = std::fs::remove_file(&temp_path);
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    || std::fs::symlink_metadata(destination).is_ok()
                {
                    Err(PrintPdfError::Conflict(format!(
                        "destination already exists and is never overwritten: {}",
                        destination.display()
                    )))
                } else {
                    // Never fall back to rename: it would silently clobber an
                    // existing target on filesystems/races where hard links
                    // are unsupported. Fail closed instead.
                    Err(PrintPdfError::Io(error))
                }
            }
        }
    }
}

const MIN_EFFECTIVE_SCALE: f64 = 0.001;
const CHROME_FONT_SIZE: f64 = 9.0;

fn validate_settings(settings: &PrintSettings) -> Result<(), PrintPdfError> {
    let (portrait_w, portrait_h) = settings.paper.dimensions();
    let (page_w, page_h) = match settings.orientation {
        Orientation::Portrait => (portrait_w, portrait_h),
        Orientation::Landscape => (portrait_h, portrait_w),
    };
    let margins = settings.margins;
    let edges = [
        ("top", margins.top),
        ("right", margins.right),
        ("bottom", margins.bottom),
        ("left", margins.left),
        ("header", margins.header),
        ("footer", margins.footer),
    ];
    for (name, value) in edges {
        if !value.is_finite() || value < 0.0 {
            return Err(PrintPdfError::Layout(format!(
                "margin {name} must be a finite non-negative number, got {value}"
            )));
        }
    }
    if margins.left + margins.right >= page_w {
        return Err(PrintPdfError::Layout(
            "left and right margins leave no horizontal content area".to_owned(),
        ));
    }
    if margins.top + margins.bottom >= page_h {
        return Err(PrintPdfError::Layout(
            "top and bottom margins leave no vertical content area".to_owned(),
        ));
    }
    if margins.header > margins.top {
        return Err(PrintPdfError::Layout(format!(
            "header baseline {} is below the top content margin {}",
            margins.header, margins.top
        )));
    }
    if margins.footer > margins.bottom {
        return Err(PrintPdfError::Layout(format!(
            "footer baseline {} is above the bottom content margin {}",
            margins.footer, margins.bottom
        )));
    }
    let uses_header =
        settings.header_template.is_some() || settings.page_numbering == PageNumbering::Header;
    let uses_footer =
        settings.footer_template.is_some() || settings.page_numbering == PageNumbering::Footer;
    if uses_header && margins.header <= 0.0 {
        return Err(PrintPdfError::Layout(
            "header content requires a positive header margin".to_owned(),
        ));
    }
    if uses_footer && margins.footer <= 0.0 {
        return Err(PrintPdfError::Layout(
            "footer content requires a positive footer margin".to_owned(),
        ));
    }
    for (name, text) in [
        ("header_template", settings.header_template.as_deref()),
        ("footer_template", settings.footer_template.as_deref()),
    ] {
        if let Some(text) = text {
            if text.contains('\n') || text.contains('\r') {
                return Err(PrintPdfError::Layout(format!(
                    "{name} must be a single line"
                )));
            }
        }
    }
    match settings.scaling {
        Scaling::Percent(percent) => {
            if !percent.is_finite() || percent <= 0.0 || percent > 1_000.0 {
                return Err(PrintPdfError::Layout(format!(
                    "scale percent must be finite in (0, 1000], got {percent}"
                )));
            }
        }
        Scaling::FitToPages { wide, tall } => {
            if wide.is_none() && tall.is_none() {
                return Err(PrintPdfError::Layout(
                    "fit-to-pages requires at least one of wide or tall".to_owned(),
                ));
            }
            if matches!(wide, Some(0)) || matches!(tall, Some(0)) {
                return Err(PrintPdfError::Layout(
                    "fit-to-pages targets must be at least 1 page".to_owned(),
                ));
            }
        }
    }
    if let Some(binding) = &settings.source_binding {
        if binding.sha256.trim().is_empty() {
            return Err(PrintPdfError::Layout(
                "source_binding.sha256 must not be empty".to_owned(),
            ));
        }
    }
    if !settings.column_width.is_finite() || settings.column_width <= 0.0 {
        return Err(PrintPdfError::Layout(format!(
            "column_width must be finite and positive, got {}",
            settings.column_width
        )));
    }
    if !settings.row_height.is_finite() || settings.row_height <= 0.0 {
        return Err(PrintPdfError::Layout(format!(
            "row_height must be finite and positive, got {}",
            settings.row_height
        )));
    }
    if !settings.font_size.is_finite() || settings.font_size <= 0.0 {
        return Err(PrintPdfError::Layout(format!(
            "font_size must be finite and positive, got {}",
            settings.font_size
        )));
    }
    if settings.max_pages == 0 {
        return Err(PrintPdfError::Layout(
            "max_pages must be at least 1".to_owned(),
        ));
    }
    if settings.max_printed_cells == 0 {
        return Err(PrintPdfError::Layout(
            "max_printed_cells must be at least 1".to_owned(),
        ));
    }
    for &row in &settings.row_breaks {
        if row == 0 || row > CellAddr::MAX_ROW {
            return Err(PrintPdfError::Layout(format!(
                "row break {row} is outside 1..={}",
                CellAddr::MAX_ROW
            )));
        }
    }
    for &column in &settings.column_breaks {
        if column == 0 || column > CellAddr::MAX_COLUMN {
            return Err(PrintPdfError::Layout(format!(
                "column break {column} is outside 1..={}",
                CellAddr::MAX_COLUMN
            )));
        }
    }
    if let Some((first, last)) = settings.repeat_rows {
        if first == 0 || last > CellAddr::MAX_ROW || first > last {
            return Err(PrintPdfError::Layout(format!(
                "repeat_rows range ({first}, {last}) is invalid for rows 1..={}",
                CellAddr::MAX_ROW
            )));
        }
    }
    if let Some((first, last)) = settings.repeat_columns {
        if first == 0 || last > CellAddr::MAX_COLUMN || first > last {
            return Err(PrintPdfError::Layout(format!(
                "repeat_columns range ({first}, {last}) is invalid for columns 1..={}",
                CellAddr::MAX_COLUMN
            )));
        }
    }
    Ok(())
}

fn layout_xml(sheet: &Sheet, fragment: &str) -> String {
    // Preserved fragments may use prefixes declared only on the worksheet.
    let mut xml = String::from("<worksheet");
    for (name, uri) in &sheet.layout.root_attrs {
        if name == "xmlns" || name.starts_with("xmlns:") {
            xml.push_str(&format!(r#" {name}="{}""#, crate::xml::escape_attr(uri)));
        }
    }
    xml.push('>');
    xml.push_str(fragment);
    xml.push_str("</worksheet>");
    xml
}

fn layout_flag(value: Option<&str>) -> Result<bool, PrintPdfError> {
    match value.unwrap_or("0").trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => Err(PrintPdfError::Invalid(
            "invalid worksheet visibility".into(),
        )),
    }
}

fn sheet_hidden_rows(sheet: &Sheet) -> BTreeSet<u32> {
    sheet
        .rows
        .iter()
        .filter_map(|(&index, row)| row.hidden.then_some(index))
        .collect()
}

fn sheet_hidden_columns(sheet: &Sheet) -> Result<BTreeSet<u32>, PrintPdfError> {
    let layout = &sheet.layout;
    let Some((_, raw)) = layout.before_data.iter().find(|(name, _)| name == "cols") else {
        return Ok(BTreeSet::new());
    };
    let xml = layout_xml(sheet, raw);
    let doc = crate::xml::parse_xml(&xml, "print columns")?;
    let cols = doc
        .root_element()
        .first_element_child()
        .filter(|n| n.has_tag_name((crate::xml::MAIN_NS, "cols")))
        .ok_or_else(|| PrintPdfError::Invalid("invalid column definitions".into()))?;

    // As in chart projection, count boundaries so overlapping spans cost
    // linear work in the number of definitions plus the worksheet width.
    let mut changes = vec![0i32; CellAddr::MAX_COLUMN as usize + 2];
    for col in cols.children().filter(|n| n.is_element()) {
        if !col.has_tag_name((crate::xml::MAIN_NS, "col")) {
            return Err(PrintPdfError::Invalid("invalid column definition".into()));
        }
        if !layout_flag(col.attribute("hidden"))? {
            continue;
        }
        let endpoint = |name: &str| {
            col.attribute(name)
                .and_then(|v| v.trim().parse::<u32>().ok())
                .filter(|v| (1..=CellAddr::MAX_COLUMN).contains(v))
                .ok_or_else(|| PrintPdfError::Invalid("invalid hidden column range".into()))
        };
        let first = endpoint("min")?;
        let last = endpoint("max")?;
        if first > last {
            return Err(PrintPdfError::Invalid(
                "reversed hidden column range".into(),
            ));
        }
        changes[first as usize] += 1;
        changes[last as usize + 1] -= 1;
    }
    let mut active = 0;
    Ok(changes
        .into_iter()
        .enumerate()
        .filter_map(|(column, delta)| {
            active += delta;
            (active > 0).then_some(column as u32)
        })
        .collect())
}

fn count_visible(low: u32, high: u32, hidden: &BTreeSet<u32>) -> usize {
    if low > high {
        return 0;
    }
    let total = (u64::from(high) - u64::from(low) + 1) as usize;
    let hidden_count = hidden.range(low..=high).count();
    total.saturating_sub(hidden_count)
}

fn chunk_items(items: &[u32], capacity: usize, breaks: &BTreeSet<u32>) -> Vec<Vec<u32>> {
    let capacity = capacity.max(1);
    let mut chunks: Vec<Vec<u32>> = Vec::new();
    let mut current: Vec<u32> = Vec::new();
    for &item in items {
        if breaks.contains(&item) && !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
        }
        current.push(item);
        if current.len() >= capacity {
            chunks.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    if chunks.is_empty() {
        chunks.push(Vec::new());
    }
    chunks
}

fn count_chunks(
    items: &[u32],
    capacity: usize,
    breaks: &BTreeSet<u32>,
    limit: usize,
) -> Option<usize> {
    let capacity = capacity.max(1);
    if items.is_empty() {
        return (limit >= 1).then_some(1);
    }
    let mut chunks = 0usize;
    let mut start = 0usize;
    for &item in breaks {
        let Ok(offset) = items[start..].binary_search(&item) else {
            continue;
        };
        let position = start + offset;
        chunks = chunks.saturating_add((position - start).div_ceil(capacity));
        if chunks > limit {
            return None;
        }
        start = position;
    }
    chunks = chunks.saturating_add((items.len() - start).div_ceil(capacity));
    let chunks = chunks.max(1);
    (chunks <= limit).then_some(chunks)
}

struct PaginationInput<'a> {
    content_width: f64,
    content_height: f64,
    column_width: f64,
    row_height: f64,
    repeat_visible_columns: usize,
    repeat_visible_rows: usize,
    body_columns: &'a [u32],
    body_rows: &'a [u32],
    column_breaks: &'a BTreeSet<u32>,
    row_breaks: &'a BTreeSet<u32>,
}

struct Pagination {
    column_chunks: Vec<Vec<u32>>,
    row_chunks: Vec<Vec<u32>>,
}

// Margin subtraction can lose precision relative to the remaining extent.
// Bound roundoff using the longest supported paper edge, before removing
// whole title slots. This stays below the renderer's 1e-9 pt allowance.
pub(super) fn whole_page_slots(extent: f64, size: f64) -> usize {
    let allowance = 4.0 * f64::EPSILON * PaperSize::A4.dimensions().1;
    // Even a tiny item can round up only to the nearest slot.
    ((extent + allowance.min(size * 0.5)) / size).floor() as usize
}

impl PaginationInput<'_> {
    fn column_capacity(&self, scale: f64) -> Result<usize, PrintPdfError> {
        let col_width = self.column_width * scale;
        let body_count = self.body_columns.len();
        if body_count == 0 {
            return Ok(1);
        }
        let available = self.content_width - self.repeat_visible_columns as f64 * col_width;
        if available <= 0.0 {
            return Err(PrintPdfError::Layout(
                "repeated columns occupy the full page width; no room for body columns".to_owned(),
            ));
        }
        let raw = (available + 1e-9) / col_width;
        Ok(if raw >= body_count as f64 {
            body_count
        } else {
            raw.floor().max(1.0) as usize
        })
    }

    fn row_capacity(&self, scale: f64) -> Result<usize, PrintPdfError> {
        let row_height = self.row_height * scale;
        let body_count = self.body_rows.len();
        if body_count == 0 {
            return Ok(1);
        }
        let available = self.content_height - self.repeat_visible_rows as f64 * row_height;
        if available <= 0.0 {
            return Err(PrintPdfError::Layout(
                "repeated rows occupy the full page height; no room for body rows".to_owned(),
            ));
        }
        let raw = (available + 1e-9) / row_height;
        Ok(if raw >= body_count as f64 {
            body_count
        } else {
            raw.floor().max(1.0) as usize
        })
    }

    fn fit_column_chunks(&self, scale: f64) -> Result<usize, PrintPdfError> {
        let col_width = self.column_width * scale;
        let slots = whole_page_slots(self.content_width, col_width);
        if self.body_columns.is_empty() {
            if self.repeat_visible_columns > slots {
                return Err(PrintPdfError::Layout(
                    "repeated columns exceed the page width at this scale".to_owned(),
                ));
            }
            return Ok(1);
        }
        let available = self.content_width - self.repeat_visible_columns as f64 * col_width;
        if available <= 0.0 {
            return Err(PrintPdfError::Layout(
                "repeated columns occupy the full page width; no room for body columns".to_owned(),
            ));
        }
        let capacity = slots.saturating_sub(self.repeat_visible_columns);
        if capacity == 0 {
            return Err(PrintPdfError::Layout(
                "a body column does not fit on the page at this scale".to_owned(),
            ));
        }
        count_chunks(self.body_columns, capacity, self.column_breaks, usize::MAX)
            .ok_or_else(|| PrintPdfError::Layout("column page-chunk count overflow".to_owned()))
    }

    fn fit_row_chunks(&self, scale: f64) -> Result<usize, PrintPdfError> {
        let row_height = self.row_height * scale;
        let slots = whole_page_slots(self.content_height, row_height);
        if self.body_rows.is_empty() {
            if self.repeat_visible_rows > slots {
                return Err(PrintPdfError::Layout(
                    "repeated rows exceed the page height at this scale".to_owned(),
                ));
            }
            return Ok(1);
        }
        let available = self.content_height - self.repeat_visible_rows as f64 * row_height;
        if available <= 0.0 {
            return Err(PrintPdfError::Layout(
                "repeated rows occupy the full page height; no room for body rows".to_owned(),
            ));
        }
        let capacity = slots.saturating_sub(self.repeat_visible_rows);
        if capacity == 0 {
            return Err(PrintPdfError::Layout(
                "a body row does not fit on the page at this scale".to_owned(),
            ));
        }
        count_chunks(self.body_rows, capacity, self.row_breaks, usize::MAX)
            .ok_or_else(|| PrintPdfError::Layout("row page-chunk count overflow".to_owned()))
    }

    fn column_chunks(&self, scale: f64) -> Result<Vec<Vec<u32>>, PrintPdfError> {
        let capacity = self.column_capacity(scale)?;
        Ok(chunk_items(self.body_columns, capacity, self.column_breaks))
    }

    fn row_chunks(&self, scale: f64) -> Result<Vec<Vec<u32>>, PrintPdfError> {
        let capacity = self.row_capacity(scale)?;
        Ok(chunk_items(self.body_rows, capacity, self.row_breaks))
    }

    fn paginate(&self, scale: f64) -> Result<Pagination, PrintPdfError> {
        Ok(Pagination {
            column_chunks: self.column_chunks(scale)?,
            row_chunks: self.row_chunks(scale)?,
        })
    }
}

fn fit_axis_scale<F>(axis: &str, target: u32, mut page_count_at: F) -> Result<f64, PrintPdfError>
where
    F: FnMut(f64) -> Result<usize, PrintPdfError>,
{
    let target_pages = usize::try_from(target).unwrap_or(usize::MAX);
    let minimum = MIN_EFFECTIVE_SCALE;
    let min_pages = page_count_at(minimum)?;
    if min_pages > target_pages {
        return Err(PrintPdfError::Layout(format!(
            "cannot fit content into {target} page(s) {axis} at the minimum scale {minimum}; \
             manual breaks or repeat bands require {min_pages} page(s)"
        )));
    }
    let maximum = 1.0f64;
    if matches!(page_count_at(maximum), Ok(pages) if pages <= target_pages) {
        return Ok(maximum);
    }
    let mut low = minimum;
    let mut high = maximum;
    for _ in 0..128 {
        let mid = (low + high) / 2.0;
        if !(mid > low && mid < high) {
            break;
        }
        let feasible = match page_count_at(mid) {
            Ok(pages) => pages <= target_pages,
            Err(_) => false,
        };
        if feasible {
            low = mid;
        } else {
            high = mid;
        }
    }
    Ok(low)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Align {
    Left,
    Center,
    Right,
}

#[derive(Clone, Copy)]
enum HorizontalCellAlignment {
    Left,
    Center,
    Right,
}

fn cell_alignment(
    horizontal: Option<HorizontalAlignment>,
    numeric_like: bool,
) -> HorizontalCellAlignment {
    match horizontal {
        Some(HorizontalAlignment::Left | HorizontalAlignment::Justify) => {
            HorizontalCellAlignment::Left
        }
        Some(HorizontalAlignment::Right) => HorizontalCellAlignment::Right,
        Some(
            HorizontalAlignment::Center
            | HorizontalAlignment::CenterContinuous
            | HorizontalAlignment::Distributed
            | HorizontalAlignment::Fill,
        ) => HorizontalCellAlignment::Center,
        None => {
            if numeric_like {
                HorizontalCellAlignment::Right
            } else {
                HorizontalCellAlignment::Left
            }
        }
    }
}

fn format_number(number: f64) -> String {
    if number == 0.0 {
        "0".to_owned()
    } else {
        number.to_string()
    }
}

fn format_date(date: ExcelDate) -> String {
    if let Some((year, month, day, hour, minute, second)) = date.to_ymd_hms() {
        if date.has_time() {
            return format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}");
        }
        return format!("{year:04}-{month:02}-{day:02}");
    }
    if let Some((year, month, day)) = date.to_ymd() {
        return format!("{year:04}-{month:02}-{day:02}");
    }
    format_number(date.serial())
}

// Keep literal currency symbols and numeric sections for TEXT, dropping only
// presentation directives (padding, fill and colour) that it cannot consume.
fn numeric_pattern(code: &str) -> Option<String> {
    if code.eq_ignore_ascii_case("General")
        || code.encode_utf16().take(256).count() > 255
        || !code.contains(['0', '#'])
    {
        return None;
    }
    let mut pattern = String::new();
    let mut chars = code.chars();
    let mut quoted = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => quoted = !quoted,
            _ if quoted => {}
            '\\' => {
                pattern.push(ch);
                pattern.push(chars.next()?);
                continue;
            }
            '_' | '*' => {
                chars.next()?;
                continue;
            }
            '[' => {
                let mut directive = String::new();
                loop {
                    match chars.next()? {
                        ']' => break,
                        c => directive.push(c),
                    }
                }
                if let Some(currency) = directive.strip_prefix('$') {
                    let symbol = currency.split('-').next()?;
                    for c in symbol.chars() {
                        pattern.push('\\');
                        pattern.push(c);
                    }
                } else if !matches!(
                    directive.to_ascii_lowercase().as_str(),
                    "black" | "blue" | "cyan" | "green" | "magenta" | "red" | "white" | "yellow"
                ) {
                    return None;
                }
                continue;
            }
            // Date/time, scientific and fraction masks are outside this profile.
            c if c.is_ascii_alphabetic() || c == '/' => return None,
            _ => {}
        }
        pattern.push(ch);
    }
    (!quoted).then_some(pattern)
}

fn formatted_number(
    workbook: &Workbook,
    location: CellLocation,
    number: f64,
    code: &str,
) -> String {
    let Some(pattern) = numeric_pattern(code) else {
        return format_number(number);
    };
    // Use the engine's decimal rounding, grouping and percentage scaling.
    // Both arguments are literals. Never parse workbook text as executable code.
    let expr = Expr::Call {
        name: "TEXT".into(),
        args: vec![Expr::Number(number), Expr::Text(pattern)],
    };
    let mut budget = eval::EvalBudget::with_value_limit(eval::EVAL_WORK_BUDGET, 2);
    match eval::evaluate_for_spill_with_budget(
        &expr,
        location,
        workbook,
        &eval::ParsedNames::new(),
        &eval::ResultOverlay::new(),
        None,
        &workbook.calc.spill,
        0,
        &mut budget,
    ) {
        eval::EvalOutput::Scalar(CellValue::Text(text)) => text,
        _ => format_number(number),
    }
}

fn display_cell(
    value: &CellValue,
    number_text: impl FnOnce(f64) -> String,
) -> Option<(String, bool)> {
    match value {
        CellValue::Empty => None,
        CellValue::Text(text) => {
            if text.is_empty() {
                None
            } else {
                Some((text.clone(), false))
            }
        }
        CellValue::Number(number) => Some((number_text(*number), true)),
        CellValue::Date(date) => Some((format_date(*date), true)),
        CellValue::Boolean(value) => {
            Some((if *value { "TRUE" } else { "FALSE" }.to_owned(), false))
        }
        CellValue::Error(literal) => Some((literal.clone(), false)),
    }
}

fn expand_template(
    template: &str,
    page_number: usize,
    page_count: usize,
    sheet_name: &str,
) -> String {
    template
        .replace("{page}", &page_number.to_string())
        .replace("{pages}", &page_count.to_string())
        .replace("{sheet}", sheet_name)
}

fn winansi_byte(character: char) -> Option<u8> {
    let code = u32::from(character);
    if (0x20..=0x7E).contains(&code) || (0xA0..=0xFF).contains(&code) {
        return u8::try_from(code).ok();
    }
    let mapped = match character {
        '€' => 0x80,
        '‚' => 0x82,
        'ƒ' => 0x83,
        '„' => 0x84,
        '…' => 0x85,
        '†' => 0x86,
        '‡' => 0x87,
        'ˆ' => 0x88,
        '‰' => 0x89,
        'Š' => 0x8A,
        '‹' => 0x8B,
        'Œ' => 0x8C,
        'Ž' => 0x8E,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        '˜' => 0x98,
        '™' => 0x99,
        'š' => 0x9A,
        '›' => 0x9B,
        'œ' => 0x9C,
        'ž' => 0x9E,
        'Ÿ' => 0x9F,
        _ => return None,
    };
    Some(mapped)
}

const HELVETICA_ASCII_WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

const HELVETICA_BOLD_ASCII_WIDTHS: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

fn ascii_width(character: char, bold: bool) -> u16 {
    let code = u32::from(character);
    if !(0x20..=0x7E).contains(&code) {
        return 556;
    }
    let index = (code - 0x20) as usize;
    if bold {
        HELVETICA_BOLD_ASCII_WIDTHS[index]
    } else {
        HELVETICA_ASCII_WIDTHS[index]
    }
}

fn width_units(byte: u8, bold: bool) -> u16 {
    if (0x20..=0x7E).contains(&byte) {
        return ascii_width(char::from(byte), bold);
    }
    if (0x80..=0x9F).contains(&byte) {
        return match byte {
            0x80 => 556,
            0x82 | 0x91 | 0x92 => 222,
            0x84 | 0x93 | 0x94 | 0x98 => 333,
            0x85 | 0x89 | 0x99 => 1000,
            0x86 | 0x87 => 556,
            0x88 => 333,
            0x8A | 0x8E | 0x9A | 0x9E => 667,
            0x8B | 0x9B => 333,
            0x8C | 0x9C => 1000,
            0x95 => 350,
            0x96 => 556,
            0x97 => 1000,
            0x9F => 667,
            _ => 556,
        };
    }
    let Some(latin) = char::from_u32(u32::from(byte)) else {
        return 556;
    };
    match latin {
        '\u{00A0}' => ascii_width(' ', bold),
        '¡' => 333,
        '¢' | '£' | '¤' | '¥' => 556,
        '¦' => 260,
        '§' => 556,
        '¨' => 333,
        '©' | '®' => 737,
        'ª' => 370,
        '«' => 556,
        '¬' => 584,
        '\u{00AD}' => 333,
        '¯' => 333,
        '°' => 400,
        '±' => 584,
        '²' | '³' | '´' => 333,
        'µ' | '¶' => 556,
        '·' => 278,
        '¸' => 333,
        '¹' => 333,
        'º' => 365,
        '»' => 556,
        '¼' | '½' | '¾' => 834,
        '¿' => 611,
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => ascii_width('A', bold),
        'Æ' => 1000,
        'Ç' => ascii_width('C', bold),
        'È' | 'É' | 'Ê' | 'Ë' => ascii_width('E', bold),
        'Ì' | 'Í' | 'Î' | 'Ï' => ascii_width('I', bold),
        'Ð' => 722,
        'Ñ' => ascii_width('N', bold),
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' => ascii_width('O', bold),
        'Ù' | 'Ú' | 'Û' | 'Ü' => ascii_width('U', bold),
        'Ý' => ascii_width('Y', bold),
        'Þ' => 667,
        'ß' => 611,
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => ascii_width('a', bold),
        'æ' => 889,
        'ç' => ascii_width('c', bold),
        'è' | 'é' | 'ê' | 'ë' => ascii_width('e', bold),
        'ì' | 'í' | 'î' | 'ï' => 278,
        'ð' => 556,
        'ñ' => ascii_width('n', bold),
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' => ascii_width('o', bold),
        'ù' | 'ú' | 'û' | 'ü' => ascii_width('u', bold),
        'ý' => ascii_width('y', bold),
        'þ' => 556,
        'ÿ' => ascii_width('y', bold),
        _ => 556,
    }
}

fn encode_text_line(text: &str, bold: bool, font_size: f64) -> Result<(Vec<u8>, f64), char> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut units: u32 = 0;
    for character in text.chars() {
        let Some(byte) = winansi_byte(character) else {
            return Err(character);
        };
        units = units.saturating_add(u32::from(width_units(byte, bold)));
        bytes.push(byte);
    }
    let width = f64::from(units) / 1000.0 * font_size;
    Ok((bytes, width))
}

fn push_num(out: &mut Vec<u8>, value: f64) {
    let normalized = if value.abs() < 0.0005 { 0.0 } else { value };
    out.extend_from_slice(format!("{normalized:.3}").as_bytes());
}

fn push_clip_rect(out: &mut Vec<u8>, x: f64, y: f64, width: f64, height: f64) {
    push_num(out, x);
    out.push(b' ');
    push_num(out, y);
    out.push(b' ');
    push_num(out, width);
    out.push(b' ');
    push_num(out, height);
    out.extend_from_slice(b" re W n\n");
}

fn push_pdf_literal(out: &mut Vec<u8>, bytes: &[u8]) {
    for &byte in bytes {
        match byte {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'(' => out.extend_from_slice(b"\\("),
            b')' => out.extend_from_slice(b"\\)"),
            0x20..=0x7E => out.push(byte),
            _ => out.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
        }
    }
}

fn font_object(base_font: &str, bold: bool) -> Vec<u8> {
    let widths: Vec<String> = (32u16..=255)
        .map(|byte| width_units(byte as u8, bold).to_string())
        .collect();
    format!(
        "<< /Type /Font /Subtype /Type1 /BaseFont /{base_font} /Encoding /WinAnsiEncoding \
         /FirstChar 32 /LastChar 255 /Widths [{}] >>",
        widths.join(" ")
    )
    .into_bytes()
}

/// Lowercase SHA-256 of the exact input bytes, without any workbook normalization.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = crate::receipt::Sha256::new();
    hash.update(bytes);
    crate::receipt::hex_lower(&hash.finalize())
}

const SOURCE_DIGEST_VERSION: &[u8] = b"setjoin-spreadsheet-print-pdf-source-v1";

pub(crate) struct CanonicalHasher {
    hasher: Sha256,
}

impl CanonicalHasher {
    fn new() -> Self {
        Self::with_domain(SOURCE_DIGEST_VERSION)
    }

    pub(crate) fn with_domain(domain: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        Self { hasher }
    }

    fn tag(&mut self, tag: u8) {
        self.hasher.update(&[tag]);
    }

    fn bool(&mut self, value: bool) {
        self.tag(u8::from(value));
    }

    fn u32(&mut self, value: u32) {
        self.hasher.update(&value.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.hasher.update(&value.to_le_bytes());
    }

    pub(crate) fn f64(&mut self, value: f64) {
        self.u64(value.to_bits());
    }

    pub(crate) fn string(&mut self, value: &str) {
        self.u64(value.len() as u64);
        self.hasher.update(value.as_bytes());
    }

    pub(crate) fn opt_string(&mut self, value: Option<&str>) {
        match value {
            Some(value) => {
                self.tag(1);
                self.string(value);
            }
            None => self.tag(0),
        }
    }

    fn opt_u32(&mut self, value: Option<u32>) {
        match value {
            Some(value) => {
                self.tag(1);
                self.u32(value);
            }
            None => self.tag(0),
        }
    }

    fn opt_f64(&mut self, value: Option<f64>) {
        match value {
            Some(value) => {
                self.tag(1);
                self.f64(value);
            }
            None => self.tag(0),
        }
    }

    fn opt_rgb(&mut self, value: Option<crate::format::Rgb>) {
        match value {
            Some(rgb) => {
                self.tag(1);
                self.hasher.update(&rgb.0);
            }
            None => self.tag(0),
        }
    }

    pub(crate) fn finish(self) -> String {
        hex_lower(&self.hasher.finalize())
    }
}

fn hash_cell_value(hasher: &mut CanonicalHasher, value: &CellValue) {
    match value {
        CellValue::Empty => hasher.tag(0),
        CellValue::Text(text) => {
            hasher.tag(1);
            hasher.string(text);
        }
        CellValue::Number(number) => {
            hasher.tag(2);
            hasher.f64(*number);
        }
        CellValue::Date(date) => {
            hasher.tag(3);
            hasher.f64(date.serial());
        }
        CellValue::Boolean(value) => {
            hasher.tag(4);
            hasher.bool(*value);
        }
        CellValue::Error(literal) => {
            hasher.tag(5);
            hasher.string(literal);
        }
    }
}

fn hash_cell_format(hasher: &mut CanonicalHasher, format: Option<crate::format::CellFormat>) {
    match format {
        None => hasher.tag(0),
        Some(format) => {
            hasher.tag(1);
            hasher.string(&format.number_format);
            hasher.bool(format.bold);
            hasher.bool(format.italic);
            hasher.bool(format.underline);
            hasher.opt_string(format.font_name.as_deref());
            hasher.opt_f64(format.font_size);
            hasher.opt_rgb(format.font_color);
            hasher.opt_rgb(format.fill_color);
            hasher.opt_string(format.horizontal.map(HorizontalAlignment::as_str));
            hasher.opt_string(
                format
                    .vertical
                    .map(crate::format::VerticalAlignment::as_str),
            );
            hasher.bool(format.wrap_text);
        }
    }
}

/// Borrow fresh spill results and current report displays without cloning the
/// workbook. Monthly reports already have a staged copy, so a matching literal
/// must be counted only once.
struct PrintProjection<'a> {
    workbook: &'a Workbook,
    sheet_index: usize,
    pivots: Vec<(CellRange, &'a PivotSnapshot)>,
    // None means formula sources only. Compute dependency freshness once per export.
    stale: Option<BTreeSet<CellLocation>>,
}

impl<'a> PrintProjection<'a> {
    fn new(
        workbook: &'a Workbook,
        sheet_index: usize,
        sheet: &Sheet,
    ) -> Result<Self, PrintPdfError> {
        let mut pivots = Vec::new();
        for pivot in workbook.pivot_tables() {
            if workbook.sheet_index(&pivot.definition().sheet) != Some(sheet_index) {
                continue;
            }
            let snapshot = pivot.current().ok_or_else(|| {
                PrintPdfError::Conflict("refresh stale PivotTable before printing".into())
            })?;
            let area = CellRange::new(snapshot.definition.anchor, snapshot.end);
            pivots.push((area, snapshot));
        }
        let stale = if workbook.calc.has_calculated
            && sheet.cells().any(|(_, cell)| cell.is_formula())
            && !show_formulas(sheet)?
        {
            Some(workbook.dirty_cells()?)
        } else {
            None
        };
        Ok(Self {
            workbook,
            sheet_index,
            pivots,
            stale,
        })
    }

    fn use_result(&self, location: CellLocation) -> bool {
        location.sheet_index == self.sheet_index
            && self
                .stale
                .as_ref()
                .is_some_and(|dirty| !dirty.contains(&location))
    }

    fn pivot_cell(&self, address: CellAddr) -> Option<(&CellValue, Option<&str>)> {
        let (_, snapshot) = self
            .pivots
            .iter()
            .find(|(area, _)| area.contains(address))?;
        Some((
            snapshot.display.get(&address)?,
            snapshot.display_number_format(address),
        ))
    }

    fn fresh_anchor(&self, address: CellAddr) -> bool {
        // Manual calculation can retain the old footprint even after removal.
        self.use_result(CellLocation {
            sheet_index: self.sheet_index,
            address,
        }) && self
            .workbook
            .cell(self.sheet_index, address)
            .is_some_and(|cell| cell.is_formula() && cell.cached.is_some())
    }

    fn fresh_follower(&self, address: CellAddr) -> bool {
        self.workbook
            .spill_anchor_of(self.sheet_index, address)
            .is_some_and(|anchor| self.fresh_anchor(anchor))
    }

    fn spill_followers(&self) -> impl Iterator<Item = (CellAddr, &'a CellValue)> + '_ {
        self.workbook.calc.spill.ghost_values.iter().filter_map(
            move |(&(index, address), value)| {
                (index == self.sheet_index && self.fresh_follower(address))
                    .then_some((address, value))
            },
        )
    }

    fn used_range(&self, sheet: &Sheet) -> Result<CellRange, PrintPdfError> {
        let mut bounds = sheet.used_range();
        let spills = self
            .workbook
            .calc
            .spill
            .ranges
            .values()
            .filter(|r| r.sheet_index == self.sheet_index && self.fresh_anchor(r.anchor))
            .map(|r| CellRange::new(r.anchor, r.end));
        for area in self.pivots.iter().map(|(area, _)| *area).chain(spills) {
            let (first, last) = bounds.unwrap_or((area.start(), area.end()));
            bounds = Some((
                CellRange::new(first, area.start()).start(),
                CellRange::new(last, area.end()).end(),
            ));
        }
        match bounds {
            Some((start, end)) => Ok(CellRange::new(start, end)),
            None => CellRange::parse("A1"),
        }
    }
}

fn show_formulas(sheet: &Sheet) -> Result<bool, PrintPdfError> {
    for (name, xml) in &sheet.layout.before_data {
        if name == "sheetViews" && xml.contains("showFormulas") {
            let xml = layout_xml(sheet, xml);
            let views = crate::xml::parse_xml(&xml, "sheetViews")?;
            if let Some(view) = views
                .root_element()
                .descendants()
                .find(|n| n.has_tag_name((crate::xml::MAIN_NS, "sheetView")))
            {
                return layout_flag(view.attribute("showFormulas"));
            }
        }
    }
    Ok(false)
}

struct SourceDigestInput<'a> {
    projection: &'a PrintProjection<'a>,
    sheet_name: &'a str,
    settings: &'a PrintSettings,
    print_area: CellRange,
    hidden_rows: &'a BTreeSet<u32>,
    hidden_columns: &'a BTreeSet<u32>,
    row_breaks: &'a BTreeSet<u32>,
    column_breaks: &'a BTreeSet<u32>,
}

pub(crate) fn hash_layout<'a>(
    hasher: &mut CanonicalHasher,
    sheet_name: &str,
    settings: &PrintSettings,
    print_area: CellRange,
    axis_breaks: [impl ExactSizeIterator<Item = &'a u32>; 2],
) {
    hasher.string(sheet_name);
    hasher.tag(match settings.paper {
        PaperSize::A4 => 0,
        PaperSize::Letter => 1,
    });
    hasher.tag(match settings.orientation {
        Orientation::Portrait => 0,
        Orientation::Landscape => 1,
    });
    let margins = settings.margins;
    for value in [
        margins.top,
        margins.right,
        margins.bottom,
        margins.left,
        margins.header,
        margins.footer,
    ] {
        hasher.f64(value);
    }
    hasher.u32(print_area.start().row());
    hasher.u32(print_area.start().column());
    hasher.u32(print_area.end().row());
    hasher.u32(print_area.end().column());
    match settings.scaling {
        Scaling::Percent(percent) => {
            hasher.tag(0);
            hasher.f64(percent);
        }
        Scaling::FitToPages { wide, tall } => {
            hasher.tag(1);
            hasher.opt_u32(wide);
            hasher.opt_u32(tall);
        }
    }
    for breaks in axis_breaks {
        hasher.u64(breaks.len() as u64);
        for &item in breaks {
            hasher.u32(item);
        }
    }
    for repeat in [settings.repeat_rows, settings.repeat_columns] {
        match repeat {
            Some((first, last)) => {
                hasher.tag(1);
                hasher.u32(first);
                hasher.u32(last);
            }
            None => hasher.tag(0),
        }
    }
    hasher.tag(match settings.page_numbering {
        PageNumbering::None => 0,
        PageNumbering::Header => 1,
        PageNumbering::Footer => 2,
    });
    hasher.opt_string(settings.header_template.as_deref());
    hasher.opt_string(settings.footer_template.as_deref());
    hasher.bool(settings.show_grid_lines);
    hasher.f64(settings.column_width);
    hasher.f64(settings.row_height);
    hasher.f64(settings.font_size);
    hasher.u64(settings.max_pages as u64);
    hasher.u64(settings.max_printed_cells as u64);
}

fn compute_source_digest(input: SourceDigestInput<'_>) -> String {
    let SourceDigestInput {
        projection,
        sheet_name,
        settings,
        print_area,
        hidden_rows,
        hidden_columns,
        row_breaks,
        column_breaks,
    } = input;
    let workbook = projection.workbook;
    let mut hasher = CanonicalHasher::new();
    hash_layout(
        &mut hasher,
        sheet_name,
        settings,
        print_area,
        [row_breaks.iter(), column_breaks.iter()],
    );
    for hidden in [hidden_rows, hidden_columns] {
        hasher.u64(hidden.len() as u64);
        for &item in hidden {
            hasher.u32(item);
        }
    }
    hasher.u64(workbook.sheet_count() as u64);
    for index in 0..workbook.sheet_count() {
        let Some(sheet) = workbook.sheet(index) else {
            continue;
        };
        hasher.string(sheet.name());
        hasher.u32(sheet.sheet_id());
        hasher.u64(sheet.cell_count() as u64);
        for (address, cell) in sheet.cells() {
            hasher.u32(address.row());
            hasher.u32(address.column());
            hash_cell_value(&mut hasher, &cell.value);
            hasher.opt_string(cell.formula.as_deref());
            match &cell.cached {
                Some(value) => {
                    // Identical cache bytes can be verified or untrusted.
                    let calculated = cell.is_formula()
                        && projection.use_result(CellLocation {
                            sheet_index: index,
                            address,
                        });
                    hasher.tag(if calculated { 2 } else { 1 });
                    hash_cell_value(&mut hasher, value);
                }
                None => hasher.tag(0),
            }
            hash_cell_format(&mut hasher, workbook.cell_format(index, address));
        }
    }
    for (_, snapshot) in &projection.pivots {
        hasher.tag(1);
        hasher.u64(snapshot.display.len() as u64);
        for (address, value) in &snapshot.display {
            hasher.u32(address.row());
            hasher.u32(address.column());
            hash_cell_value(&mut hasher, value);
            hasher.opt_string(snapshot.display_number_format(*address));
        }
    }
    for (address, value) in projection.spill_followers() {
        hasher.tag(2);
        hasher.u32(address.row());
        hasher.u32(address.column());
        hash_cell_value(&mut hasher, value);
    }
    hasher.finish()
}

fn push_pdf_metadata_string(out: &mut Vec<u8>, text: &str) {
    let printable_ascii = text
        .chars()
        .all(|character| (' '..='~').contains(&character));
    if printable_ascii {
        out.push(b'(');
        push_pdf_literal(out, text.as_bytes());
        out.push(b')');
    } else {
        out.extend_from_slice(b"<FEFF");
        for unit in text.encode_utf16() {
            out.extend_from_slice(format!("{unit:04X}").as_bytes());
        }
        out.push(b'>');
    }
}

fn build_info_object(sheet_name: &str, source_binding: &SourceBinding) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"<< /Producer ");
    push_pdf_metadata_string(&mut out, "Setjoin spreadsheet PDF writer");
    out.extend_from_slice(b" /Title ");
    push_pdf_metadata_string(&mut out, &format!("{sheet_name} print export"));
    out.extend_from_slice(b" /Subject ");
    let subject = format!(
        "source-binding sha256={}; revision={}; label={}",
        source_binding.sha256,
        source_binding.revision.as_deref().unwrap_or(""),
        source_binding.label.as_deref().unwrap_or("")
    );
    push_pdf_metadata_string(&mut out, &subject);
    out.extend_from_slice(b" /Keywords ");
    let keywords = match &source_binding.revision {
        Some(revision) => format!(
            "setjoin-source-sha256:{};setjoin-source-revision:{}",
            source_binding.sha256, revision
        ),
        None => format!("setjoin-source-sha256:{}", source_binding.sha256),
    };
    push_pdf_metadata_string(&mut out, &keywords);
    out.extend_from_slice(b" >>");
    out
}

fn build_pdf(
    page_contents: &[Vec<u8>],
    page_width: f64,
    page_height: f64,
    sheet_name: &str,
    source_binding: &SourceBinding,
) -> Result<Vec<u8>, PrintPdfError> {
    if page_contents.is_empty() {
        return Err(PrintPdfError::Pdf(
            "a PDF document requires at least one page".to_owned(),
        ));
    }
    const INFO_OBJECT: usize = 7;
    const FIRST_PAGE_OBJECT: usize = 8;
    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(7 + page_contents.len() * 2);
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids: Vec<String> = (0..page_contents.len())
        .map(|index| format!("{} 0 R", FIRST_PAGE_OBJECT + index * 2))
        .collect();
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            page_contents.len()
        )
        .into_bytes(),
    );
    objects.push(font_object("Helvetica", false));
    objects.push(font_object("Helvetica-Bold", true));
    objects.push(font_object("Helvetica-Oblique", false));
    objects.push(font_object("Helvetica-BoldOblique", true));
    objects.push(build_info_object(sheet_name, source_binding));
    for (index, content) in page_contents.iter().enumerate() {
        let page_object = FIRST_PAGE_OBJECT + index * 2;
        let content_object = page_object + 1;
        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width:.3} {page_height:.3}] \
             /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> \
             /Contents {content_object} 0 R >>"
        );
        objects.push(page_dict.into_bytes());
        let mut stream = Vec::with_capacity(content.len() + 64);
        stream.extend_from_slice(format!("<< /Length {} >>\nstream\n", content.len()).as_bytes());
        stream.extend_from_slice(content);
        stream.extend_from_slice(b"\nendstream");
        objects.push(stream);
    }

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = Vec::with_capacity(objects.len() + 1);
    offsets.push(0);
    for (index, object) in objects.iter().enumerate() {
        let object_number = index + 1;
        offsets.push(out.len());
        out.extend_from_slice(format!("{object_number} 0 obj\n").as_bytes());
        out.extend_from_slice(object);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets.iter().skip(1) {
        if *offset > 9_999_999_999 {
            return Err(PrintPdfError::Pdf(
                "PDF file exceeds the 10-digit xref offset range".to_owned(),
            ));
        }
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info {INFO_OBJECT} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1,
        )
        .as_bytes(),
    );
    Ok(out)
}

struct LayoutContext<'a> {
    projection: &'a PrintProjection<'a>,
    sheet: &'a Sheet,
    settings: &'a PrintSettings,
    page_height: f64,
    content_left: f64,
    content_right: f64,
    content_top: f64,
    content_bottom: f64,
    col_width: f64,
    row_height: f64,
    font_size: f64,
    padding: f64,
}

struct PageBuild {
    content: Vec<u8>,
    printed_cells: usize,
    overflows: Vec<OverflowDiagnostic>,
    formula_cells: BTreeSet<CellAddr>,
}

struct ChromeSink<'a> {
    content: &'a mut Vec<u8>,
    overflows: &'a mut Vec<OverflowDiagnostic>,
    page_number: usize,
}

impl LayoutContext<'_> {
    fn build_page(
        &self,
        page_number: usize,
        page_count: usize,
        columns: &[u32],
        rows: &[u32],
    ) -> Result<PageBuild, PrintPdfError> {
        let mut content: Vec<u8> = Vec::new();
        let mut printed_cells = 0usize;
        let mut overflows: Vec<OverflowDiagnostic> = Vec::new();
        let mut formula_cells: BTreeSet<CellAddr> = BTreeSet::new();

        if self.settings.show_grid_lines {
            self.draw_grid(&mut content, columns.len(), rows.len());
        }

        let workbook = self.projection.workbook;
        let line_height = self.font_size * 1.2;
        for (row_position, &row_number) in rows.iter().enumerate() {
            let cell_top = self.content_top - row_position as f64 * self.row_height;
            let cell_bottom = cell_top - self.row_height;
            for (column_position, &column_number) in columns.iter().enumerate() {
                let cell_left = self.content_left + column_position as f64 * self.col_width;
                let cell_right = cell_left + self.col_width;
                let address = CellAddr::new(row_number, column_number)?;
                let cell = self.sheet.cell(address);
                let pivot = self.projection.pivot_cell(address);
                let location = CellLocation {
                    sheet_index: self.projection.sheet_index,
                    address,
                };
                let value = if let Some((value, _)) = pivot {
                    if cell.is_some_and(|c| {
                        c.is_formula() || (!c.value.is_empty() && &c.value != value)
                    }) {
                        return Err(PrintPdfError::Conflict(
                            "occupied PivotTable location".into(),
                        ));
                    }
                    value
                } else if let Some(c) = cell.filter(|c| c.is_formula() || !c.value.is_empty()) {
                    &c.value
                } else if self.projection.fresh_follower(address) {
                    workbook
                        .spilled_value(location.sheet_index, address)
                        .ok_or_else(|| PrintPdfError::Conflict("missing spill value".into()))?
                } else {
                    continue;
                };
                let format = workbook.cell_format(location.sheet_index, address);
                let number_text = |number| {
                    let code = pivot
                        .and_then(|(_, code)| code)
                        .or_else(|| format.as_ref().map(|f| f.number_format.as_str()))
                        .unwrap_or("General");
                    formatted_number(workbook, location, number, code)
                };
                let formula = cell.and_then(|c| c.formula.as_deref());
                let display = if let Some(source) = formula {
                    match cell.and_then(|c| c.cached.as_ref()) {
                        Some(value) if self.projection.use_result(location) => {
                            display_cell(value, number_text)
                        }
                        _ => Some((format!("={source}"), false)),
                    }
                } else {
                    display_cell(value, number_text)
                };
                let Some((raw_text, numeric_like)) = display else {
                    continue;
                };
                let bold = format.as_ref().is_some_and(|value| value.bold);
                let italic = format.as_ref().is_some_and(|value| value.italic);
                let alignment = cell_alignment(
                    format.as_ref().and_then(|value| value.horizontal),
                    numeric_like,
                );
                let expanded = raw_text
                    .replace("\r\n", "\n")
                    .replace('\r', "\n")
                    .replace('\t', "    ");
                let lines: Vec<&str> = expanded.split('\n').collect();
                let mut encoded: Vec<(Vec<u8>, f64)> = Vec::with_capacity(lines.len());
                let mut required_width = 0.0f64;
                for line in &lines {
                    let (bytes, width) =
                        encode_text_line(line, bold, self.font_size).map_err(|character| {
                            PrintPdfError::UnsupportedText {
                                sheet: self.sheet.name().to_owned(),
                                cell: Some(address),
                                character,
                            }
                        })?;
                    required_width = required_width.max(width);
                    encoded.push((bytes, width));
                }
                let required_height = lines.len() as f64 * line_height;

                let clip_left = cell_left.max(self.content_left);
                let clip_right = cell_right.min(self.content_right);
                let clip_top = cell_top.min(self.content_top);
                let clip_bottom = cell_bottom.max(self.content_bottom);
                let clipped_width = (clip_right - clip_left).max(0.0);
                let clipped_height = (clip_top - clip_bottom).max(0.0);
                let clipped_by_page_edge = (clip_left - cell_left).abs() > 1e-6
                    || (cell_right - clip_right).abs() > 1e-6
                    || (cell_top - clip_top).abs() > 1e-6
                    || (cell_bottom - clip_bottom).abs() > 1e-6;
                let available_width = (clipped_width - 2.0 * self.padding).max(0.0);
                let available_height = (clipped_height - 2.0 * self.padding).max(0.0);
                let clipped_horizontal = required_width > available_width + 1e-6;
                let clipped_vertical = required_height > available_height + 1e-6;
                if clipped_horizontal || clipped_vertical || clipped_by_page_edge {
                    overflows.push(OverflowDiagnostic {
                        kind: OverflowKind::CellText,
                        sheet: self.sheet.name().to_owned(),
                        cell: Some(address),
                        page: page_number,
                        text: raw_text,
                        available_width,
                        required_width,
                        available_height,
                        required_height,
                        clipped_horizontal,
                        clipped_vertical,
                        clipped_by_page_edge,
                    });
                }
                printed_cells += 1;
                if formula.is_some() {
                    formula_cells.insert(address);
                }
                if clipped_width <= 1e-9 || clipped_height <= 1e-9 {
                    continue;
                }
                content.extend_from_slice(b"q\n");
                push_clip_rect(
                    &mut content,
                    clip_left,
                    clip_bottom,
                    clipped_width,
                    clipped_height,
                );
                content.extend_from_slice(b"0 g\n");
                let font = match (bold, italic) {
                    (false, false) => "F1",
                    (true, false) => "F2",
                    (false, true) => "F3",
                    (true, true) => "F4",
                };
                content.extend_from_slice(b"BT\n/");
                content.extend_from_slice(font.as_bytes());
                content.push(b' ');
                push_num(&mut content, self.font_size);
                content.extend_from_slice(b" Tf\n");
                for (line_index, (bytes, width)) in encoded.iter().enumerate() {
                    if bytes.is_empty() {
                        continue;
                    }
                    let align = match alignment {
                        HorizontalCellAlignment::Left => Align::Left,
                        HorizontalCellAlignment::Center => Align::Center,
                        HorizontalCellAlignment::Right => Align::Right,
                    };
                    let x = match align {
                        Align::Left => cell_left + self.padding,
                        Align::Right => cell_left + self.col_width - self.padding - width,
                        Align::Center => cell_left + (self.col_width - width) / 2.0,
                    };
                    let baseline = cell_top
                        - self.padding
                        - self.font_size * 0.75
                        - line_index as f64 * line_height;
                    content.extend_from_slice(b"1 0 0 1 ");
                    push_num(&mut content, x);
                    content.push(b' ');
                    push_num(&mut content, baseline);
                    content.extend_from_slice(b" Tm (");
                    push_pdf_literal(&mut content, bytes);
                    content.extend_from_slice(b") Tj\n");
                }
                content.extend_from_slice(b"ET\nQ\n");
            }
        }

        self.render_chrome(page_number, page_count, &mut content, &mut overflows)?;

        Ok(PageBuild {
            content,
            printed_cells,
            overflows,
            formula_cells,
        })
    }

    fn draw_grid(&self, content: &mut Vec<u8>, column_count: usize, row_count: usize) {
        let total_width = column_count as f64 * self.col_width;
        let total_height = row_count as f64 * self.row_height;
        let grid_right = self.content_left + total_width;
        let grid_bottom = self.content_top - total_height;
        content.extend_from_slice(b"q\n");
        push_clip_rect(
            content,
            self.content_left,
            self.content_bottom,
            self.content_right - self.content_left,
            self.content_top - self.content_bottom,
        );
        content.extend_from_slice(b"0.5 w\n0.75 0.75 0.75 RG\n");
        for index in 0..=row_count {
            let y = self.content_top - index as f64 * self.row_height;
            push_num(content, self.content_left);
            content.push(b' ');
            push_num(content, y);
            content.extend_from_slice(b" m ");
            push_num(content, grid_right);
            content.push(b' ');
            push_num(content, y);
            content.extend_from_slice(b" l S\n");
        }
        for index in 0..=column_count {
            let x = self.content_left + index as f64 * self.col_width;
            push_num(content, x);
            content.push(b' ');
            push_num(content, self.content_top);
            content.extend_from_slice(b" m ");
            push_num(content, x);
            content.push(b' ');
            push_num(content, grid_bottom);
            content.extend_from_slice(b" l S\n");
        }
        content.extend_from_slice(b"Q\n");
    }

    fn chrome_piece(
        &self,
        text: &str,
        right_aligned: bool,
        baseline: f64,
        kind: OverflowKind,
        sink: &mut ChromeSink<'_>,
    ) -> Result<(), PrintPdfError> {
        if text.is_empty() {
            return Ok(());
        }
        let (bytes, width) =
            encode_text_line(text, false, CHROME_FONT_SIZE).map_err(|character| {
                PrintPdfError::UnsupportedText {
                    sheet: self.sheet.name().to_owned(),
                    cell: None,
                    character,
                }
            })?;
        let available = self.content_right - self.content_left;
        let line_height = CHROME_FONT_SIZE * 1.2;
        if width > available + 1e-6 {
            sink.overflows.push(OverflowDiagnostic {
                kind,
                sheet: self.sheet.name().to_owned(),
                cell: None,
                page: sink.page_number,
                text: text.to_owned(),
                available_width: available,
                required_width: width,
                available_height: line_height,
                required_height: line_height,
                clipped_horizontal: true,
                clipped_vertical: false,
                clipped_by_page_edge: false,
            });
        }
        let x = if right_aligned {
            self.content_right - width
        } else {
            self.content_left
        };
        sink.content.extend_from_slice(b"q\n");
        push_clip_rect(
            sink.content,
            self.content_left,
            0.0,
            available,
            self.page_height,
        );
        sink.content.extend_from_slice(b"0 g\nBT\n/F1 ");
        push_num(sink.content, CHROME_FONT_SIZE);
        sink.content.extend_from_slice(b" Tf\n1 0 0 1 ");
        push_num(sink.content, x);
        sink.content.push(b' ');
        push_num(sink.content, baseline);
        sink.content.extend_from_slice(b" Tm (");
        push_pdf_literal(sink.content, &bytes);
        sink.content.extend_from_slice(b") Tj\nET\nQ\n");
        Ok(())
    }

    fn render_chrome(
        &self,
        page_number: usize,
        page_count: usize,
        content: &mut Vec<u8>,
        overflows: &mut Vec<OverflowDiagnostic>,
    ) -> Result<(), PrintPdfError> {
        let sheet_name = self.sheet.name();
        let header_baseline = self.page_height - self.settings.margins.header;
        let footer_baseline = self.settings.margins.footer;
        let mut sink = ChromeSink {
            content,
            overflows,
            page_number,
        };
        if let Some(template) = &self.settings.header_template {
            let text = expand_template(template, page_number, page_count, sheet_name);
            self.chrome_piece(
                &text,
                false,
                header_baseline,
                OverflowKind::Header,
                &mut sink,
            )?;
        }
        if let Some(template) = &self.settings.footer_template {
            let text = expand_template(template, page_number, page_count, sheet_name);
            self.chrome_piece(
                &text,
                false,
                footer_baseline,
                OverflowKind::Footer,
                &mut sink,
            )?;
        }
        let numbering = format!("Page {page_number} of {page_count}");
        match self.settings.page_numbering {
            PageNumbering::None => {}
            PageNumbering::Header => {
                self.chrome_piece(
                    &numbering,
                    true,
                    header_baseline,
                    OverflowKind::Header,
                    &mut sink,
                )?;
            }
            PageNumbering::Footer => {
                self.chrome_piece(
                    &numbering,
                    true,
                    footer_baseline,
                    OverflowKind::Footer,
                    &mut sink,
                )?;
            }
        }
        Ok(())
    }
}

fn resolve_sheet<'a>(
    workbook: &'a Workbook,
    settings: &PrintSettings,
) -> Result<(usize, &'a Sheet), PrintPdfError> {
    match &settings.sheet_name {
        Some(name) => {
            let index = workbook.sheet_index(name).ok_or_else(|| {
                PrintPdfError::Layout(format!("worksheet {name:?} does not exist"))
            })?;
            let sheet = workbook.sheet(index).ok_or_else(|| {
                PrintPdfError::Layout(format!("worksheet {name:?} does not exist"))
            })?;
            Ok((index, sheet))
        }
        None => {
            let index = workbook.active_sheet_index();
            let sheet = workbook.active_sheet().ok_or_else(|| {
                PrintPdfError::Layout("workbook has no active worksheet".to_owned())
            })?;
            Ok((index, sheet))
        }
    }
}

fn saved_print_area(
    workbook: &Workbook,
    sheet_index: usize,
) -> Result<Option<CellRange>, PrintPdfError> {
    let mut areas = workbook
        .sheet_defined_names(sheet_index)?
        .into_iter()
        .filter(|name| name.name.eq_ignore_ascii_case("_xlnm.Print_Area"));
    let Some(area) = areas.next() else {
        return Ok(None);
    };
    // Never widen an unsupported saved selection to the entire used range.
    let unsupported = || {
        PrintPdfError::Unsupported(
            "saved print area must be one rectangle on the selected worksheet".into(),
        )
    };
    if areas.next().is_some() || area.formula.chars().count() > MAX_FORMULA_CHARS {
        return Err(unsupported());
    }
    let Ok(Expr::Reference(reference)) = &eval::parse_with_bindings(&area.formula, false) else {
        return Err(unsupported());
    };
    if reference
        .sheet
        .as_deref()
        .is_some_and(|name| workbook.sheet_index(name) != Some(sheet_index))
    {
        return Err(unsupported());
    }
    let RefShape::Cells {
        start_row,
        start_column,
        end_row,
        end_column,
    } = reference.shape
    else {
        return Err(unsupported());
    };
    Ok(Some(CellRange::new(
        CellAddr::new(start_row, start_column)?,
        CellAddr::new(end_row, end_column)?,
    )))
}

fn repeat_and_body_rows(
    print_area: CellRange,
    repeat_rows: Option<(u32, u32)>,
    hidden_rows: &BTreeSet<u32>,
) -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    let area_rows: Vec<u32> = (print_area.start().row()..=print_area.end().row())
        .filter(|row| !hidden_rows.contains(row))
        .collect();
    let repeat_vec: Vec<u32> = match repeat_rows {
        Some((first, last)) => (first..=last)
            .filter(|row| !hidden_rows.contains(row))
            .collect(),
        None => Vec::new(),
    };
    let repeat_set: BTreeSet<u32> = repeat_vec.iter().copied().collect();
    let body: Vec<u32> = area_rows
        .iter()
        .copied()
        .filter(|row| !repeat_set.contains(row))
        .collect();
    (area_rows, repeat_vec, body)
}

fn repeat_and_body_columns(
    print_area: CellRange,
    repeat_columns: Option<(u32, u32)>,
    hidden_columns: &BTreeSet<u32>,
) -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    let area_columns: Vec<u32> = (print_area.start().column()..=print_area.end().column())
        .filter(|column| !hidden_columns.contains(column))
        .collect();
    let repeat_vec: Vec<u32> = match repeat_columns {
        Some((first, last)) => (first..=last)
            .filter(|column| !hidden_columns.contains(column))
            .collect(),
        None => Vec::new(),
    };
    let repeat_set: BTreeSet<u32> = repeat_vec.iter().copied().collect();
    let body: Vec<u32> = area_columns
        .iter()
        .copied()
        .filter(|column| !repeat_set.contains(column))
        .collect();
    (area_columns, repeat_vec, body)
}

/// Lay out and render a workbook worksheet to deterministic `%PDF-1.4` bytes.
///
/// Everything is computed and validated in memory before any bytes are
/// returned; `save_new` on the result never overwrites an existing file.
pub fn export_workbook_pdf(
    workbook: &Workbook,
    settings: &PrintSettings,
) -> Result<PdfExport, PrintPdfError> {
    validate_settings(settings)?;
    let (sheet_index, sheet) = resolve_sheet(workbook, settings)?;
    let hidden_rows = sheet_hidden_rows(sheet);
    let hidden_columns = sheet_hidden_columns(sheet)?;

    let projection = PrintProjection::new(workbook, sheet_index, sheet)?;
    let print_area = match settings.area {
        Some(area) => area,
        None => match saved_print_area(workbook, sheet_index)? {
            Some(range) => range,
            None => projection.used_range(sheet)?,
        },
    };

    let area_rows_total = usize::try_from(print_area.row_count())
        .map_err(|_| PrintPdfError::LimitExceeded("print area rows overflow".to_owned()))?;
    let area_columns_total = usize::try_from(print_area.column_count())
        .map_err(|_| PrintPdfError::LimitExceeded("print area columns overflow".to_owned()))?;
    let area_cells = area_rows_total
        .checked_mul(area_columns_total)
        .ok_or_else(|| PrintPdfError::LimitExceeded("print area cell count overflow".to_owned()))?;
    if area_cells > settings.max_printed_cells {
        return Err(PrintPdfError::LimitExceeded(format!(
            "print area {}x{} = {area_cells} cells exceeds the limit of {}",
            area_rows_total, area_columns_total, settings.max_printed_cells
        )));
    }
    if let Some((first, last)) = settings.repeat_rows {
        let span = u64::from(last) - u64::from(first) + 1;
        if span > settings.max_printed_cells as u64 {
            return Err(PrintPdfError::LimitExceeded(format!(
                "repeat_rows span {span} exceeds the limit of {}",
                settings.max_printed_cells
            )));
        }
    }
    if let Some((first, last)) = settings.repeat_columns {
        let span = u64::from(last) - u64::from(first) + 1;
        if span > settings.max_printed_cells as u64 {
            return Err(PrintPdfError::LimitExceeded(format!(
                "repeat_columns span {span} exceeds the limit of {}",
                settings.max_printed_cells
            )));
        }
    }

    let repeat_visible_rows = match settings.repeat_rows {
        Some((first, last)) => count_visible(first, last, &hidden_rows),
        None => 0,
    };
    let repeat_visible_columns = match settings.repeat_columns {
        Some((first, last)) => count_visible(first, last, &hidden_columns),
        None => 0,
    };
    let area_visible_rows = count_visible(
        print_area.start().row(),
        print_area.end().row(),
        &hidden_rows,
    );
    let area_visible_columns = count_visible(
        print_area.start().column(),
        print_area.end().column(),
        &hidden_columns,
    );
    let repeat_in_area_rows = match settings.repeat_rows {
        Some((first, last)) => {
            let low = first.max(print_area.start().row());
            let high = last.min(print_area.end().row());
            count_visible(low, high, &hidden_rows)
        }
        None => 0,
    };
    let repeat_in_area_columns = match settings.repeat_columns {
        Some((first, last)) => {
            let low = first.max(print_area.start().column());
            let high = last.min(print_area.end().column());
            count_visible(low, high, &hidden_columns)
        }
        None => 0,
    };
    let body_rows_count = area_visible_rows.saturating_sub(repeat_in_area_rows);
    let body_columns_count = area_visible_columns.saturating_sub(repeat_in_area_columns);

    let (portrait_w, portrait_h) = settings.paper.dimensions();
    let (page_width, page_height) = match settings.orientation {
        Orientation::Portrait => (portrait_w, portrait_h),
        Orientation::Landscape => (portrait_h, portrait_w),
    };
    let margins = settings.margins;
    let content_width = page_width - margins.left - margins.right;
    let content_height = page_height - margins.top - margins.bottom;

    let row_breaks: BTreeSet<u32> = settings
        .row_breaks
        .iter()
        .copied()
        .filter(|row| {
            *row >= print_area.start().row()
                && *row <= print_area.end().row()
                && !hidden_rows.contains(row)
                && !settings
                    .repeat_rows
                    .is_some_and(|(first, last)| *row >= first && *row <= last)
        })
        .collect();
    let column_breaks: BTreeSet<u32> = settings
        .column_breaks
        .iter()
        .copied()
        .filter(|column| {
            *column >= print_area.start().column()
                && *column <= print_area.end().column()
                && !hidden_columns.contains(column)
                && !settings
                    .repeat_columns
                    .is_some_and(|(first, last)| *column >= first && *column <= last)
        })
        .collect();

    let (area_rows, repeat_rows_vec, body_rows) =
        repeat_and_body_rows(print_area, settings.repeat_rows, &hidden_rows);
    let (area_columns, repeat_columns_vec, body_columns) =
        repeat_and_body_columns(print_area, settings.repeat_columns, &hidden_columns);

    let pagination_input = PaginationInput {
        content_width,
        content_height,
        column_width: settings.column_width,
        row_height: settings.row_height,
        repeat_visible_columns,
        repeat_visible_rows,
        body_columns: &body_columns,
        body_rows: &body_rows,
        column_breaks: &column_breaks,
        row_breaks: &row_breaks,
    };

    let scale = match settings.scaling {
        Scaling::Percent(percent) => percent / 100.0,
        Scaling::FitToPages { wide, tall } => {
            let mut candidate = 1.0f64;
            if let Some(wide) = wide {
                candidate = candidate.min(fit_axis_scale("wide", wide, |candidate_scale| {
                    pagination_input.fit_column_chunks(candidate_scale)
                })?);
            }
            if let Some(tall) = tall {
                candidate = candidate.min(fit_axis_scale("tall", tall, |candidate_scale| {
                    pagination_input.fit_row_chunks(candidate_scale)
                })?);
            }
            candidate
        }
    };
    if !scale.is_finite() || scale < MIN_EFFECTIVE_SCALE || scale > 1_000.0 {
        return Err(PrintPdfError::Layout(format!(
            "effective scale {scale} is outside the supported range {MIN_EFFECTIVE_SCALE}..=1000"
        )));
    }
    let col_width = settings.column_width * scale;
    let row_height = settings.row_height * scale;
    let font_size = settings.font_size * scale;
    let padding = 2.0 * scale;
    if !col_width.is_finite()
        || !row_height.is_finite()
        || !font_size.is_finite()
        || col_width <= 0.0
        || row_height <= 0.0
        || font_size <= 0.0
    {
        return Err(PrintPdfError::Layout(
            "scaled metrics must be finite and positive".to_owned(),
        ));
    }

    let capacity_columns = pagination_input.column_capacity(scale)?;
    let capacity_rows = pagination_input.row_capacity(scale)?;
    let Some(row_chunk_count) = count_chunks(
        pagination_input.body_rows,
        capacity_rows,
        pagination_input.row_breaks,
        settings.max_pages,
    ) else {
        return Err(PrintPdfError::LimitExceeded(format!(
            "layout requires more than {} pages; limit is {}",
            settings.max_pages, settings.max_pages
        )));
    };
    let Some(column_chunk_count) = count_chunks(
        pagination_input.body_columns,
        capacity_columns,
        pagination_input.column_breaks,
        settings.max_pages,
    ) else {
        return Err(PrintPdfError::LimitExceeded(format!(
            "layout requires more than {} pages; limit is {}",
            settings.max_pages, settings.max_pages
        )));
    };
    let page_count = row_chunk_count
        .checked_mul(column_chunk_count)
        .ok_or_else(|| PrintPdfError::LimitExceeded("page count overflow".to_owned()))?;
    if page_count == 0 || page_count > settings.max_pages {
        return Err(PrintPdfError::LimitExceeded(format!(
            "layout requires {page_count} pages; limit is {}",
            settings.max_pages
        )));
    }
    let rendered_rows = row_chunk_count
        .checked_mul(repeat_visible_rows)
        .and_then(|rows| rows.checked_add(body_rows_count))
        .ok_or_else(|| PrintPdfError::LimitExceeded("rendered row count overflow".to_owned()))?;
    let rendered_columns = column_chunk_count
        .checked_mul(repeat_visible_columns)
        .and_then(|columns| columns.checked_add(body_columns_count))
        .ok_or_else(|| PrintPdfError::LimitExceeded("rendered column count overflow".to_owned()))?;
    let rendered_cells = rendered_rows
        .checked_mul(rendered_columns)
        .ok_or_else(|| PrintPdfError::LimitExceeded("rendered cell count overflow".to_owned()))?;
    if rendered_cells > settings.max_printed_cells {
        return Err(PrintPdfError::LimitExceeded(format!(
            "layout renders {rendered_cells} grid cells; limit is {}",
            settings.max_printed_cells
        )));
    }

    let Pagination {
        column_chunks,
        row_chunks,
        ..
    } = pagination_input.paginate(scale)?;

    let context = LayoutContext {
        projection: &projection,
        sheet,
        settings,
        page_height,
        content_left: margins.left,
        content_right: page_width - margins.right,
        content_top: page_height - margins.top,
        content_bottom: margins.bottom,
        col_width,
        row_height,
        font_size,
        padding,
    };

    let mut page_contents: Vec<Vec<u8>> = Vec::with_capacity(page_count);
    let mut overflows: Vec<OverflowDiagnostic> = Vec::new();
    let mut formula_cells: BTreeSet<CellAddr> = BTreeSet::new();
    let mut printed_cells = 0usize;
    let mut total_grid_cells = 0usize;
    for column_chunk in &column_chunks {
        let mut page_columns: Vec<u32> =
            Vec::with_capacity(repeat_columns_vec.len().saturating_add(column_chunk.len()));
        page_columns.extend(repeat_columns_vec.iter().copied());
        page_columns.extend(column_chunk.iter().copied());
        for row_chunk in &row_chunks {
            let page_number = page_contents.len() + 1;
            let mut page_rows: Vec<u32> =
                Vec::with_capacity(repeat_rows_vec.len().saturating_add(row_chunk.len()));
            page_rows.extend(repeat_rows_vec.iter().copied());
            page_rows.extend(row_chunk.iter().copied());
            let grid_cells = page_rows.len().saturating_mul(page_columns.len());
            total_grid_cells = total_grid_cells.saturating_add(grid_cells);
            if total_grid_cells > settings.max_printed_cells {
                return Err(PrintPdfError::LimitExceeded(format!(
                    "rendered grid cells {total_grid_cells} exceed the limit of {}",
                    settings.max_printed_cells
                )));
            }
            let build = context.build_page(page_number, page_count, &page_columns, &page_rows)?;
            printed_cells = printed_cells.saturating_add(build.printed_cells);
            overflows.extend(build.overflows);
            formula_cells.extend(build.formula_cells);
            page_contents.push(build.content);
        }
    }

    let rendered_rows: BTreeSet<u32> = area_rows
        .iter()
        .copied()
        .chain(repeat_rows_vec.iter().copied())
        .collect();
    let rendered_columns: BTreeSet<u32> = area_columns
        .iter()
        .copied()
        .chain(repeat_columns_vec.iter().copied())
        .collect();
    let excluded = |address: CellAddr| {
        !rendered_rows.contains(&address.row()) || !rendered_columns.contains(&address.column())
    };
    let mut excluded_cells = 0usize;
    for (address, cell) in sheet.cells() {
        if cell.value.is_empty() && cell.formula.is_none() {
            continue;
        }
        if excluded(address) {
            excluded_cells += 1;
        }
    }
    let pivot_cells = projection
        .pivots
        .iter()
        .flat_map(|(_, snapshot)| &snapshot.display)
        .map(|(&address, value)| (address, value));
    for (address, value) in pivot_cells.chain(projection.spill_followers()) {
        if !value.is_empty()
            && excluded(address)
            && sheet
                .cell(address)
                .is_none_or(|cell| cell.value.is_empty() && !cell.is_formula())
        {
            excluded_cells += 1;
        }
    }

    let relevant_hidden_rows = |row: &u32| {
        (*row >= print_area.start().row() && *row <= print_area.end().row())
            || settings
                .repeat_rows
                .is_some_and(|(first, last)| *row >= first && *row <= last)
    };
    let relevant_hidden_columns = |column: &u32| {
        (*column >= print_area.start().column() && *column <= print_area.end().column())
            || settings
                .repeat_columns
                .is_some_and(|(first, last)| *column >= first && *column <= last)
    };
    let hidden_rows_vec: Vec<u32> = hidden_rows
        .iter()
        .copied()
        .filter(relevant_hidden_rows)
        .collect();
    let hidden_columns_vec: Vec<u32> = hidden_columns
        .iter()
        .copied()
        .filter(relevant_hidden_columns)
        .collect();

    let source_binding = match &settings.source_binding {
        Some(binding) => binding.clone(),
        None => SourceBinding {
            label: None,
            revision: None,
            sha256: compute_source_digest(SourceDigestInput {
                projection: &projection,
                sheet_name: sheet.name(),
                settings,
                print_area,
                hidden_rows: &hidden_rows,
                hidden_columns: &hidden_columns,
                row_breaks: &row_breaks,
                column_breaks: &column_breaks,
            }),
        },
    };
    let bytes = build_pdf(
        &page_contents,
        page_width,
        page_height,
        sheet.name(),
        &source_binding,
    )?;
    let diagnostics = PrintDiagnostics {
        sheet_name: sheet.name().to_owned(),
        page_count: page_contents.len(),
        page_width,
        page_height,
        effective_scale: scale,
        print_area,
        printed_cells,
        excluded_cells,
        hidden_rows: hidden_rows_vec,
        hidden_columns: hidden_columns_vec,
        formula_cells: formula_cells.into_iter().collect(),
        overflows,
        source_binding: source_binding.clone(),
    };
    Ok(PdfExport {
        bytes,
        diagnostics,
        source_binding,
    })
}

#[cfg(test)]
mod tests {
    use super::{hex_lower, Sha256};

    #[test]
    fn sha256_matches_known_vectors() {
        let empty = Sha256::new().finalize();
        assert_eq!(
            hex_lower(&empty),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut abc = Sha256::new();
        abc.update(b"abc");
        assert_eq!(
            hex_lower(&abc.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut two_blocks = Sha256::new();
        two_blocks.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            hex_lower(&two_blocks.finalize()),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use crate::date::ExcelDate;
    use crate::error::Error as SpreadsheetError;
    use crate::format::{CellFormat, HorizontalAlignment, Rgb, VerticalAlignment};
    use crate::model::Workbook;
    use crate::value::CellValue;
    use std::collections::BTreeSet;
    use std::error::Error as _;

    fn a1(text: &str) -> CellAddr {
        CellAddr::from_a1(text).expect("test A1 address")
    }

    fn workbook() -> Workbook {
        Workbook::with_sheet_name("Sheet1").expect("test workbook")
    }

    fn settings() -> PrintSettings {
        PrintSettings {
            sheet_name: Some("Sheet1".to_owned()),
            page_numbering: PageNumbering::None,
            ..PrintSettings::default()
        }
    }

    fn exported(workbook: &Workbook, settings: &PrintSettings) -> PdfExport {
        export_workbook_pdf(workbook, settings).expect("test PDF export")
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    fn pagination<'a>(
        breaks: &'a BTreeSet<u32>,
        body_columns: &'a [u32],
        body_rows: &'a [u32],
        repeat_columns: usize,
        repeat_rows: usize,
        column_width: f64,
        row_height: f64,
    ) -> PaginationInput<'a> {
        PaginationInput {
            content_width: 500.0,
            content_height: 700.0,
            column_width,
            row_height,
            repeat_visible_columns: repeat_columns,
            repeat_visible_rows: repeat_rows,
            body_columns,
            body_rows,
            column_breaks: breaks,
            row_breaks: breaks,
        }
    }

    #[test]
    fn error_display_source_and_conversions_cover_every_variant() {
        let whole = CsvDiagnostic {
            row: 0,
            column: 0,
            kind: CsvDiagnosticKind::Encoding,
            message: "whole input".to_owned(),
        };
        assert_eq!(whole.to_string(), "CSV input: whole input");
        let located = CsvDiagnostic {
            row: 2,
            column: 3,
            kind: CsvDiagnosticKind::Syntax,
            message: "bad field".to_owned(),
        };
        assert_eq!(located.to_string(), "CSV row 2, column 3: bad field");
        assert_eq!(
            PrintPdfError::Csv(located.clone()).to_string(),
            located.to_string()
        );
        assert_eq!(
            PrintPdfError::Invalid("bad".to_owned()).to_string(),
            "invalid print/import input: bad"
        );
        assert_eq!(
            PrintPdfError::Unsupported("macro".to_owned()).to_string(),
            "unsupported print/import content (keep the original): macro"
        );
        let cell_text = PrintPdfError::UnsupportedText {
            sheet: "Sheet1".to_owned(),
            cell: Some(a1("B2")),
            character: '中',
        };
        let cell_message = cell_text.to_string();
        assert!(cell_message.contains("character U+4E2D"), "{cell_message}");
        assert!(cell_message.contains("cell B2"), "{cell_message}");
        let header_text = PrintPdfError::UnsupportedText {
            sheet: "Sheet1".to_owned(),
            cell: None,
            character: '中',
        };
        let header_message = header_text.to_string();
        assert!(
            header_message.contains("header/footer text"),
            "{header_message}"
        );
        assert_eq!(
            PrintPdfError::LimitExceeded("too many".to_owned()).to_string(),
            "print/import limit exceeded: too many"
        );
        assert_eq!(
            PrintPdfError::Layout("broken".to_owned()).to_string(),
            "print layout error: broken"
        );
        assert_eq!(
            PrintPdfError::Pdf("bad xref".to_owned()).to_string(),
            "PDF writer error: bad xref"
        );
        assert_eq!(
            PrintPdfError::Conflict("exists".to_owned()).to_string(),
            "PDF save conflict: exists"
        );
        let io = PrintPdfError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
        assert_eq!(io.to_string(), "PDF I/O error: missing");
        assert_eq!(
            io.source().map(|error| error.to_string()),
            Some("missing".to_owned())
        );
        for error in [
            PrintPdfError::Csv(located),
            PrintPdfError::Invalid("x".to_owned()),
            PrintPdfError::Unsupported("x".to_owned()),
            PrintPdfError::LimitExceeded("x".to_owned()),
            PrintPdfError::Layout("x".to_owned()),
            PrintPdfError::Pdf("x".to_owned()),
            PrintPdfError::Conflict("x".to_owned()),
        ] {
            assert!(error.source().is_none(), "non-I/O error has no source");
        }

        let from_io: PrintPdfError =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied").into();
        assert!(matches!(from_io, PrintPdfError::Io(_)));
        assert_eq!(from_io.to_string(), "PDF I/O error: denied");

        let converted_invalid: PrintPdfError =
            SpreadsheetError::Invalid("bad package".to_owned()).into();
        assert_eq!(
            converted_invalid.to_string(),
            "invalid print/import input: bad package"
        );
        let converted_unsupported: PrintPdfError =
            SpreadsheetError::Unsupported("macro".to_owned()).into();
        assert_eq!(
            converted_unsupported.to_string(),
            "unsupported print/import content (keep the original): macro"
        );
        let converted_limit: PrintPdfError =
            SpreadsheetError::LimitExceeded("too many".to_owned()).into();
        assert_eq!(
            converted_limit.to_string(),
            "print/import limit exceeded: too many"
        );
        let converted_conflict: PrintPdfError =
            SpreadsheetError::Conflict("exists".to_owned()).into();
        assert_eq!(converted_conflict.to_string(), "PDF save conflict: exists");
        let converted_io: PrintPdfError =
            SpreadsheetError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "gone")).into();
        assert_eq!(converted_io.to_string(), "PDF I/O error: gone");
    }

    #[test]
    fn csv_options_fallback_and_zero_bounds_are_validated() {
        let fallback = CsvOptions::fallback(b';');
        assert_eq!(fallback, CsvOptions::semicolon());
        assert_eq!(fallback.delimiter, b';');
        assert!(fallback.has_header);
        assert!(!fallback.allow_ragged);
        assert!(!fallback.allow_formulas);
        assert_eq!(fallback.max_rows, 10_000);
        assert_eq!(fallback.max_columns, 1_000);
        assert_eq!(fallback.max_field_chars, 32_767);
        assert_eq!(fallback.max_input_bytes, 64 * 1024 * 1024);
        assert!(fallback.column_types.is_empty());

        let mut bad_rows = CsvOptions::comma();
        bad_rows.max_rows = 0;
        let mut bad_columns = CsvOptions::comma();
        bad_columns.max_columns = 0;
        let mut bad_field = CsvOptions::comma();
        bad_field.max_field_chars = 0;
        let mut bad_input = CsvOptions::comma();
        bad_input.max_input_bytes = 0;
        for (options, expected) in [
            (bad_rows, "max_rows must be at least 1"),
            (bad_columns, "max_columns must be at least 1"),
            (bad_field, "max_field_chars must be at least 1"),
            (bad_input, "max_input_bytes must be at least 1"),
        ] {
            let error = parse_csv(b"a\n1\n", &options).expect_err("zero bound must be rejected");
            match error {
                PrintPdfError::Invalid(message) => assert_eq!(message, expected),
                other => panic!("expected Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn csv_to_workbook_skips_empty_headers_and_empty_cells() {
        assert_eq!(CellKind::Empty.into_column_kind(), ColumnKind::Empty);
        let import = parse_csv(b",h2\n,abc\n", &CsvOptions::comma()).expect("CSV parses");
        assert_eq!(import.headers, vec!["", "h2"]);
        let workbook = import.to_workbook("Import").expect("workbook builds");
        assert!(workbook.cell(0, a1("A1")).is_none());
        assert!(workbook.cell(0, a1("A2")).is_none());
        assert_eq!(
            workbook.cell(0, a1("B1")).map(|cell| cell.value.clone()),
            Some(CellValue::Text("h2".to_owned()))
        );
        assert_eq!(
            workbook.cell(0, a1("B2")).map(|cell| cell.value.clone()),
            Some(CellValue::Text("abc".to_owned()))
        );
        assert_eq!(workbook.sheet(0).expect("sheet").cell_count(), 2);
    }

    #[test]
    fn csv_encoding_error_after_quoted_record_counts_each_line_ending_once() {
        for ending in ["\r", "\r\n", "\n"] {
            let mut bytes = format!("\"a,b\"{ending},").into_bytes();
            bytes.push(0xff);
            assert!(matches!(
                parse_csv(&bytes, &CsvOptions::comma()),
                Err(PrintPdfError::Csv(CsvDiagnostic {
                    kind: CsvDiagnosticKind::Encoding,
                    row: 2,
                    column: 2,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn utf16_unpaired_surrogate_is_reported_with_row_and_column() {
        let bytes = [0xFF, 0xFE, b'a', 0, b'\n', 0, 0x00, 0xD8];
        let error = parse_csv(&bytes, &CsvOptions::comma())
            .expect_err("unpaired surrogate must be rejected");
        match error {
            PrintPdfError::Csv(diagnostic) => {
                assert_eq!(diagnostic.kind, CsvDiagnosticKind::Encoding);
                assert_eq!(diagnostic.row, 2);
                assert_eq!(diagnostic.column, 1);
                assert!(
                    diagnostic.message.contains("0xD800"),
                    "{}",
                    diagnostic.message
                );
            }
            other => panic!("expected CSV Encoding diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn csv_reports_the_unicode_character_after_a_closing_quote() {
        let input = "a,b\n1,\"x\"界\n";
        assert!(matches!(
            parse_csv(input.as_bytes(), &CsvOptions::comma()),
            Err(PrintPdfError::Csv(CsvDiagnostic {
                row: 2,
                column: 2,
                kind: CsvDiagnosticKind::UnexpectedCharacter,
                message,
            })) if message.contains('界')
        ));
    }

    #[test]
    fn parse_field_terminators_quotes_and_line_endings_are_covered() {
        let comma = CsvOptions::comma();
        let no_header = CsvOptions::comma().with_header(false);

        let at_eof = parse_csv(b"h", &comma).expect("single field EOF");
        assert_eq!(at_eof.headers, vec!["h"]);
        assert!(at_eof.rows.is_empty());

        let trailing_delimiter =
            parse_csv(b"a,", &no_header).expect("trailing delimiter ends at EOF");
        assert_eq!(trailing_delimiter.rows[0].cells.len(), 2);
        assert_eq!(trailing_delimiter.rows[0].cells[0].raw, "a");
        assert_eq!(trailing_delimiter.rows[0].cells[1].raw, "");
        assert_eq!(trailing_delimiter.rows[0].cells[1].kind, CellKind::Empty);

        let quoted_eof = parse_csv(b"\"abc\"", &no_header).expect("quoted field at EOF");
        assert_eq!(quoted_eof.rows[0].cells[0].raw, "abc");

        let quoted_cr = parse_csv(b"\"a\rb\"", &no_header).expect("quoted lone CR");
        assert_eq!(quoted_cr.rows[0].cells[0].raw, "a\nb");
        let quoted_crlf = parse_csv(b"\"a\r\nb\"", &no_header).expect("quoted CRLF");
        assert_eq!(quoted_crlf.rows[0].cells[0].raw, "a\nb");

        let quoted_cr_after =
            parse_csv(b"\"a\"\r\"b\"\r", &no_header).expect("quoted CR terminator without LF");
        assert_eq!(quoted_cr_after.rows.len(), 2);
        assert_eq!(quoted_cr_after.rows[0].cells[0].raw, "a");
        assert_eq!(quoted_cr_after.rows[1].cells[0].raw, "b");
        let quoted_crlf_after =
            parse_csv(b"\"a\"\r\n\"b\"\r\n", &no_header).expect("quoted CRLF terminator");
        assert_eq!(quoted_crlf_after.rows.len(), 2);

        let unquoted_cr = parse_csv(b"a\rb\r", &no_header).expect("unquoted lone CR");
        assert_eq!(unquoted_cr.rows.len(), 2);
        assert_eq!(unquoted_cr.rows[0].cells[0].raw, "a");
        assert_eq!(unquoted_cr.rows[1].cells[0].raw, "b");
        let unquoted_crlf = parse_csv(b"a\r\nb\r\n", &no_header).expect("unquoted CRLF");
        assert_eq!(unquoted_crlf.rows.len(), 2);

        let bytes = [0xFFu8];
        let mut index = 0usize;
        let field = parse_field(&bytes, &mut index, &comma, 1, 1);
        let field_error = field.err().expect("invalid UTF-8 field must fail");
        match field_error {
            PrintPdfError::Csv(diagnostic) => {
                assert_eq!(diagnostic.kind, CsvDiagnosticKind::Encoding);
                assert_eq!(diagnostic.row, 1);
                assert_eq!(diagnostic.column, 1);
                assert!(
                    diagnostic.message.contains("not valid UTF-8"),
                    "{}",
                    diagnostic.message
                );
            }
            other => panic!("expected invalid UTF-8 field error, got {other:?}"),
        }
    }

    #[test]
    fn numeric_and_date_scanners_cover_non_numbers_boundaries_and_boolean_false() {
        assert!(matches!(parse_numeric_text(""), NumericText::NotNumber));
        assert!(matches!(parse_numeric_text("12."), NumericText::NotNumber));
        assert!(matches!(parse_numeric_text("abc"), NumericText::NotNumber));
        assert!(matches!(parse_numeric_text("1e"), NumericText::NotNumber));
        assert!(matches!(parse_numeric_text("1e-"), NumericText::NotNumber));
        assert!(matches!(
            parse_numeric_text("9007199254740992"),
            NumericText::PrecisionLost
        ));
        assert!(matches!(
            parse_numeric_text("1e999"),
            NumericText::PrecisionLost
        ));
        assert!(matches!(
            parse_numeric_text("-9007199254740991"),
            NumericText::Integer(-9_007_199_254_740_991)
        ));
        assert!(matches!(
            parse_numeric_text("1.25e2"),
            NumericText::Decimal(_)
        ));
        assert!(matches!(
            parse_numeric_text("1.25e+2"),
            NumericText::Decimal(_)
        ));
        assert!(matches!(
            parse_numeric_text("1.25e-2"),
            NumericText::Decimal(_)
        ));

        assert_eq!(parse_iso_date("20a4-01-01"), None);
        assert_eq!(parse_iso_date("2026-12-23X12:30:00"), None);
        assert_eq!(parse_iso_date("2026-12-23 12-30-00"), None);
        assert_eq!(parse_iso_date("2026-12-23 12"), None);
        assert_eq!(parse_iso_date("2026-12-23 12:30:00 "), None);
        let datetime = parse_iso_date("2026-12-23T12:30:00").expect("valid datetime");
        assert_eq!(datetime.to_ymd_hms(), Some((2026, 12, 23, 12, 30, 0)));
        assert!(is_suspicious_literal("\tplain"));
        assert!(!is_suspicious_literal("plain"));

        let boolean = parse_csv(
            b"flag\nFALSE\n",
            &CsvOptions::comma().with_column_types(vec![ColumnType::Boolean]),
        )
        .expect("boolean false parses");
        assert_eq!(boolean.rows[0].cells[0].value, CellValue::Boolean(false));

        let mut overflow = CsvOptions::comma();
        overflow.max_rows = usize::MAX;
        let error = parse_csv(b"h\n1\n", &overflow).expect_err("row count overflow");
        match error {
            PrintPdfError::LimitExceeded(message) => {
                assert_eq!(message, "CSV row limit overflow");
            }
            other => panic!("expected LimitExceeded, got {other:?}"),
        }
    }

    #[test]
    fn cell_range_contains_checks_all_four_bounds() {
        let range = CellRange::parse("B2:D4").expect("range");
        assert!(range.contains(a1("B2")));
        assert!(range.contains(a1("D4")));
        assert!(range.contains(a1("C3")));
        assert!(!range.contains(a1("A1")));
        assert!(!range.contains(a1("E4")));
        assert!(!range.contains(a1("A3")));
        assert!(!range.contains(a1("C5")));
    }

    #[test]
    fn save_new_relative_path_and_temp_name_collisions_fail_closed() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, a1("A1"), CellValue::Text("x".to_owned()))
            .expect("set cell");
        let result = exported(&workbook, &settings());

        let nul_error = result
            .save_new(std::path::Path::new("bad\0name.pdf"))
            .expect_err("embedded NUL path must fail");
        assert!(matches!(nul_error, PrintPdfError::Io(_)), "{nul_error:?}");

        let empty_error = result
            .save_new(std::path::Path::new(""))
            .expect_err("empty destination must fail");
        match &empty_error {
            PrintPdfError::Conflict(message) => {
                assert!(message.contains("no file name"), "{message}");
            }
            other => panic!("expected Conflict without file name, got {other:?}"),
        }

        let relative_name = format!("print-pdf-coverage-{}-relative.pdf", std::process::id());
        let relative = std::path::PathBuf::from(&relative_name);
        let _ = std::fs::remove_file(&relative);
        let saved = result.save_new(&relative);
        let saved_bytes = std::fs::read(&relative);
        let _ = std::fs::remove_file(&relative);
        saved.expect("relative path without a parent component saves");
        assert_eq!(saved_bytes.expect("relative bytes"), result.bytes);

        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("report.pdf");
        let occupied = directory
            .path()
            .join(format!(".report.pdf.{}.0.tmp", std::process::id()));
        std::fs::write(&occupied, b"occupied").expect("seed colliding temp");
        result
            .save_new(&target)
            .expect("save skips colliding temp attempt");
        assert_eq!(std::fs::read(&target).expect("saved bytes"), result.bytes);
        assert_eq!(
            std::fs::read(&occupied).expect("collision preserved"),
            b"occupied"
        );

        let blocked = directory.path().join("blocked.pdf");
        for attempt in 0..64u32 {
            let candidate = directory.path().join(format!(
                ".blocked.pdf.{}.{}.tmp",
                std::process::id(),
                attempt
            ));
            std::fs::write(candidate, b"x").expect("seed blocking temp");
        }
        let error = result
            .save_new(&blocked)
            .expect_err("exhausted temp names must fail closed");
        match error {
            PrintPdfError::Io(inner) => {
                assert_eq!(inner.kind(), std::io::ErrorKind::AlreadyExists);
            }
            other => panic!("expected Io AlreadyExists, got {other:?}"),
        }
        assert!(!blocked.exists());

        let long_name = format!("{}.pdf", "a".repeat(250));
        let long_target = directory.path().join(long_name);
        #[cfg(windows)]
        let long_target = std::path::PathBuf::from(format!(r"\\?\{}", long_target.display()));
        let error = result
            .save_new(&long_target)
            .expect_err("overlong temp file name must fail closed");
        assert!(matches!(error, PrintPdfError::Io(_)), "{error:?}");
    }

    #[test]
    fn validate_settings_rejects_non_finite_negative_and_zero_margins() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, a1("A1"), CellValue::Text("x".to_owned()))
            .expect("set cell");
        let base = settings();
        let bad = |settings: PrintSettings| -> PrintPdfError {
            export_workbook_pdf(&workbook, &settings).expect_err("invalid settings must fail")
        };

        for (left, expected) in [
            (f64::NAN, "margin left must be a finite non-negative number"),
            (-0.5, "margin left must be a finite non-negative number"),
        ] {
            let error = bad(PrintSettings {
                margins: Margins {
                    left,
                    ..Margins::default()
                },
                ..base.clone()
            });
            match error {
                PrintPdfError::Layout(message) => {
                    assert!(message.contains(expected), "{message}");
                }
                other => panic!("expected Layout error, got {other:?}"),
            }
        }

        let vertical = bad(PrintSettings {
            margins: Margins {
                top: 500.0,
                bottom: 400.0,
                header: 18.0,
                footer: 18.0,
                ..Margins::default()
            },
            ..base.clone()
        });
        match vertical {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "top and bottom margins leave no vertical content area"
                );
            }
            other => panic!("expected vertical margin Layout error, got {other:?}"),
        }

        let footer = bad(PrintSettings {
            margins: Margins {
                footer: 0.0,
                ..Margins::default()
            },
            footer_template: Some("footer".to_owned()),
            ..base.clone()
        });
        match footer {
            PrintPdfError::Layout(message) => {
                assert_eq!(message, "footer content requires a positive footer margin");
            }
            other => panic!("expected footer margin Layout error, got {other:?}"),
        }
    }

    #[test]
    fn pdf_omits_imported_hidden_rows_and_prefixed_columns() -> Result<(), PrintPdfError> {
        let mut book = workbook();
        for (addr, text) in [
            ("A1", "Visible"),
            ("B1", "HiddenLeft"),
            ("D1", "HiddenRight"),
            ("A2", "HiddenRow"),
        ] {
            book.set_cell_value(0, a1(addr), CellValue::Text(text.into()))?;
        }
        let sheet = &mut book.sheets[0];
        sheet.rows.entry(2).or_default().open = "<row hidden='on'>".into();
        sheet
            .layout
            .root_attrs
            .push(("xmlns:x".into(), crate::xml::MAIN_NS.into()));
        sheet.layout.before_data.push((
            "cols".into(),
            "<x:cols><x:col min='1' max='1' hidden='off'/>\
             <x:col min='2' max='3' hidden=' ON '/>\
             <x:col min='3' max='4' hidden='true'/></x:cols>"
                .into(),
        ));
        let imported = Workbook::from_bytes(&book.to_bytes()?)?;
        let pdf = exported(&imported, &settings());
        assert_eq!(pdf.diagnostics.hidden_rows, [2]);
        assert_eq!(pdf.diagnostics.hidden_columns, [2, 3, 4]);
        assert_eq!(pdf.diagnostics.printed_cells, 1);
        assert_eq!(pdf.diagnostics.excluded_cells, 3);
        assert!(contains(&pdf.bytes, b"(Visible) Tj"));
        assert!(!contains(&pdf.bytes, b"Hidden"));
        Ok(())
    }

    #[test]
    fn pdf_rejects_malformed_column_visibility() {
        for xml in [
            "<cols><col hidden='1' min='1' max='1'",
            "<cols><col hidden='maybe' min='1' max='1'/></cols>",
            "<cols><col hidden='1' min='4'/></cols>",
            "<cols><col hidden='1' min='1' max='16385'/></cols>",
            "<cols><col hidden='1' min='0' max='1'/></cols>",
            "<cols><col hidden='1' min='4' max='2'/></cols>",
        ] {
            let mut book = workbook();
            book.sheets[0]
                .layout
                .before_data
                .push(("cols".into(), xml.into()));
            assert!(export_workbook_pdf(&book, &settings()).is_err(), "{xml}");
        }
    }

    #[test]
    fn count_chunks_ignores_breaks_not_present_in_items() {
        let breaks = BTreeSet::from([99u32]);
        assert_eq!(count_chunks(&[1, 2, 3], 2, &breaks, 10), Some(2));
        let empty_breaks = BTreeSet::new();
        assert_eq!(count_chunks(&[], 2, &empty_breaks, 1), Some(1));
        assert_eq!(count_chunks(&[], 2, &empty_breaks, 0), None);
        assert_eq!(
            count_chunks(&[1, 2, 3], 2, &BTreeSet::from([3u32]), 10),
            Some(2)
        );
    }

    #[test]
    fn pagination_capacity_and_fit_checks_report_layout_errors() {
        let breaks = BTreeSet::new();
        let empty: [u32; 0] = [];
        let one = [1u32];
        let two = [2u32];

        let repeated_columns = pagination(&breaks, &two, &one, 5, 0, 100.0, 20.0);
        match repeated_columns
            .column_capacity(1.0)
            .expect_err("repeated columns fill page width")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "repeated columns occupy the full page width; no room for body columns"
                );
            }
            other => panic!("expected Layout error, got {other:?}"),
        }

        let empty_board = pagination(&breaks, &one, &empty, 0, 0, 100.0, 20.0);
        assert_eq!(empty_board.row_capacity(1.0).expect("empty rows"), 1);

        let repeated_rows = pagination(&breaks, &one, &two, 0, 36, 100.0, 20.0);
        match repeated_rows
            .row_capacity(1.0)
            .expect_err("repeated rows fill page height")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "repeated rows occupy the full page height; no room for body rows"
                );
            }
            other => panic!("expected Layout error, got {other:?}"),
        }

        let fit_empty_too_tall = pagination(&breaks, &one, &empty, 0, 36, 100.0, 20.0);
        match fit_empty_too_tall
            .fit_row_chunks(1.0)
            .expect_err("repeated rows exceed page height")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "repeated rows exceed the page height at this scale"
                );
            }
            other => panic!("expected Layout error, got {other:?}"),
        }
        let fit_empty = pagination(&breaks, &one, &empty, 0, 1, 100.0, 20.0);
        assert_eq!(fit_empty.fit_row_chunks(1.0).expect("fits"), 1);

        let fit_repeated = pagination(&breaks, &one, &two, 0, 36, 100.0, 20.0);
        match fit_repeated
            .fit_row_chunks(1.0)
            .expect_err("repeated rows fill fit height")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "repeated rows occupy the full page height; no room for body rows"
                );
            }
            other => panic!("expected Layout error, got {other:?}"),
        }

        let fit_tiny_body = pagination(&breaks, &one, &one, 0, 0, 100.0, 20.0);
        match fit_tiny_body
            .fit_row_chunks(100.0)
            .expect_err("body row does not fit at scale")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(message, "a body row does not fit on the page at this scale");
            }
            other => panic!("expected Layout error, got {other:?}"),
        }

        let fit_empty_columns_too_wide = pagination(&breaks, &empty, &one, 6, 0, 100.0, 20.0);
        match fit_empty_columns_too_wide
            .fit_column_chunks(1.0)
            .expect_err("repeated columns exceed fit width")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "repeated columns exceed the page width at this scale"
                );
            }
            other => panic!("expected Layout error, got {other:?}"),
        }
        let fit_columns_ok = pagination(&breaks, &empty, &one, 1, 0, 100.0, 20.0);
        assert_eq!(fit_columns_ok.fit_column_chunks(1.0).expect("fits"), 1);
        let fit_column_too_wide = pagination(&breaks, &one, &one, 0, 0, 100.0, 20.0);
        match fit_column_too_wide
            .fit_column_chunks(10.0)
            .expect_err("column does not fit at scale")
        {
            PrintPdfError::Layout(message) => {
                assert_eq!(
                    message,
                    "a body column does not fit on the page at this scale"
                );
            }
            other => panic!("expected Layout error, got {other:?}"),
        }
    }

    #[test]
    fn alignment_number_date_and_display_cell_edge_cases() {
        assert!(matches!(
            cell_alignment(Some(HorizontalAlignment::Left), false),
            HorizontalCellAlignment::Left
        ));
        assert!(matches!(
            cell_alignment(Some(HorizontalAlignment::Justify), false),
            HorizontalCellAlignment::Left
        ));
        assert!(matches!(
            cell_alignment(Some(HorizontalAlignment::Right), true),
            HorizontalCellAlignment::Right
        ));
        for alignment in [
            HorizontalAlignment::Center,
            HorizontalAlignment::CenterContinuous,
            HorizontalAlignment::Distributed,
            HorizontalAlignment::Fill,
        ] {
            assert!(
                matches!(
                    cell_alignment(Some(alignment), false),
                    HorizontalCellAlignment::Center
                ),
                "alignment {alignment:?} must center"
            );
        }
        assert!(matches!(
            cell_alignment(None, true),
            HorizontalCellAlignment::Right
        ));
        assert!(matches!(
            cell_alignment(None, false),
            HorizontalCellAlignment::Left
        ));

        assert_eq!(format_number(0.0), "0");
        assert_eq!(format_number(-0.0), "0");
        assert_eq!(format_number(42.0), "42");
        assert_eq!(format_number(1.5), "1.5");

        let date = ExcelDate::from_ymd(2026, 12, 23).expect("date");
        assert_eq!(format_date(date), "2026-12-23");
        let datetime = ExcelDate::from_ymd_hms(2026, 12, 23, 12, 30, 5).expect("datetime");
        assert_eq!(format_date(datetime), "2026-12-23 12:30:05");
        let serial_only = ExcelDate::from_serial(60.0).expect("serial 60");
        assert_eq!(format_date(serial_only), "60");

        let display = |value| display_cell(&value, format_number);
        assert_eq!(display(CellValue::Empty), None);
        assert_eq!(display(CellValue::Text(String::new())), None);
        assert_eq!(display(CellValue::Number(0.0)), Some(("0".into(), true)));
        assert_eq!(
            display(CellValue::Boolean(false)),
            Some(("FALSE".into(), false))
        );
    }

    #[test]
    fn pdf_respects_formula_freshness_and_show_formulas() -> Result<(), PrintPdfError> {
        let mut book = workbook();
        book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
        book.set_formula(0, a1("B1"), "A1*3")?;
        assert!(contains(&exported(&book, &settings()).bytes, b"(=A1*3) Tj"));
        book.recalculate()?;
        let pdf = exported(&book, &settings());
        assert!(contains(&pdf.bytes, b"(6) Tj"));
        assert!(!contains(&pdf.bytes, b"=A1*3"));
        assert_eq!(pdf.diagnostics.formula_cells, [a1("B1")]);

        book.sheets[0].layout.before_data.push((
            "sheetViews".into(),
            r#"<sheetViews><sheetView workbookViewId="0" showFormulas="1"/></sheetViews>"#.into(),
        ));
        let sources = exported(&book, &settings());
        assert!(contains(&sources.bytes, b"(=A1*3) Tj"));
        assert_ne!(pdf.source_binding, sources.source_binding);
        book.sheets[0].layout.before_data.pop();
        book.set_cell_value(0, a1("A1"), CellValue::Number(4.0))?;
        let stale = exported(&book, &settings());
        assert!(contains(&stale.bytes, b"(=A1*3) Tj"));
        assert!(!contains(&stale.bytes, b"(6) Tj"));
        Ok(())
    }

    #[test]
    fn pdf_projects_fresh_spills_into_bounds_text_and_binding() -> Result<(), PrintPdfError> {
        let mut book = workbook();
        book.set_formula(0, a1("A1"), "SEQUENCE(2,3)")?;
        book.set_number_format(0, a1("B1"), "0.00")?;
        book.recalculate()?;
        let full = CellRange::parse("A1:C2")?;
        let pdf = exported(&book, &settings());
        assert_eq!(pdf.diagnostics.print_area, full);
        assert_eq!(pdf.diagnostics.printed_cells, 6);
        assert_eq!(pdf.diagnostics.excluded_cells, 0);
        assert_eq!(pdf.diagnostics.formula_cells, [a1("A1")]);
        for text in ["1", "2.00", "3", "4", "5", "6"] {
            assert!(contains(&pdf.bytes, format!("({text}) Tj").as_bytes()));
        }
        let mut print = PrintSettings {
            area: Some(full),
            ..settings()
        };
        assert_eq!(exported(&book, &print).bytes, pdf.bytes);
        print.area = Some(CellRange::parse("C2")?);
        let last = exported(&book, &print);
        assert_eq!(last.diagnostics.printed_cells, 1);
        assert_eq!(last.diagnostics.excluded_cells, 5);
        assert!(contains(&last.bytes, b"(6) Tj"));

        // Isolate a follower change with identical formula, anchor cache and area.
        book.calc
            .spill
            .ghost_values
            .insert((0, a1("C2")), CellValue::Number(7.0));
        let changed = exported(&book, &print);
        assert_ne!(last.source_binding, changed.source_binding);
        assert!(contains(&changed.bytes, b"(7) Tj"));
        Ok(())
    }

    #[test]
    fn pdf_hides_spill_followers_in_formula_and_stale_views() -> Result<(), PrintPdfError> {
        let mut book = workbook();
        book.set_calc_mode(crate::CalcMode::Manual)?;
        book.set_formula(0, a1("A1"), "SEQUENCE(2,3)")?;
        book.recalculate()?;
        book.sheets[0].layout.before_data.push((
            "sheetViews".into(),
            "<sheetViews><sheetView workbookViewId='0' showFormulas='on'/></sheetViews>".into(),
        ));
        let sources = exported(&book, &settings());
        assert_eq!(sources.diagnostics.print_area, CellRange::parse("A1")?);
        assert_eq!(sources.diagnostics.excluded_cells, 0);
        assert!(contains(&sources.bytes, b"=SEQUENCE"));
        book.sheets[0].layout.before_data.pop();

        book.set_cell_value(0, a1("B1"), CellValue::Number(99.0))?;
        assert!(book.is_stale(0, a1("A1")));
        let print = PrintSettings {
            area: Some(CellRange::parse("A1:C2")?),
            ..settings()
        };
        let stale = exported(&book, &print);
        assert_eq!(stale.diagnostics.printed_cells, 2);
        assert!(contains(&stale.bytes, b"=SEQUENCE"));
        assert!(contains(&stale.bytes, b"(99) Tj"));
        assert!(!contains(&stale.bytes, b"(6) Tj"));
        Ok(())
    }

    #[test]
    fn pdf_honors_local_print_area_and_explicit_override() -> Result<(), PrintPdfError> {
        let mut book = Workbook::with_sheet_name("Q1's Data")?;
        book.add_sheet("Other")?;
        book.set_cell_value(0, a1("A1"), CellValue::Text("Inside".into()))?;
        book.set_cell_value(0, a1("D1"), CellValue::Text("Outside".into()))?;
        book.set_scoped_defined_name("_xlnm.Print_Area", "Other!$D$1", Some(1))?;
        book.set_scoped_defined_name("_xlnm.Print_Area", "'Q1''s Data'!$A$1:$B$2", Some(0))?;
        let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
        let pdf = exported(&book, &PrintSettings::default());
        assert_eq!(pdf.diagnostics.print_area, CellRange::parse("A1:B2")?);
        assert_eq!(pdf.diagnostics.excluded_cells, 1);
        assert!(contains(&pdf.bytes, b"(Inside) Tj"));
        assert!(!contains(&pdf.bytes, b"Outside"));

        book.set_scoped_defined_name("_xlnm.Print_Area", "Other!$A$1", Some(0))?;
        assert!(matches!(
            export_workbook_pdf(&book, &PrintSettings::default()),
            Err(PrintPdfError::Unsupported(_))
        ));
        let explicit = PrintSettings {
            area: Some(CellRange::parse("D1")?),
            ..PrintSettings::default()
        };
        assert!(contains(&exported(&book, &explicit).bytes, b"(Outside) Tj"));
        Ok(())
    }

    #[test]
    fn pdf_includes_current_pivot_display_once() -> Result<(), PrintPdfError> {
        use crate::pivot::{PivotDefinition, PivotSource};
        let mut book = workbook();
        book.add_sheet("Report")?;
        for (addr, text) in [
            ("A1", "Team"),
            ("B1", "Amount"),
            ("A2", "East"),
            ("A3", "West"),
        ] {
            book.set_cell_value(0, a1(addr), CellValue::Text(text.into()))?;
        }
        book.set_cell_value(0, a1("B2"), CellValue::Number(12.0))?;
        book.set_cell_value(0, a1("B3"), CellValue::Number(30.0))?;
        let source = PivotSource::Range {
            sheet: "Sheet1".into(),
            start: a1("A1"),
            end: a1("B3"),
        };
        let mut def = PivotDefinition::new("Summary", source, "Report", a1("B3"));
        def.rows.push("Team".into());
        def.values
            .push(("Amount".into(), crate::TotalsRowFunction::Sum));
        book.add_pivot(def)?;
        book.refresh_pivot("Summary")?;
        let mut print = PrintSettings {
            sheet_name: Some("Report".into()),
            ..settings()
        };
        let pdf = exported(&book, &print);
        assert_eq!(pdf.diagnostics.print_area, CellRange::parse("B3:C6")?);
        assert_eq!(pdf.diagnostics.printed_cells, 8);
        for item in [
            "Team",
            "sum of Amount",
            "East",
            "12",
            "West",
            "30",
            "Grand Total",
            "42",
        ] {
            assert!(
                contains(&pdf.bytes, format!("({item}) Tj").as_bytes()),
                "{item}"
            );
        }
        assert!(book.cell(1, a1("B3")).is_none());
        print.area = Some(CellRange::parse("C6")?);
        let total = exported(&book, &print);
        assert_eq!(total.diagnostics.excluded_cells, 7);
        assert!(contains(&total.bytes, b"(42) Tj"));
        let staged = crate::pivot::display::stage(&book)?;
        assert_eq!(exported(&staged, &print).diagnostics.excluded_cells, 7);
        book.set_cell_value(0, a1("B2"), CellValue::Number(13.0))?;
        assert!(matches!(
            export_workbook_pdf(&book, &print),
            Err(PrintPdfError::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn pdf_prefers_pivot_measure_format_before_and_after_staging() -> Result<(), PrintPdfError> {
        use crate::pivot::{PivotDefinition, PivotFieldFormat, PivotSource};
        let mut book = workbook();
        book.add_sheet("Report")?;
        book.set_cell_value(0, a1("A1"), CellValue::Text("Team".into()))?;
        book.set_cell_value(0, a1("B1"), CellValue::Text("Share".into()))?;
        book.set_cell_value(0, a1("A2"), CellValue::Text("East".into()))?;
        book.set_cell_value(0, a1("B2"), CellValue::Number(0.125))?;
        book.set_number_format(1, a1("B2"), "0.0000")?;
        let source = PivotSource::Range {
            sheet: "Sheet1".into(),
            start: a1("A1"),
            end: a1("B2"),
        };
        let mut def = PivotDefinition::new("Summary", source, "Report", a1("A1"));
        def.rows.push("Team".into());
        def.values
            .push(("Share".into(), crate::TotalsRowFunction::Sum));
        book.add_pivot(def.clone())?;
        book.refresh_pivot("Summary")?;
        let print = PrintSettings {
            sheet_name: Some("Report".into()),
            area: Some(CellRange::parse("B2:B3")?),
            ..settings()
        };
        let fallback = exported(&book, &print);
        assert!(contains(&fallback.bytes, b"(0.1250) Tj"));

        def.data_fields.insert(
            0,
            PivotFieldFormat {
                caption: None,
                num_fmt_id: Some(10),
            },
        );
        book.update_pivot(def)?;
        book.refresh_pivot("Summary")?;
        let direct = exported(&book, &print);
        assert_ne!(direct.source_binding, fallback.source_binding);
        let staged = exported(&crate::pivot::display::stage(&book)?, &print);
        for pdf in [direct, staged] {
            let text = String::from_utf8_lossy(&pdf.bytes);
            assert_eq!(text.matches("(12.50%) Tj").count(), 2);
        }
        Ok(())
    }

    #[test]
    fn pdf_formats_literals_and_results_before_measuring_text() -> Result<(), PrintPdfError> {
        let mut book = workbook();
        for (addr, number, code) in [
            ("A1", 0.125, "0.00%"),
            ("A2", 1234.5, "$#,##0.00_);[Red]($#,##0.00)"),
            ("A3", -1234.5, "$#,##0.00_);[Red]($#,##0.00)"),
            ("A4", 1.005, "0.00"),
            ("A5", 22.0, r"0\%"),
        ] {
            book.set_cell_value(0, a1(addr), CellValue::Number(number))?;
            book.set_number_format(0, a1(addr), code)?;
        }
        book.set_formula(0, a1("B1"), "A1*2")?;
        book.set_number_format(0, a1("B1"), "0.0%")?;
        book.recalculate()?;
        let print = PrintSettings {
            column_width: 20.0,
            ..settings()
        };
        let pdf = exported(&book, &print);
        for item in [
            "12.50%",
            "$1,234.50",
            r"\($1,234.50\)",
            "1.01",
            "22%",
            "25.0%",
        ] {
            assert!(
                contains(&pdf.bytes, format!("({item}) Tj").as_bytes()),
                "{item}"
            );
        }
        assert!(pdf
            .diagnostics
            .overflows
            .iter()
            .any(|o| o.cell == Some(a1("A1")) && o.text == "12.50%"));
        Ok(())
    }

    #[test]
    fn winansi_character_table_and_ascii_widths_are_exact() {
        let mappings = [
            ('€', 0x80u8),
            ('‚', 0x82),
            ('ƒ', 0x83),
            ('„', 0x84),
            ('…', 0x85),
            ('†', 0x86),
            ('‡', 0x87),
            ('ˆ', 0x88),
            ('‰', 0x89),
            ('Š', 0x8A),
            ('‹', 0x8B),
            ('Œ', 0x8C),
            ('Ž', 0x8E),
            ('‘', 0x91),
            ('’', 0x92),
            ('“', 0x93),
            ('”', 0x94),
            ('•', 0x95),
            ('–', 0x96),
            ('—', 0x97),
            ('˜', 0x98),
            ('™', 0x99),
            ('š', 0x9A),
            ('›', 0x9B),
            ('œ', 0x9C),
            ('ž', 0x9E),
            ('Ÿ', 0x9F),
        ];
        for (character, byte) in mappings {
            assert_eq!(
                winansi_byte(character),
                Some(byte),
                "character {character:?}"
            );
        }
        assert_eq!(winansi_byte('A'), Some(b'A'));
        assert_eq!(winansi_byte(' '), Some(0x20));
        assert_eq!(winansi_byte('é'), Some(0xE9));
        assert_eq!(winansi_byte('中'), None);
        assert_eq!(winansi_byte('\u{81}'), None);

        let text: String = mappings.iter().map(|(character, _)| *character).collect();
        let (bytes, width) = encode_text_line(&text, false, 10.0).expect("mapped text");
        assert_eq!(bytes.len(), mappings.len());
        assert!(width > 0.0);

        assert_eq!(ascii_width('A', false), 667);
        assert_eq!(ascii_width('é', false), 556);
        assert_eq!(ascii_width('中', true), 556);
    }

    #[test]
    fn pdf_literal_builder_empty_document_and_format_hashing() {
        let mut literal = Vec::new();
        push_pdf_literal(&mut literal, b"a\\b(c)\x7f\x80\n");
        assert_eq!(literal, b"a\\\\b\\(c\\)\\177\\200\\012".to_vec());

        let binding = SourceBinding {
            label: None,
            revision: None,
            sha256: "00".repeat(32),
        };
        let error = build_pdf(&[], 595.28, 841.89, "Sheet1", &binding)
            .expect_err("empty document must be rejected");
        match error {
            PrintPdfError::Pdf(message) => {
                assert_eq!(message, "a PDF document requires at least one page");
            }
            other => panic!("expected Pdf error, got {other:?}"),
        }

        let mut none_hasher = CanonicalHasher::new();
        hash_cell_format(&mut none_hasher, None);
        let none_digest = none_hasher.finish();
        assert_eq!(none_digest.len(), 64);

        let format = CellFormat::general()
            .with_number_format("0.00")
            .with_bold()
            .with_italic()
            .with_underline()
            .with_font_name("Arial")
            .with_font_size(12.0)
            .with_font_color(Rgb([1, 2, 3]))
            .with_fill_color(Rgb([4, 5, 6]))
            .with_horizontal(HorizontalAlignment::Center)
            .with_vertical(VerticalAlignment::Top)
            .with_wrap_text();
        let mut some_hasher = CanonicalHasher::new();
        hash_cell_format(&mut some_hasher, Some(format));
        let some_digest = some_hasher.finish();
        assert_eq!(some_digest.len(), 64);
        assert_ne!(some_digest, none_digest);
    }

    #[test]
    fn pdf_render_covers_fonts_alignment_blank_lines_grid_off_and_chrome_edges() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, a1("A1"), CellValue::Number(0.0))
            .expect("set zero");
        workbook
            .set_cell_value(0, a1("A2"), CellValue::Text("first\n\nthird".to_owned()))
            .expect("set multiline");
        for (address, text) in [
            ("B1", "center"),
            ("C1", "right"),
            ("D1", "left"),
            ("E1", "bolditalic"),
        ] {
            workbook
                .set_cell_value(0, a1(address), CellValue::Text(text.to_owned()))
                .expect("set styled text");
        }
        workbook
            .set_cell_format(0, a1("F1"), &CellFormat::general())
            .expect("empty styled cell");
        workbook
            .set_cell_format(
                0,
                a1("B1"),
                &CellFormat::general().with_horizontal(HorizontalAlignment::Center),
            )
            .expect("center format");
        workbook
            .set_cell_format(
                0,
                a1("C1"),
                &CellFormat::general().with_horizontal(HorizontalAlignment::Right),
            )
            .expect("right format");
        workbook
            .set_cell_format(
                0,
                a1("D1"),
                &CellFormat::general().with_horizontal(HorizontalAlignment::Left),
            )
            .expect("left format");
        workbook
            .set_cell_format(
                0,
                a1("E1"),
                &CellFormat::general()
                    .with_bold()
                    .with_italic()
                    .with_font_color(Rgb([10, 20, 30]))
                    .with_fill_color(Rgb([40, 50, 60])),
            )
            .expect("bold italic format");

        let result = exported(
            &workbook,
            &PrintSettings {
                area: Some(CellRange::parse("A1:F2").expect("range")),
                show_grid_lines: false,
                header_template: Some(String::new()),
                footer_template: Some(String::new()),
                ..settings()
            },
        );
        assert_eq!(result.diagnostics.page_count, 1);
        assert!(!contains(&result.bytes, b"0.75 0.75 0.75 RG"));
        assert!(contains(&result.bytes, b"/F2 "));
        assert!(contains(&result.bytes, b"/F4 "));
        assert!(contains(&result.bytes, b"(first)"));
        assert!(contains(&result.bytes, b"(third)"));
        assert!(contains(&result.bytes, b"(center)"));

        let active = exported(
            &workbook,
            &PrintSettings {
                sheet_name: None,
                page_numbering: PageNumbering::None,
                ..PrintSettings::default()
            },
        );
        assert_eq!(active.diagnostics.sheet_name, "Sheet1");
    }

    #[test]
    fn export_limits_cover_repeat_spans_breaks_scale_and_page_counts() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, a1("A1"), CellValue::Text("x".to_owned()))
            .expect("set cell");
        let base = settings();
        let bad = |settings: PrintSettings| -> PrintPdfError {
            export_workbook_pdf(&workbook, &settings).expect_err("limit case must fail")
        };

        let rows_span = bad(PrintSettings {
            area: Some(CellRange::parse("A1").expect("range")),
            max_printed_cells: 1,
            repeat_rows: Some((1, 2)),
            ..base.clone()
        });
        match rows_span {
            PrintPdfError::LimitExceeded(message) => {
                assert_eq!(message, "repeat_rows span 2 exceeds the limit of 1");
            }
            other => panic!("expected repeat_rows LimitExceeded, got {other:?}"),
        }

        let columns_span = bad(PrintSettings {
            area: Some(CellRange::parse("A1").expect("range")),
            max_printed_cells: 1,
            repeat_columns: Some((1, 2)),
            ..base.clone()
        });
        match columns_span {
            PrintPdfError::LimitExceeded(message) => {
                assert_eq!(message, "repeat_columns span 2 exceeds the limit of 1");
            }
            other => panic!("expected repeat_columns LimitExceeded, got {other:?}"),
        }

        let break_result = exported(
            &workbook,
            &PrintSettings {
                area: Some(CellRange::parse("A1:C1").expect("range")),
                repeat_columns: Some((1, 1)),
                column_breaks: vec![1, 3],
                ..base.clone()
            },
        );
        assert_eq!(break_result.diagnostics.page_count, 2);

        let scaled = bad(PrintSettings {
            area: Some(CellRange::parse("A1").expect("range")),
            column_width: f64::from_bits(1),
            scaling: Scaling::Percent(0.5),
            ..base.clone()
        });
        match scaled {
            PrintPdfError::Layout(message) => {
                assert_eq!(message, "scaled metrics must be finite and positive");
            }
            other => panic!("expected scaled metrics Layout error, got {other:?}"),
        }

        let columns_limit = bad(PrintSettings {
            area: Some(CellRange::parse("A1:J1").expect("range")),
            column_width: 400.0,
            row_height: 20.0,
            max_pages: 1,
            max_printed_cells: 100,
            ..base.clone()
        });
        match columns_limit {
            PrintPdfError::LimitExceeded(message) => {
                assert_eq!(message, "layout requires more than 1 pages; limit is 1");
            }
            other => panic!("expected column chunk LimitExceeded, got {other:?}"),
        }

        let page_limit = bad(PrintSettings {
            area: Some(CellRange::parse("A1:B2").expect("range")),
            column_width: 400.0,
            row_height: 500.0,
            max_pages: 2,
            max_printed_cells: 100,
            ..base.clone()
        });
        match page_limit {
            PrintPdfError::LimitExceeded(message) => {
                assert_eq!(message, "layout requires 4 pages; limit is 2");
            }
            other => panic!("expected page count LimitExceeded, got {other:?}"),
        }

        let rendered_limit = bad(PrintSettings {
            area: Some(CellRange::parse("A1").expect("range")),
            repeat_rows: Some((2, 3)),
            repeat_columns: Some((2, 3)),
            max_printed_cells: 4,
            ..base
        });
        match rendered_limit {
            PrintPdfError::LimitExceeded(message) => {
                assert_eq!(message, "layout renders 9 grid cells; limit is 4");
            }
            other => panic!("expected rendered cells LimitExceeded, got {other:?}"),
        }
    }
}
