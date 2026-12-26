//! In-memory mail merge from data tables and isolated previews (B09) through
//! per-recipient generation (B10), approval (B11) and synthetic delivery (B12).
//!
//! This module reads a caller-supplied CSV or XLSX data table (explicit
//! encoding/version/sheet provenance), maps columns to template placeholders
//! through one shared [`MergeMapping`] interface, and produces isolated
//! per-recipient previews. It never sends mail, opens a network connection or
//! touches a filesystem path: every function is a pure transformation over
//! in-memory bytes or text.
//!
//! Hard invariants:
//!
//! * Input encoding is explicit; invalid or unsupported encodings fail closed
//!   instead of being decoded lossily.
//! * CSV cells and string/text-formatted spreadsheet cells preserve raw text,
//!   leading zeros and date strings verbatim. Spreadsheet date serials keep
//!   their original serial text alongside the formatted ISO string and respect
//!   the workbook `date1904` flag.
//! * Formula cells are classified as literal, confirmed cached value,
//!   unconfirmed formula or formula error; unconfirmed/error cells are flagged
//!   per row and block that row's output.
//! * Any row with a diagnostic is returned as [`PreviewOutcome::Blocked`] with
//!   no generated text, is excluded from [`MergeMapping::render_valid_records`],
//!   and each recipient preview is rendered from a fresh snapshot so switching
//!   records cannot leak a previous recipient's fields.
//! * Substitution is single-pass: values inserted into the template are never
//!   scanned again as placeholders.

mod approval;
mod csv;
pub mod delivery;
mod generate;
mod preview;
mod xlsx;

use std::fmt;

pub use approval::{
    ApprovalContext, ApprovalDecision, ApprovalError, ApprovalPolicy, ApprovalSnapshot,
    ApprovalStatus, BatchApproval,
};
pub use csv::{parse_csv, CsvOptions};
pub use generate::{
    apply_user_draft_edit, compute_data_table_content_sha256, generate_batch, retry_failed_rows,
    BatchConfigError, BatchError, BatchGenerationConfig, BatchOutputLimits, BatchRowError,
    BatchRowResult, BatchRowStatus, DraftUserEdit, GeneratedArtifact, GeneratedRecipientItem,
    MailMergeAttachment, MailMergeAttachmentSpec, MailMergeBatchResult, MailMergeDraft,
    MailMergeTemplate,
};
pub use preview::{FieldMapping, MergeMapping, PreviewOutcome, RecipientPreview, RowDiagnostic};
pub use xlsx::{parse_xlsx, FormulaPolicy, XlsxOptions};

pub(crate) const SPREADSHEETML_NS: &str =
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main";

/// Source table format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSourceFormat {
    Csv,
    Xlsx,
}

impl DataSourceFormat {
    /// Stable machine-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Xlsx => "xlsx",
        }
    }
}

/// Explicitly selected source encoding for a CSV byte stream.
///
/// Only UTF-8 variants are supported. Unsupported labels and invalid input
/// bytes are rejected fail-closed; no lossy decoding is ever attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceEncoding {
    /// Strict UTF-8 without a byte-order mark. A leading BOM is rejected
    /// because the caller did not declare [`SourceEncoding::Utf8Bom`].
    Utf8,
    /// UTF-8 with a required leading `EF BB BF` byte-order mark that is
    /// stripped before parsing.
    Utf8Bom,
}

impl SourceEncoding {
    /// Parse an explicit encoding label (`utf-8`, `utf8`, `utf-8-bom`,
    /// `utf8-bom`, `utf-8-sig`, `utf8-sig`). Any other label is rejected.
    pub fn parse_label(label: &str) -> Result<Self, MailMergeError> {
        match label.trim().to_ascii_lowercase().as_str() {
            "utf-8" | "utf8" => Ok(Self::Utf8),
            "utf-8-bom" | "utf8-bom" | "utf-8-sig" | "utf8-sig" => Ok(Self::Utf8Bom),
            _ => Err(MailMergeError::UnsupportedEncoding(label.to_string())),
        }
    }

    /// Stable label for diagnostics and provenance.
    pub fn label(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
        }
    }
}

/// Excel workbook date epoch detected from `workbookPr/@date1904`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateSystem {
    /// The default 1900 date system (including Excel's historical 1900 leap
    /// year behavior).
    Excel1900,
    /// The 1904 date system used by some Mac-origin workbooks.
    Excel1904,
}

impl DateSystem {
    /// Stable machine-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Excel1900 => "1900",
            Self::Excel1904 => "1904",
        }
    }
}

/// Deterministic content version of the original source bytes (SHA-256, lower
/// case hex).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DataVersion(String);

impl DataVersion {
    /// Compute the SHA-256 digest of the exact original input bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(sha256_hex(bytes))
    }

    /// Lower-case 64-character hexadecimal digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DataVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Resource bounds shared by CSV and XLSX readers.
///
/// Defaults are intentionally small for a preview-only mail-merge slice; a
/// hostile or accidental oversized source fails closed before unbounded
/// allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLimits {
    /// Maximum input byte length (compressed package size for XLSX).
    pub max_input_bytes: usize,
    /// Maximum number of data rows (excluding the header row).
    pub max_rows: usize,
    /// Maximum number of columns.
    pub max_columns: usize,
    /// Maximum UTF-8 byte length of one cell value.
    pub max_cell_bytes: usize,
    /// Maximum summed UTF-8 byte length of cell text materialized into the
    /// parsed table (shared/inline strings, formulas and raw cell text),
    /// bounding repeated-value amplification from shared strings.
    pub max_materialized_bytes: usize,
    /// Maximum number of ZIP entries in an XLSX package.
    pub max_zip_entries: usize,
    /// Maximum summed declared uncompressed size and actual decompressed bytes
    /// read while loading an XLSX package.
    pub max_uncompressed_bytes: usize,
    /// Maximum size of one XLSX XML part.
    pub max_part_bytes: usize,
    /// Maximum XML node count per XLSX part.
    pub max_xml_nodes: u32,
    /// Maximum element nesting depth per XLSX part.
    pub max_xml_depth: usize,
}

impl Default for TableLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_rows: 10_000,
            max_columns: 256,
            max_cell_bytes: 32 * 1024,
            max_materialized_bytes: 64 * 1024 * 1024,
            max_zip_entries: 256,
            max_uncompressed_bytes: 32 * 1024 * 1024,
            max_part_bytes: 16 * 1024 * 1024,
            max_xml_nodes: 500_000,
            max_xml_depth: 64,
        }
    }
}

/// Formula-cell provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormulaStatus {
    /// The cell is a literal value, not a formula.
    Literal,
    /// The formula has a fresh, typed, non-error cached value that the current
    /// confirmation policy accepts.
    ConfirmedValue { formula: String, value: String },
    /// The formula's result is missing, stale, a cached string under the
    /// default policy, or rejected by an explicit confirmation policy.
    UnconfirmedFormula { formula: String, reason: String },
    /// The formula cached an error result (for example `#DIV/0!`).
    FormulaError { formula: String, code: String },
}

impl FormulaStatus {
    /// True when this cell carries a formula that blocks mail-merge output.
    pub fn is_blocking(&self) -> bool {
        matches!(
            self,
            Self::UnconfirmedFormula { .. } | Self::FormulaError { .. }
        )
    }

    /// Stable machine-readable status label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::ConfirmedValue { .. } => "confirmed_value",
            Self::UnconfirmedFormula { .. } => "unconfirmed_formula",
            Self::FormulaError { .. } => "formula_error",
        }
    }
}

/// Typed cell value preserving raw lexical text where lossless display matters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellValue {
    /// Text content (CSV field, shared string, inline string or text-formatted
    /// cell). Leading zeros and date strings are preserved verbatim.
    Text(String),
    /// Numeric cell preserving the exact source lexical representation.
    Number { raw: String },
    /// Boolean cell.
    Boolean(bool),
    /// Date value. Numeric spreadsheet dates keep the original serial text and
    /// the resolved [`DateSystem`]; ISO (`t="d"`) cells have no serial/system.
    Date {
        serial: Option<String>,
        iso: String,
        system: Option<DateSystem>,
    },
    /// A literal spreadsheet error value (`t="e"` without a formula).
    Error(String),
    /// Empty cell.
    Empty,
}

/// One data cell plus formula provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub value: CellValue,
    pub formula: FormulaStatus,
}

impl Cell {
    /// An empty literal cell.
    pub fn empty() -> Self {
        Self {
            value: CellValue::Empty,
            formula: FormulaStatus::Literal,
        }
    }

    /// A literal text cell.
    pub fn literal_text(text: impl Into<String>) -> Self {
        Self {
            value: CellValue::Text(text.into()),
            formula: FormulaStatus::Literal,
        }
    }

    pub(crate) fn literal(value: CellValue) -> Self {
        Self {
            value,
            formula: FormulaStatus::Literal,
        }
    }

    /// Display text safe for mail-merge substitution, or `None` when the cell
    /// is empty or its formula state is unconfirmed/erroneous.
    pub fn display_text(&self) -> Option<String> {
        if matches!(
            self.formula,
            FormulaStatus::UnconfirmedFormula { .. } | FormulaStatus::FormulaError { .. }
        ) {
            return None;
        }
        match &self.value {
            CellValue::Text(text) => Some(text.clone()),
            CellValue::Number { raw } => Some(raw.clone()),
            CellValue::Boolean(value) => Some(if *value { "TRUE" } else { "FALSE" }.to_string()),
            CellValue::Date { iso, .. } => Some(iso.clone()),
            CellValue::Error(_) | CellValue::Empty => None,
        }
    }
}

/// One data row with its 1-based source row index (the header row is row 1, so
/// data normally starts at row 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRow {
    pub row_index: usize,
    pub cells: Vec<Cell>,
}

/// Parsed data table plus format/encoding/version/sheet provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataTable {
    pub format: DataSourceFormat,
    pub version: DataVersion,
    pub encoding: SourceEncoding,
    pub sheet: Option<String>,
    pub headers: Vec<String>,
    pub rows: Vec<DataRow>,
}

impl DataTable {
    /// Exact header lookup.
    pub fn header_index(&self, name: &str) -> Option<usize> {
        self.headers.iter().position(|header| header == name)
    }
}

/// Why parsing a data source or binding a merge mapping failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailMergeError {
    /// The caller selected an encoding label that is not a supported UTF-8
    /// variant.
    UnsupportedEncoding(String),
    /// The input bytes do not match the explicitly selected encoding.
    InvalidEncoding {
        encoding: SourceEncoding,
        detail: String,
    },
    /// Input bytes exceed [`TableLimits::max_input_bytes`].
    InputTooLarge { bytes: usize, limit: usize },
    /// CSV delimiter must be a single ASCII byte that is not quote, CR, LF or
    /// NUL.
    InvalidDelimiter(u8),
    /// Strict RFC-4180 syntax failure at a 1-based record/field location.
    MalformedCsv {
        row: usize,
        column: usize,
        detail: String,
    },
    /// The source has more data rows than allowed.
    TooManyRows { rows: usize, limit: usize },
    /// A row has more columns than allowed.
    TooManyColumns { columns: usize, limit: usize },
    /// A cell exceeds [`TableLimits::max_cell_bytes`].
    CellTooLarge {
        row: usize,
        column: usize,
        bytes: usize,
        limit: usize,
    },
    /// The cumulative cell text materialized into the parsed XLSX table
    /// exceeds [`TableLimits::max_materialized_bytes`].
    MaterializedTooLarge { bytes: usize, limit: usize },
    /// The source has no header row or no columns.
    EmptyHeaders,
    /// A header cell is empty or whitespace-only.
    EmptyHeader { column: usize },
    /// Two header names are equal or differ only by ASCII case.
    DuplicateHeader { name: String },
    /// The XLSX compressed input exceeds [`TableLimits::max_input_bytes`].
    PackageTooLarge { bytes: usize, limit: usize },
    /// The ZIP container declares more entries than allowed.
    TooManyEntries { declared: usize, limit: usize },
    /// A ZIP entry name is empty, too long, non-UTF-8, absolute, contains a
    /// backslash or contains `.`/`..` components.
    UnsafeEntryName(String),
    /// A ZIP entry is encrypted.
    EncryptedEntry(String),
    /// Two ZIP entries share a decoded name.
    DuplicateEntry(String),
    /// Summed declared uncompressed sizes, or actual decompressed bytes read,
    /// exceed the limit.
    UncompressedTooLarge { bytes: u64, limit: u64 },
    /// One required or inspected part exceeds [`TableLimits::max_part_bytes`].
    PartTooLarge {
        part: String,
        bytes: usize,
        limit: usize,
    },
    /// The ZIP container is invalid or an entry could not be read.
    InvalidZip(String),
    /// A required XLSX part is missing.
    MissingPart(String),
    /// An XLSX XML part is malformed, not UTF-8 or has an unexpected root.
    InvalidXml { part: String, detail: String },
    /// An XLSX XML part nests deeper than [`TableLimits::max_xml_depth`].
    XmlTooDeep {
        part: String,
        depth: usize,
        limit: usize,
    },
    /// General XLSX content is outside the narrow read-only profile.
    InvalidXlsx(String),
    /// The selected worksheet exists but has no rows or no header row.
    EmptySheet(String),
    /// The requested sheet name is empty or whitespace-only.
    InvalidSheetName(String),
    /// The requested sheet name does not exist; `available` lists sheet names
    /// in workbook order.
    MissingSheet {
        requested: String,
        available: Vec<String>,
    },
    /// More than one sheet resolves to the requested name (exact or ASCII
    /// case-insensitive).
    AmbiguousSheet(String),
    /// A date-formatted numeric cell has a serial that cannot be resolved to a
    /// Gregorian date in the workbook's date system.
    InvalidDateSerial {
        row: usize,
        column: String,
        serial: String,
    },
    /// A [`MergeMapping`] field, recipient or template definition is invalid.
    InvalidMapping(String),
    /// The template contains an unclosed `{{` placeholder delimiter.
    MalformedTemplate { offset: usize },
    /// Two mapped fields use the same placeholder name.
    DuplicateFieldMapping { placeholder: String },
}

impl MailMergeError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedEncoding(_) => "unsupported_encoding",
            Self::InvalidEncoding { .. } => "invalid_encoding",
            Self::InputTooLarge { .. } => "input_too_large",
            Self::InvalidDelimiter(_) => "invalid_delimiter",
            Self::MalformedCsv { .. } => "malformed_csv",
            Self::TooManyRows { .. } => "too_many_rows",
            Self::TooManyColumns { .. } => "too_many_columns",
            Self::CellTooLarge { .. } => "cell_too_large",
            Self::MaterializedTooLarge { .. } => "materialized_too_large",
            Self::EmptyHeaders => "empty_headers",
            Self::EmptyHeader { .. } => "empty_header",
            Self::DuplicateHeader { .. } => "duplicate_header",
            Self::PackageTooLarge { .. } => "package_too_large",
            Self::TooManyEntries { .. } => "too_many_entries",
            Self::UnsafeEntryName(_) => "unsafe_entry_name",
            Self::EncryptedEntry(_) => "encrypted_entry",
            Self::DuplicateEntry(_) => "duplicate_entry",
            Self::UncompressedTooLarge { .. } => "uncompressed_too_large",
            Self::PartTooLarge { .. } => "part_too_large",
            Self::InvalidZip(_) => "invalid_zip",
            Self::MissingPart(_) => "missing_part",
            Self::InvalidXml { .. } => "invalid_xml",
            Self::XmlTooDeep { .. } => "xml_too_deep",
            Self::InvalidXlsx(_) => "invalid_xlsx",
            Self::EmptySheet(_) => "empty_sheet",
            Self::InvalidSheetName(_) => "invalid_sheet_name",
            Self::MissingSheet { .. } => "missing_sheet",
            Self::AmbiguousSheet(_) => "ambiguous_sheet",
            Self::InvalidDateSerial { .. } => "invalid_date_serial",
            Self::InvalidMapping(_) => "invalid_mapping",
            Self::MalformedTemplate { .. } => "malformed_template",
            Self::DuplicateFieldMapping { .. } => "duplicate_field_mapping",
        }
    }
}

impl fmt::Display for MailMergeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedEncoding(label) => {
                write!(
                    formatter,
                    "unsupported source encoding label {label:?}; supported: utf-8, utf-8-bom"
                )
            }
            Self::InvalidEncoding { encoding, detail } => {
                write!(
                    formatter,
                    "input is not valid {}: {detail}",
                    encoding.label()
                )
            }
            Self::InputTooLarge { bytes, limit } => {
                write!(formatter, "input is {bytes} bytes, limit is {limit}")
            }
            Self::InvalidDelimiter(byte) => {
                write!(
                    formatter,
                    "CSV delimiter byte 0x{byte:02X} is not supported"
                )
            }
            Self::MalformedCsv {
                row,
                column,
                detail,
            } => write!(
                formatter,
                "malformed CSV at row {row} column {column}: {detail}"
            ),
            Self::TooManyRows { rows, limit } => {
                write!(formatter, "source has {rows} data rows, limit is {limit}")
            }
            Self::TooManyColumns { columns, limit } => {
                write!(formatter, "source has {columns} columns, limit is {limit}")
            }
            Self::CellTooLarge {
                row,
                column,
                bytes,
                limit,
            } => write!(
                formatter,
                "cell at row {row} column {column} is {bytes} bytes, limit is {limit}"
            ),
            Self::MaterializedTooLarge { bytes, limit } => write!(
                formatter,
                "materialized cell text is {bytes} bytes, limit is {limit}"
            ),
            Self::EmptyHeaders => write!(formatter, "source has no header row"),
            Self::EmptyHeader { column } => {
                write!(formatter, "header at column {column} is empty")
            }
            Self::DuplicateHeader { name } => {
                write!(formatter, "duplicate header name {name:?}")
            }
            Self::PackageTooLarge { bytes, limit } => {
                write!(formatter, "XLSX package is {bytes} bytes, limit is {limit}")
            }
            Self::TooManyEntries { declared, limit } => {
                write!(
                    formatter,
                    "XLSX package declares {declared} entries, limit is {limit}"
                )
            }
            Self::UnsafeEntryName(name) => {
                write!(formatter, "unsafe ZIP entry name: {name}")
            }
            Self::EncryptedEntry(name) => write!(formatter, "ZIP entry is encrypted: {name}"),
            Self::DuplicateEntry(name) => write!(formatter, "duplicate ZIP entry name: {name}"),
            Self::UncompressedTooLarge { bytes, limit } => {
                write!(formatter, "uncompressed size {bytes} exceeds limit {limit}")
            }
            Self::PartTooLarge { part, bytes, limit } => {
                write!(formatter, "part {part} is {bytes} bytes, limit is {limit}")
            }
            Self::InvalidZip(detail) => write!(formatter, "invalid XLSX ZIP package: {detail}"),
            Self::MissingPart(part) => write!(formatter, "required XLSX part is missing: {part}"),
            Self::InvalidXml { part, detail } => {
                write!(formatter, "invalid XML in {part}: {detail}")
            }
            Self::XmlTooDeep { part, depth, limit } => {
                write!(
                    formatter,
                    "XML in {part} nests to depth {depth}, limit is {limit}"
                )
            }
            Self::InvalidXlsx(detail) => write!(formatter, "invalid XLSX workbook: {detail}"),
            Self::EmptySheet(sheet) => {
                write!(formatter, "worksheet {sheet:?} has no header row")
            }
            Self::InvalidSheetName(sheet) => {
                write!(formatter, "invalid worksheet name {sheet:?}")
            }
            Self::MissingSheet {
                requested,
                available,
            } => write!(
                formatter,
                "worksheet {requested:?} was not found; available sheets: {}",
                available.join(", ")
            ),
            Self::AmbiguousSheet(sheet) => {
                write!(formatter, "worksheet name {sheet:?} is ambiguous")
            }
            Self::InvalidDateSerial {
                row,
                column,
                serial,
            } => write!(
                formatter,
                "date serial {serial:?} at row {row} column {column} is not a valid Gregorian date"
            ),
            Self::InvalidMapping(detail) => write!(formatter, "invalid merge mapping: {detail}"),
            Self::MalformedTemplate { offset } => {
                write!(
                    formatter,
                    "template placeholder is missing its closing '}}}}' near offset {offset}"
                )
            }
            Self::DuplicateFieldMapping { placeholder } => {
                write!(
                    formatter,
                    "placeholder {placeholder:?} is mapped more than once"
                )
            }
        }
    }
}

impl std::error::Error for MailMergeError {}

/// Validate header names: non-empty after trimming and unique (exact or
/// ASCII case-insensitive). Original header text is preserved.
pub(crate) fn validate_headers(
    headers: Vec<String>,
    max_columns: usize,
) -> Result<Vec<String>, MailMergeError> {
    if headers.is_empty() {
        return Err(MailMergeError::EmptyHeaders);
    }
    if headers.len() > max_columns {
        return Err(MailMergeError::TooManyColumns {
            columns: headers.len(),
            limit: max_columns,
        });
    }
    let mut seen: Vec<String> = Vec::with_capacity(headers.len());
    for (index, header) in headers.iter().enumerate() {
        if header.trim().is_empty() {
            return Err(MailMergeError::EmptyHeader { column: index + 1 });
        }
        let folded = header.to_ascii_lowercase();
        if seen.iter().any(|existing| existing == &folded) {
            return Err(MailMergeError::DuplicateHeader {
                name: header.clone(),
            });
        }
        seen.push(folded);
    }
    Ok(headers)
}

/// SHA-256 digest as lower-case hexadecimal text.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    const INITIAL: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut state = INITIAL;
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut schedule = [0u32; 64];
        for (index, block) in chunk.as_chunks::<4>().0.iter().enumerate() {
            if let Some(slot) = schedule.get_mut(index) {
                *slot = u32::from_be_bytes(*block);
            }
        }
        for index in 16..64 {
            let w15 = schedule[index - 15];
            let w2 = schedule[index - 2];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let next = schedule[index - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[index - 7])
                .wrapping_add(s1);
            schedule[index] = next;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[index])
                .wrapping_add(schedule[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            let high = usize::from(byte >> 4);
            let low = usize::from(byte & 0x0f);
            if let (Some(high_char), Some(low_char)) = (HEX.get(high), HEX.get(low)) {
                output.push(char::from(*high_char));
                output.push(char::from(*low_char));
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{sha256_hex, SourceEncoding};

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn encoding_labels_are_explicit() {
        assert_eq!(
            SourceEncoding::parse_label("UTF-8"),
            Ok(SourceEncoding::Utf8)
        );
        assert_eq!(
            SourceEncoding::parse_label("utf-8-sig"),
            Ok(SourceEncoding::Utf8Bom)
        );
        assert!(matches!(
            SourceEncoding::parse_label("gb18030"),
            Err(super::MailMergeError::UnsupportedEncoding(_))
        ));
    }

    #[test]
    fn enum_labels_and_cell_display_text_variants() {
        use super::{Cell, CellValue, DataSourceFormat, DateSystem, FormulaStatus};

        assert_eq!(DataSourceFormat::Csv.label(), "csv");
        assert_eq!(DataSourceFormat::Xlsx.label(), "xlsx");

        assert_eq!(SourceEncoding::Utf8.label(), "utf-8");
        assert_eq!(SourceEncoding::Utf8Bom.label(), "utf-8-bom");

        assert_eq!(DateSystem::Excel1900.label(), "1900");
        assert_eq!(DateSystem::Excel1904.label(), "1904");

        assert_eq!(FormulaStatus::Literal.label(), "literal");
        assert_eq!(
            FormulaStatus::ConfirmedValue {
                formula: "1+1".to_string(),
                value: "2".to_string(),
            }
            .label(),
            "confirmed_value"
        );
        assert_eq!(
            FormulaStatus::UnconfirmedFormula {
                formula: "SUM(A1:A2)".to_string(),
                reason: "missing cache".to_string(),
            }
            .label(),
            "unconfirmed_formula"
        );
        assert_eq!(
            FormulaStatus::FormulaError {
                formula: "1/0".to_string(),
                code: "#DIV/0!".to_string(),
            }
            .label(),
            "formula_error"
        );

        assert_eq!(
            Cell::literal(CellValue::Text("00123".to_string())).display_text(),
            Some("00123".to_string())
        );
        assert_eq!(
            Cell::literal(CellValue::Number {
                raw: "42.5".to_string()
            })
            .display_text(),
            Some("42.5".to_string())
        );
        assert_eq!(
            Cell::literal(CellValue::Boolean(true)).display_text(),
            Some("TRUE".to_string())
        );
        assert_eq!(
            Cell::literal(CellValue::Boolean(false)).display_text(),
            Some("FALSE".to_string())
        );
        assert_eq!(
            Cell::literal(CellValue::Date {
                serial: Some("45000".to_string()),
                iso: "2023-03-15".to_string(),
                system: Some(DateSystem::Excel1900),
            })
            .display_text(),
            Some("2023-03-15".to_string())
        );
        assert_eq!(
            Cell::literal(CellValue::Error("#N/A".to_string())).display_text(),
            None
        );
        assert_eq!(Cell::empty().display_text(), None);
        assert_eq!(
            Cell {
                value: CellValue::Text("stale".to_string()),
                formula: FormulaStatus::UnconfirmedFormula {
                    formula: "A1".to_string(),
                    reason: "stale".to_string(),
                },
            }
            .display_text(),
            None
        );
        assert_eq!(
            Cell {
                value: CellValue::Text("err".to_string()),
                formula: FormulaStatus::FormulaError {
                    formula: "1/0".to_string(),
                    code: "#DIV/0!".to_string(),
                },
            }
            .display_text(),
            None
        );
    }

    #[test]
    fn mail_merge_error_codes_and_display_cover_all_variants() {
        use super::MailMergeError;

        let cases: Vec<(MailMergeError, &str, &str)> = vec![
            (
                MailMergeError::UnsupportedEncoding("latin1".to_string()),
                "unsupported_encoding",
                "unsupported source encoding label \"latin1\"; supported: utf-8, utf-8-bom",
            ),
            (
                MailMergeError::InvalidEncoding {
                    encoding: SourceEncoding::Utf8,
                    detail: "bad byte".to_string(),
                },
                "invalid_encoding",
                "input is not valid utf-8: bad byte",
            ),
            (
                MailMergeError::InputTooLarge {
                    bytes: 12,
                    limit: 10,
                },
                "input_too_large",
                "input is 12 bytes, limit is 10",
            ),
            (
                MailMergeError::InvalidDelimiter(0x00),
                "invalid_delimiter",
                "CSV delimiter byte 0x00 is not supported",
            ),
            (
                MailMergeError::MalformedCsv {
                    row: 2,
                    column: 3,
                    detail: "bad quote".to_string(),
                },
                "malformed_csv",
                "malformed CSV at row 2 column 3: bad quote",
            ),
            (
                MailMergeError::TooManyRows {
                    rows: 11,
                    limit: 10,
                },
                "too_many_rows",
                "source has 11 data rows, limit is 10",
            ),
            (
                MailMergeError::TooManyColumns {
                    columns: 5,
                    limit: 4,
                },
                "too_many_columns",
                "source has 5 columns, limit is 4",
            ),
            (
                MailMergeError::CellTooLarge {
                    row: 3,
                    column: 2,
                    bytes: 9,
                    limit: 8,
                },
                "cell_too_large",
                "cell at row 3 column 2 is 9 bytes, limit is 8",
            ),
            (
                MailMergeError::MaterializedTooLarge {
                    bytes: 100,
                    limit: 50,
                },
                "materialized_too_large",
                "materialized cell text is 100 bytes, limit is 50",
            ),
            (
                MailMergeError::EmptyHeaders,
                "empty_headers",
                "source has no header row",
            ),
            (
                MailMergeError::EmptyHeader { column: 2 },
                "empty_header",
                "header at column 2 is empty",
            ),
            (
                MailMergeError::DuplicateHeader {
                    name: "Email".to_string(),
                },
                "duplicate_header",
                "duplicate header name \"Email\"",
            ),
            (
                MailMergeError::PackageTooLarge {
                    bytes: 200,
                    limit: 100,
                },
                "package_too_large",
                "XLSX package is 200 bytes, limit is 100",
            ),
            (
                MailMergeError::TooManyEntries {
                    declared: 9,
                    limit: 8,
                },
                "too_many_entries",
                "XLSX package declares 9 entries, limit is 8",
            ),
            (
                MailMergeError::UnsafeEntryName("../evil".to_string()),
                "unsafe_entry_name",
                "unsafe ZIP entry name: ../evil",
            ),
            (
                MailMergeError::EncryptedEntry("xl/secret.xml".to_string()),
                "encrypted_entry",
                "ZIP entry is encrypted: xl/secret.xml",
            ),
            (
                MailMergeError::DuplicateEntry("xl/workbook.xml".to_string()),
                "duplicate_entry",
                "duplicate ZIP entry name: xl/workbook.xml",
            ),
            (
                MailMergeError::UncompressedTooLarge {
                    bytes: 1024,
                    limit: 512,
                },
                "uncompressed_too_large",
                "uncompressed size 1024 exceeds limit 512",
            ),
            (
                MailMergeError::PartTooLarge {
                    part: "xl/styles.xml".to_string(),
                    bytes: 30,
                    limit: 20,
                },
                "part_too_large",
                "part xl/styles.xml is 30 bytes, limit is 20",
            ),
            (
                MailMergeError::InvalidZip("corrupt".to_string()),
                "invalid_zip",
                "invalid XLSX ZIP package: corrupt",
            ),
            (
                MailMergeError::MissingPart("xl/workbook.xml".to_string()),
                "missing_part",
                "required XLSX part is missing: xl/workbook.xml",
            ),
            (
                MailMergeError::InvalidXml {
                    part: "xl/workbook.xml".to_string(),
                    detail: "bad tag".to_string(),
                },
                "invalid_xml",
                "invalid XML in xl/workbook.xml: bad tag",
            ),
            (
                MailMergeError::XmlTooDeep {
                    part: "xl/workbook.xml".to_string(),
                    depth: 65,
                    limit: 64,
                },
                "xml_too_deep",
                "XML in xl/workbook.xml nests to depth 65, limit is 64",
            ),
            (
                MailMergeError::InvalidXlsx("bad sheet".to_string()),
                "invalid_xlsx",
                "invalid XLSX workbook: bad sheet",
            ),
            (
                MailMergeError::EmptySheet("Sheet1".to_string()),
                "empty_sheet",
                "worksheet \"Sheet1\" has no header row",
            ),
            (
                MailMergeError::InvalidSheetName(" ".to_string()),
                "invalid_sheet_name",
                "invalid worksheet name \" \"",
            ),
            (
                MailMergeError::MissingSheet {
                    requested: "Data".to_string(),
                    available: vec!["One".to_string(), "Two".to_string()],
                },
                "missing_sheet",
                "worksheet \"Data\" was not found; available sheets: One, Two",
            ),
            (
                MailMergeError::AmbiguousSheet("data".to_string()),
                "ambiguous_sheet",
                "worksheet name \"data\" is ambiguous",
            ),
            (
                MailMergeError::InvalidDateSerial {
                    row: 2,
                    column: "3".to_string(),
                    serial: "60".to_string(),
                },
                "invalid_date_serial",
                "date serial \"60\" at row 2 column 3 is not a valid Gregorian date",
            ),
            (
                MailMergeError::InvalidMapping("bad col".to_string()),
                "invalid_mapping",
                "invalid merge mapping: bad col",
            ),
            (
                MailMergeError::MalformedTemplate { offset: 7 },
                "malformed_template",
                "template placeholder is missing its closing '}}' near offset 7",
            ),
            (
                MailMergeError::DuplicateFieldMapping {
                    placeholder: "name".to_string(),
                },
                "duplicate_field_mapping",
                "placeholder \"name\" is mapped more than once",
            ),
        ];

        for (error, expected_code, expected_display) in cases {
            assert_eq!(error.code(), expected_code);
            assert_eq!(error.to_string(), expected_display);
        }
    }
}
