//! Setjoin's pure spreadsheet-engine seam: the first XLSX slice for C01 (#994).
//!
//! The crate owns workbook structure, sheet identity, sheet-reference
//! rewriting, value/format classification and safe XLSX serialization. It has
//! no database, auth, network, runtime-switch or migration dependencies and
//! does not wire itself into any server binary.
//!
//! # Supported profile
//!
//! A workbook is editable only when every part, relationship and worksheet
//! construct is inside the explicit C01 profile. Anything else produces
//! [`Error::Unsupported`] and leaves the caller holding the original bytes:
//!
//! - plain `.xlsx` packages (not macro-enabled, not templates) with canonical
//!   `xl/workbook.xml`, `xl/worksheets/sheetN.xml`, `xl/styles.xml`,
//!   `xl/sharedStrings.xml`, `xl/theme/themeN.xml` and `docProps/core.xml`/
//!   `docProps/app.xml` parts, plus their package relationships;
//! - multiple visible worksheets; text via shared or inline strings, finite
//!   numbers, 1900-system dates/times in date-formatted cells, booleans,
//!   supported error literals, empty cells and cells with a style only;
//! - normal (non-shared, non-array, non-dataTable) formulas whose sheet
//!   qualifiers are plain or quoted single-sheet references; row/column
//!   insert/delete edits translate cell, range, whole-row and whole-column
//!   references (anchors preserved, deleted targets become `#REF!`);
//! - cell formats preserved by style index; append-only settable formats cover
//!   number formats, bold/italic/underline font attributes, font name/size/colour,
//!   solid RGB fills, horizontal/vertical alignment and wrap text;
//! - workbook-scoped defined names, preserved verbatim except that grid edits
//!   translate their explicitly sheet-qualified references; unqualified
//!   (sheet-relative) defined-name references refuse grid edits;
//! - layout elements (`sheetPr`, `sheetViews`, `sheetFormatPr`, `cols`,
//!   `mergeCells`, `printOptions`, `pageMargins`, `pageSetup`, `headerFooter`)
//!   and row attributes, preserved verbatim except that grid edits translate
//!   `mergeCells`, column groups and row positions. Spill (`A1#`) and
//!   R1C1-shaped references refuse grid edits; other unsupported constructs
//!   refuse the package at open.
//!
//! VBA/macros, external links, charts/drawings/pictures/OLE/controls, tables,
//! pivot tables, comments, conditional formatting, data validation, autofilters,
//! sheet/workbook protection, hidden sheets, rich-text strings, 3D/external/
//! structured formula references, shared/array formulas, ISO `t="d"` cells,
//! the 1904 date system and sheet-scoped defined names are refused.
//!
//! Formulas are never evaluated. Editing a literal value or formula, or
//! inserting/deleting rows or columns, discards every cached formula result on
//! save and sets `fullCalcOnLoad`; sheet copies clear only rewritten formulas'
//! caches and also request recalculation. A clean save preserves a source
//! `fullCalcOnLoad` request. Native Excel/LibreOffice reopen is not proven by
//! this crate's tests and remains an external verification step.
//!
//! # Safe save
//!
//! [`Workbook::save_new`] never overwrites an existing destination. It builds
//! and validates the complete package before creating any file, then writes a
//! same-directory temp file and publishes it no-clobber. The input bytes/path
//! are never written.

#![forbid(unsafe_code)]

mod address;
mod date;
mod error;
mod format;
mod formula;
mod grid;
mod limits;
mod model;
pub mod print_pdf;
mod styles;
mod value;
mod xlsx;
mod xml;

#[cfg(test)]
mod proptest_test;

pub use address::CellAddr;
pub use date::ExcelDate;
pub use error::{Error, Result};
pub use format::{is_date_format_code, CellFormat, HorizontalAlignment, Rgb, VerticalAlignment};
pub use formula::{
    quote_sheet_name, rewrite_sheet_references, scan_sheet_references, SheetReference,
};
pub use limits::Limits;
pub use model::{validate_sheet_name, Cell, Sheet, Workbook, DEFAULT_DATE_FORMAT};
pub use value::{is_supported_error, CellValue, MAX_TEXT_UNITS};
