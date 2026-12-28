//! Setjoin's pure spreadsheet-engine seam: the XLSX slice for C01 (#994) plus
//! formula evaluation and dependency-driven recalculation for C02 (#1028)
//! with calculation modes, spills, tables, pivots, charts, print output,
//! recalculation limits, worksheet functions X01 through X30 and the
//! separate Microsoft 365 increment X31.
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
//!   numbers, 1900/1904-system dates/times in date-formatted cells, booleans,
//!   supported error literals, empty cells and cells with a style only;
//! - normal and single-anchor dynamic array formulas whose sheet
//!   qualifiers are plain or quoted single-sheet references; row/column
//!   insert/delete edits translate cell, range, whole-row and whole-column
//!   references (anchors preserved, deleted targets become `#REF!`), and
//!   copy-paste offsets shift relative references while preserving `$` anchors;
//! - cell formats preserved by style index; append-only settable formats cover
//!   number formats, bold/italic/underline font attributes, font name/size/colour,
//!   solid RGB fills, horizontal/vertical alignment and wrap text;
//! - workbook-scoped and worksheet-scoped (`localSheetId`) defined names;
//!   grid edits translate qualified references and sheet-scoped unqualified
//!   references, while workbook-scoped unqualified references refuse grid edits;
//! - structured tables (`xl/tables/tableN.xml`), structured references
//!   (`Table1[Col]`, `[@Col]`, `[#Headers]`, `[#Data]`, `[#Totals]`, `[#All]`),
//!   data validations, conditional formatting rules (with `<dxfs>` styles),
//!   and bounded atomic undo/redo snapshots;
//! - layout elements (`sheetPr`, `sheetViews`, `sheetFormatPr`, `cols`,
//!   `mergeCells`, `printOptions`, `pageMargins`, `pageSetup`, `headerFooter`)
//!   and row attributes, preserved verbatim except that grid edits translate
//!   `mergeCells`, column groups and row positions. Range spill (`A1:B2#`) and
//!   R1C1-shaped references refuse grid edits; other unsupported constructs
//!   refuse the package at open.
//!
//! VBA/macros, external links, pictures/OLE/controls, drawings and comments
//! outside the [chart](charts) and [annotation](collab) profiles,
//! worksheet-level autofilters outside tables,
//! sheet/workbook protection, hidden sheets, rich-text strings, 3D/external
//! formula references, shared/dataTable formulas and ISO `t="d"` cells are refused.
//! Internal pivots use the workbook date system. Linked pivots refresh with charts.
//! See [`pivot`] for the public model.
//! Lookup and reference formulas use the in-memory workbook only. Hyperlinks
//! return display values and GETPIVOTDATA requires a current pivot snapshot.
//! [`power_query`] previews and refreshes approved in-memory snapshots
//! independently of XLSX loading and formula calculation.
//! [`data_model`] evaluates explicit in-memory relational reports and
//! provides read-only refusal receipts for unsupported model sources.
//! [`exchange`] inspects immutable sources and verifies lossless copies.
//! [`whatif`] provides in-memory scenarios, data tables and bounded solving.
//!
//! Formulas can be evaluated with [`Workbook::evaluate_cell`] and calculated
//! with [`Workbook::recalculate`] (full) or
//! [`Workbook::recalculate_incremental`] (dirty closure in topological order
//! over parsed single-cell, range, cross-sheet and defined-name dependencies).
//! Cached `<v>` values read from an XLSX package are never used as inputs to a
//! calculation and are overwritten with real results. Unless iteration is enabled, cycles resolve
//! deterministically to the native Excel error `#VALUE!` and are listed in
//! `RecalcReport::cycle_cells`; the non-native `#CYCLE!` literal is never
//! accepted, cached or written to OOXML. Defined-name evaluation and
//! dependency expansion are memoized per caller sheet under hard work budgets;
//! graph edge materialization shares the budget with a hard edge cap and uses
//! row/column formula indexes, and recalculation bounds each cell separately
//! plus the overall run, failing closed with `Error::LimitExceeded` without
//! committing partial caches when a budget is exhausted.
//! [`Workbook::recalculate_with_limits`] applies a [`LimitProfile`] to full
//! or incremental runs, with cooperative cancellation and [`RecalcTelemetry`]
//! on every exit. It rejects syntax and cycles before publishing results.
//! The original calculation methods retain the C02 recovery behavior.
//! Explicit automatic modes refresh formulas on edits. Manual mode preserves
//! visible caches with freshness available through [`Workbook::is_stale`].
//! [`calculation_guard`] checks proposed settings and spill placements and
//! reports the evidence available for worksheet function calls.
//! In the default batch API, cell edits and row or column insertions and
//! deletions discard all formula caches on save and set `fullCalcOnLoad`.
//! Sheet copies clear only rewritten formulas' caches and also request
//! recalculation. After a recalculation, save writes the computed caches. A
//! clean save preserves a source `fullCalcOnLoad` request. Native
//! Excel/LibreOffice reopen and formula parity are not proven by this crate's
//! tests and remain external verification steps.
//!
//! # Safe save
//!
//! [`Workbook::save_new`] never overwrites an existing destination. It builds
//! and validates the complete package before creating any file, then writes a
//! same-directory temp file and publishes it no-clobber. The input bytes/path
//! are never written.

#![forbid(unsafe_code)]

mod address;
pub mod array_formula_budget_cap;
mod calc_mode;
pub mod calculation_guard;
pub mod chart_axis_bounds;
pub mod chart_series_budget;
pub mod chart_series_budget_cap;
pub mod chart_series_plan;
pub mod charts;
pub mod collab;
pub mod compat_365;
pub mod cond_fmt_budget;
pub mod cond_fmt_rule_cap;
pub mod conditional_fmt_budget_cap;
pub mod conditional_format;
pub mod data_model;
pub mod data_valid_rule_cap;
pub mod data_validation_eval;
pub mod data_validation_guard;
mod date;
pub mod entity_fields;
mod error;
mod eval;
pub mod eval_step_budget;
pub mod exchange;
pub mod external_link_gate;
mod format;
mod formula;
pub mod formula_audit;
pub mod formula_security_guard;
mod functions_x02;
mod functions_x03;
mod functions_x04;
mod functions_x11;
mod grid;
pub mod gridset_compat_gate;
mod limits;
pub mod ltsc_2024_oracle;
mod model;
pub mod monthly_report;
pub mod monthly_report_recovery;
pub mod named_range_cycle_guard;
pub mod named_range_guard;
pub mod named_range_scope;
mod names;
pub mod pivot;
pub mod pivot_aggregator;
pub mod pivot_cache_cap;
pub mod pivot_field_budget_cap;
pub mod pivot_refresh_budget;
pub mod power_query;
pub mod print_area_cap;
pub mod print_pdf;
mod recalc;
mod receipt;
pub mod shared_strings_budget_cap;
pub mod sheet_move_guard;
pub mod sheet_protection_lock_guard;
pub mod sheet_protection_policy;
pub mod sparkline_budget_cap;
pub mod sparkline_budget_guard;
pub mod sparkline_data_plan;
pub mod sparkline_ref_cap_guard;
mod spill;
pub mod spill_dependency_guard;
mod styles;
mod sum;
mod table;
mod undo;
mod validation;
mod value;
pub mod whatif;
pub mod workbook_analytics_facade;
pub mod workbook_links_part_guard;
mod xlsx;
mod xml;

#[cfg(test)]
mod proptest_test;

pub use address::CellAddr;
pub use calc_mode::{
    CalcMode, IterationDiagnostic, IterationFailure, IterationSettings, VolatileContext,
    MAX_ITERATIONS, MAX_ITERATION_CELLS,
};
pub use conditional_format::{
    AppliedCfRule, CfOperator, CfRuleKind, CfStyle, ConditionalFormatRule, EffectiveFormat,
};
pub use date::ExcelDate;
pub use error::{Error, Result};
pub use eval::functions_x13::DateSystem;
pub use eval::functions_x31::LanguageRequest;
pub use format::{is_date_format_code, CellFormat, HorizontalAlignment, Rgb, VerticalAlignment};
pub use formula::{
    quote_sheet_name, rewrite_sheet_references, scan_sheet_references, shift_formula_references,
    SheetReference,
};
pub use limits::{
    CancelReason, CancelToken, LimitKind, LimitProfile, Limits, RecalcError, RecalcOutcome,
    RecalcTelemetry,
};
pub use model::{validate_sheet_name, Cell, Sheet, Workbook, DEFAULT_DATE_FORMAT};
pub use names::{validate_defined_name, DefinedName, ScopedDefinedName};
pub use recalc::{CellLocation, RecalcMode, RecalcReport};
pub use spill::{SpillBlockerKind, SpillDiagnostic, SpillRange};
pub use table::{StructuredRef, StructuredRefSpecifier, TableColumn, TableDef, TotalsRowFunction};
pub use validation::{
    DataValidationRule, ValidationDiagnostic, ValidationErrorStyle, ValidationOperator,
    ValidationResult, ValidationType,
};
pub use value::{is_supported_error, CellValue, MAX_TEXT_UNITS};
