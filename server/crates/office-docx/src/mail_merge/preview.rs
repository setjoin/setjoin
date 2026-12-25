//! Shared mail-merge field mapping, validation and isolated per-recipient
//! preview.
//!
//! One [`MergeMapping`] works identically over CSV and XLSX [`DataTable`]
//! sources. Rendering is a pure, single-pass function of the current row:
//! every rendered preview carries a fresh field snapshot, so switching records
//! cannot leak fields from a previous recipient. Any row diagnostic blocks
//! output and excludes the row from batch generation.

use std::collections::{BTreeMap, BTreeSet};

use crate::mail_merge::{
    Cell, CellValue, DataRow, DataTable, DataVersion, FormulaStatus, MailMergeError,
};

/// Maps one template placeholder to a source column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMapping {
    /// Placeholder name written as `{{name}}` in the template (trimmed).
    pub placeholder: String,
    /// Exact source column header name.
    pub column: String,
    /// Required fields with an empty/missing value block the row. Optional
    /// missing fields substitute an empty string.
    pub required: bool,
}

impl FieldMapping {
    /// Build a field mapping.
    pub fn new(placeholder: impl Into<String>, column: impl Into<String>, required: bool) -> Self {
        Self {
            placeholder: placeholder.into(),
            column: column.into(),
            required,
        }
    }
}

/// One blocking/validation diagnostic for a source row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowDiagnostic {
    /// The row's cell count differs from the header count.
    RaggedRow { expected: usize, found: usize },
    /// A required recipient/field value is missing or empty.
    MissingRequiredValue { field: String, column: String },
    /// A template placeholder or mapped source column has no value source.
    MissingPlaceholderField {
        placeholder: String,
        column: Option<String>,
    },
    /// The recipient email already occurred earlier in the table.
    DuplicateRecipient { email: String, first_row: usize },
    /// The recipient email failed strict syntactic validation.
    InvalidEmailAddress { column: String, value: String },
    /// The row contains an unconfirmed formula result.
    UnconfirmedFormula {
        column: String,
        formula: String,
        reason: String,
    },
    /// The row contains a formula error result.
    FormulaError {
        column: String,
        formula: String,
        code: String,
    },
    /// The supplied row is not present in the supplied data table (for
    /// example a row from a different dataset that happens to share a
    /// `row_index`). It is never rendered under the table's provenance.
    ForeignRow { row_index: usize },
    /// Further diagnostics for this row were omitted to keep retained
    /// diagnostic memory bounded. The row remains blocked.
    DiagnosticsTruncated { omitted: usize },
    /// Rendering this row would exceed the per-row or per-batch rendered
    /// output budget. The row is blocked before output is allocated.
    OutputBudgetExceeded { bytes: usize, limit: usize },
}

impl RowDiagnostic {
    /// Stable machine-readable diagnostic code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RaggedRow { .. } => "ragged_row",
            Self::MissingRequiredValue { .. } => "missing_required_value",
            Self::MissingPlaceholderField { .. } => "missing_placeholder_field",
            Self::DuplicateRecipient { .. } => "duplicate_recipient",
            Self::InvalidEmailAddress { .. } => "invalid_email_address",
            Self::UnconfirmedFormula { .. } => "unconfirmed_formula",
            Self::FormulaError { .. } => "formula_error",
            Self::ForeignRow { .. } => "foreign_row",
            Self::DiagnosticsTruncated { .. } => "diagnostics_truncated",
            Self::OutputBudgetExceeded { .. } => "output_budget_exceeded",
        }
    }
}

/// Maximum retained diagnostics per row (including the truncation summary).
const MAX_DIAGNOSTICS_PER_ROW: usize = 256;
/// Maximum retained diagnostic bytes (fixed diagnostic slot plus heap text)
/// per row.
const MAX_DIAGNOSTIC_BYTES_PER_ROW: usize = 256 * 1024;
/// Maximum retained diagnostics across one batch preview (excluding the
/// per-row truncation summaries).
const MAX_DIAGNOSTICS_PER_BATCH: usize = 16 * 1024;
/// Maximum retained diagnostic bytes (fixed diagnostic slot plus heap text)
/// across one batch preview.
const MAX_DIAGNOSTIC_BYTES_PER_BATCH: usize = 2 * 1024 * 1024;
/// Maximum rendered output bytes (rendered text, recipient, snapshot strings,
/// and per-entry snapshot storage overhead) charged to one row.
const MAX_RENDERED_ROW_BYTES: usize = 512 * 1024;
/// Maximum cumulative rendered output bytes across one batch preview.
const MAX_BATCH_RENDERED_BYTES: usize = 32 * 1024 * 1024;
/// Fixed structural overhead charged per retained snapshot `BTreeMap` entry
/// (covers key/value `String` headers and amortized `BTreeMap` node storage
/// on 64-bit targets).
const SNAPSHOT_ENTRY_OVERHEAD_BYTES: usize = 64;

struct DiagnosticBudget {
    remaining_bytes: usize,
    remaining_diagnostics: usize,
}

impl DiagnosticBudget {
    fn new() -> Self {
        Self {
            remaining_bytes: MAX_DIAGNOSTIC_BYTES_PER_BATCH,
            remaining_diagnostics: MAX_DIAGNOSTICS_PER_BATCH,
        }
    }
}

struct OutputBudget {
    used_bytes: usize,
}

impl OutputBudget {
    fn new() -> Self {
        Self { used_bytes: 0 }
    }
}

struct DiagnosticCollector<'a> {
    diagnostics: Vec<RowDiagnostic>,
    row_bytes: usize,
    omitted: usize,
    batch: &'a mut DiagnosticBudget,
}

impl<'a> DiagnosticCollector<'a> {
    fn new(batch: &'a mut DiagnosticBudget) -> Self {
        Self {
            diagnostics: Vec::new(),
            row_bytes: 0,
            omitted: 0,
            batch,
        }
    }

    /// Retain one diagnostic only when its fixed slot and heap text fit the
    /// per-row and per-batch budgets. `make` runs only when the diagnostic is
    /// retained, so oversized headers/formulas are never cloned for dropped
    /// diagnostics.
    fn retain(&mut self, text_bytes: usize, make: impl FnOnce() -> RowDiagnostic) {
        let cost = std::mem::size_of::<RowDiagnostic>().saturating_add(text_bytes);
        let fits = self.diagnostics.len() < MAX_DIAGNOSTICS_PER_ROW.saturating_sub(1)
            && self.batch.remaining_diagnostics > 0
            && self.row_bytes.saturating_add(cost) <= MAX_DIAGNOSTIC_BYTES_PER_ROW
            && cost <= self.batch.remaining_bytes;
        if fits {
            self.diagnostics.push(make());
            self.row_bytes = self.row_bytes.saturating_add(cost);
            self.batch.remaining_bytes -= cost;
            self.batch.remaining_diagnostics -= 1;
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }

    fn finish(mut self) -> Vec<RowDiagnostic> {
        if self.omitted > 0 {
            self.diagnostics.push(RowDiagnostic::DiagnosticsTruncated {
                omitted: self.omitted,
            });
        }
        self.diagnostics
    }
}

/// Isolated output for one valid recipient row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPreview {
    /// 1-based source row index.
    pub row_index: usize,
    /// Version of the data table this preview was rendered from.
    pub data_version: DataVersion,
    /// Validated recipient email address.
    pub recipient: String,
    /// Fresh per-record placeholder snapshot used for this preview only.
    pub fields: BTreeMap<String, String>,
    /// Rendered template text.
    pub rendered: String,
}

/// Result for one source row. A blocked row has no generated text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewOutcome {
    Preview(RecipientPreview),
    Blocked {
        row: usize,
        diagnostics: Vec<RowDiagnostic>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TemplatePart {
    Literal(String),
    Placeholder(String),
}

/// Shared mapping from a template and source columns to per-recipient
/// previews. Works identically for CSV and XLSX [`DataTable`] values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeMapping {
    template: String,
    recipient_column: String,
    fields: Vec<FieldMapping>,
    parts: Vec<TemplatePart>,
}

impl MergeMapping {
    /// Build a validated mapping.
    ///
    /// `placeholder` values are trimmed and must be non-empty without braces or
    /// control characters. Duplicate placeholders and unclosed `{{` delimiters
    /// are rejected. Unknown placeholders and missing source columns are
    /// reported per row as [`RowDiagnostic::MissingPlaceholderField`].
    pub fn new(
        template: impl Into<String>,
        recipient_column: impl Into<String>,
        fields: Vec<FieldMapping>,
    ) -> Result<Self, MailMergeError> {
        let template = template.into();
        let recipient_column = recipient_column.into();
        if recipient_column.trim().is_empty() {
            return Err(MailMergeError::InvalidMapping(
                "recipient email column is empty".to_string(),
            ));
        }
        let mut normalized_fields = Vec::with_capacity(fields.len());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for field in fields {
            let placeholder = field.placeholder.trim().to_string();
            if placeholder.is_empty()
                || placeholder
                    .chars()
                    .any(|character| character.is_control() || character == '{' || character == '}')
            {
                return Err(MailMergeError::InvalidMapping(format!(
                    "invalid placeholder name {:?}",
                    field.placeholder
                )));
            }
            if field.column.trim().is_empty() {
                return Err(MailMergeError::InvalidMapping(format!(
                    "placeholder {placeholder:?} has an empty source column"
                )));
            }
            if !seen.insert(placeholder.clone()) {
                return Err(MailMergeError::DuplicateFieldMapping { placeholder });
            }
            normalized_fields.push(FieldMapping {
                placeholder,
                column: field.column,
                required: field.required,
            });
        }
        let parts = parse_template(&template)?;
        Ok(Self {
            template,
            recipient_column,
            fields: normalized_fields,
            parts,
        })
    }

    /// Original template text.
    pub fn template(&self) -> &str {
        &self.template
    }

    /// Source column supplying each recipient's email address.
    pub fn recipient_column(&self) -> &str {
        &self.recipient_column
    }

    /// Mapped fields in declaration order.
    pub fn fields(&self) -> &[FieldMapping] {
        &self.fields
    }

    /// Preview every row in source order using the same per-row isolation rules
    /// as [`Self::render_valid_records`]. Duplicate recipient detection uses
    /// the first valid occurrence's source row.
    pub fn preview_batch(&self, table: &DataTable) -> Vec<PreviewOutcome> {
        let mut seen_recipients: BTreeMap<String, usize> = BTreeMap::new();
        let mut outcomes = Vec::with_capacity(table.rows.len());
        let mut budget = DiagnosticBudget::new();
        let mut output_budget = OutputBudget::new();
        for row in &table.rows {
            outcomes.push(self.evaluate_row(
                table,
                row,
                &mut seen_recipients,
                &mut budget,
                &mut output_budget,
            ));
        }
        outcomes
    }

    /// Preview one isolated record using the table's full duplicate-recipient
    /// context: the first valid occurrence of a recipient renders, while a
    /// later duplicate is blocked with the same diagnostic as
    /// [`Self::preview_batch`]. `row` must be an entry of `table` (either by
    /// reference or an equal clone); a foreign row is blocked fail-closed
    /// with [`RowDiagnostic::ForeignRow`] and never rendered under
    /// `table.version`.
    pub fn preview_record(&self, table: &DataTable, row: &DataRow) -> PreviewOutcome {
        let target_position = table
            .rows
            .iter()
            .position(|candidate| std::ptr::eq(candidate, row))
            .or_else(|| table.rows.iter().position(|candidate| candidate == row));
        let Some(target_position) = target_position else {
            return PreviewOutcome::Blocked {
                row: row.row_index,
                diagnostics: vec![RowDiagnostic::ForeignRow {
                    row_index: row.row_index,
                }],
            };
        };
        let mut seen_recipients: BTreeMap<String, usize> = BTreeMap::new();
        for candidate in &table.rows[..target_position] {
            self.register_valid_recipient(table, candidate, &mut seen_recipients);
        }
        let mut budget = DiagnosticBudget::new();
        let mut output_budget = OutputBudget::new();
        self.evaluate_row(
            table,
            &table.rows[target_position],
            &mut seen_recipients,
            &mut budget,
            &mut output_budget,
        )
    }

    /// Render only rows with zero diagnostics. Blocked rows are never present
    /// in the returned batch.
    pub fn render_valid_records(&self, table: &DataTable) -> Vec<RecipientPreview> {
        self.preview_batch(table)
            .into_iter()
            .filter_map(|outcome| match outcome {
                PreviewOutcome::Preview(preview) => Some(preview),
                PreviewOutcome::Blocked { .. } => None,
            })
            .collect()
    }

    fn evaluate_row(
        &self,
        table: &DataTable,
        row: &DataRow,
        seen_recipients: &mut BTreeMap<String, usize>,
        budget: &mut DiagnosticBudget,
        output_budget: &mut OutputBudget,
    ) -> PreviewOutcome {
        let mut diagnostics = DiagnosticCollector::new(budget);
        if row.cells.len() != table.headers.len() {
            diagnostics.retain(0, || RowDiagnostic::RaggedRow {
                expected: table.headers.len(),
                found: row.cells.len(),
            });
        }

        for (index, cell) in row.cells.iter().enumerate() {
            match &cell.formula {
                FormulaStatus::UnconfirmedFormula { formula, reason } => {
                    let column_bytes = column_name_len(table, index);
                    diagnostics.retain(
                        column_bytes
                            .saturating_add(formula.len())
                            .saturating_add(reason.len()),
                        || RowDiagnostic::UnconfirmedFormula {
                            column: column_name(table, index),
                            formula: formula.clone(),
                            reason: reason.clone(),
                        },
                    );
                }
                FormulaStatus::FormulaError { formula, code } => {
                    let column_bytes = column_name_len(table, index);
                    diagnostics.retain(
                        column_bytes
                            .saturating_add(formula.len())
                            .saturating_add(code.len()),
                        || RowDiagnostic::FormulaError {
                            column: column_name(table, index),
                            formula: formula.clone(),
                            code: code.clone(),
                        },
                    );
                }
                FormulaStatus::Literal => {
                    if let CellValue::Error(code) = &cell.value {
                        let column_bytes = column_name_len(table, index);
                        diagnostics.retain(column_bytes.saturating_add(code.len()), || {
                            RowDiagnostic::FormulaError {
                                column: column_name(table, index),
                                formula: String::new(),
                                code: code.clone(),
                            }
                        });
                    }
                }
                FormulaStatus::ConfirmedValue { .. } => {}
            }
        }

        let mut recipient: Option<String> = None;
        match table.header_index(&self.recipient_column) {
            None => diagnostics.retain(
                "recipient_email"
                    .len()
                    .saturating_add(self.recipient_column.len()),
                || RowDiagnostic::MissingRequiredValue {
                    field: "recipient_email".to_string(),
                    column: self.recipient_column.clone(),
                },
            ),
            Some(index) => match row.cells.get(index) {
                None => diagnostics.retain(
                    "recipient_email"
                        .len()
                        .saturating_add(self.recipient_column.len()),
                    || RowDiagnostic::MissingRequiredValue {
                        field: "recipient_email".to_string(),
                        column: self.recipient_column.clone(),
                    },
                ),
                Some(cell) if cell_blocks_value(cell) => {}
                Some(cell) => match cell.display_text() {
                    None => diagnostics.retain(
                        "recipient_email"
                            .len()
                            .saturating_add(self.recipient_column.len()),
                        || RowDiagnostic::MissingRequiredValue {
                            field: "recipient_email".to_string(),
                            column: self.recipient_column.clone(),
                        },
                    ),
                    Some(email) if email.trim().is_empty() => {
                        diagnostics.retain(
                            "recipient_email"
                                .len()
                                .saturating_add(self.recipient_column.len()),
                            || RowDiagnostic::MissingRequiredValue {
                                field: "recipient_email".to_string(),
                                column: self.recipient_column.clone(),
                            },
                        );
                    }
                    Some(email) => {
                        if is_valid_email_address(&email) {
                            let normalized = email.to_ascii_lowercase();
                            match seen_recipients.get(&normalized) {
                                Some(first_row) => {
                                    let first_row = *first_row;
                                    diagnostics.retain(email.len(), || {
                                        RowDiagnostic::DuplicateRecipient {
                                            email: email.clone(),
                                            first_row,
                                        }
                                    });
                                }
                                None => {
                                    seen_recipients.insert(normalized, row.row_index);
                                }
                            }
                            recipient = Some(email);
                        } else {
                            diagnostics.retain(
                                self.recipient_column.len().saturating_add(email.len()),
                                || RowDiagnostic::InvalidEmailAddress {
                                    column: self.recipient_column.clone(),
                                    value: email.clone(),
                                },
                            );
                        }
                    }
                },
            },
        }

        for field in &self.fields {
            let Some(column_index) = table.header_index(&field.column) else {
                diagnostics.retain(
                    field.placeholder.len().saturating_add(field.column.len()),
                    || RowDiagnostic::MissingPlaceholderField {
                        placeholder: field.placeholder.clone(),
                        column: Some(field.column.clone()),
                    },
                );
                continue;
            };
            let cell = row.cells.get(column_index);
            let blocked = cell.is_some_and(cell_blocks_value);
            let has_value = cell
                .and_then(cell_display_str)
                .is_some_and(|text| !text.trim().is_empty());
            if !has_value && field.required && !blocked {
                diagnostics.retain(
                    field.placeholder.len().saturating_add(field.column.len()),
                    || RowDiagnostic::MissingRequiredValue {
                        field: field.placeholder.clone(),
                        column: field.column.clone(),
                    },
                );
            }
        }

        let mapped_placeholders: BTreeSet<&str> = self
            .fields
            .iter()
            .map(|field| field.placeholder.as_str())
            .collect();
        let mut reported_unknown: BTreeSet<&str> = BTreeSet::new();
        for part in &self.parts {
            if let TemplatePart::Placeholder(placeholder) = part {
                if !mapped_placeholders.contains(placeholder.as_str())
                    && reported_unknown.insert(placeholder.as_str())
                {
                    diagnostics.retain(placeholder.len(), || {
                        RowDiagnostic::MissingPlaceholderField {
                            placeholder: placeholder.clone(),
                            column: None,
                        }
                    });
                }
            }
        }

        let diagnostics = diagnostics.finish();
        if !diagnostics.is_empty() {
            return PreviewOutcome::Blocked {
                row: row.row_index,
                diagnostics,
            };
        }
        let Some(recipient) = recipient else {
            return PreviewOutcome::Blocked {
                row: row.row_index,
                diagnostics: vec![RowDiagnostic::MissingRequiredValue {
                    field: "recipient_email".to_string(),
                    column: self.recipient_column.clone(),
                }],
            };
        };
        let mut next_batch_bytes =
            match check_output_budget(row.row_index, output_budget.used_bytes, recipient.len()) {
                Ok(next) => next,
                Err(blocked) => return blocked,
            };
        let mut snapshot_and_recipient_bytes = recipient.len();
        for field in &self.fields {
            let value = field_display_value(table, row, field);
            let Some(next_row_bytes) = snapshot_and_recipient_bytes
                .checked_add(SNAPSHOT_ENTRY_OVERHEAD_BYTES)
                .and_then(|bytes| bytes.checked_add(field.placeholder.len()))
                .and_then(|bytes| bytes.checked_add(value.len()))
            else {
                return output_budget_blocked(row.row_index, usize::MAX, MAX_RENDERED_ROW_BYTES);
            };
            next_batch_bytes = match check_output_budget(
                row.row_index,
                output_budget.used_bytes,
                next_row_bytes,
            ) {
                Ok(next) => next,
                Err(blocked) => return blocked,
            };
            snapshot_and_recipient_bytes = next_row_bytes;
        }
        let mut snapshot_refs: BTreeMap<&str, &str> = BTreeMap::new();
        for field in &self.fields {
            snapshot_refs.insert(
                field.placeholder.as_str(),
                field_display_value(table, row, field),
            );
        }
        let mut rendered_len = 0usize;
        for part in &self.parts {
            let part_len = match part {
                TemplatePart::Literal(text) => text.len(),
                TemplatePart::Placeholder(placeholder) => snapshot_refs
                    .get(placeholder.as_str())
                    .map_or(0, |value| value.len()),
            };
            let Some(next_rendered_len) = rendered_len.checked_add(part_len) else {
                return output_budget_blocked(row.row_index, usize::MAX, MAX_RENDERED_ROW_BYTES);
            };
            let Some(next_row_bytes) = snapshot_and_recipient_bytes.checked_add(next_rendered_len)
            else {
                return output_budget_blocked(row.row_index, usize::MAX, MAX_RENDERED_ROW_BYTES);
            };
            next_batch_bytes = match check_output_budget(
                row.row_index,
                output_budget.used_bytes,
                next_row_bytes,
            ) {
                Ok(next) => next,
                Err(blocked) => return blocked,
            };
            rendered_len = next_rendered_len;
        }
        output_budget.used_bytes = next_batch_bytes;
        let mut rendered = String::with_capacity(rendered_len);
        for part in &self.parts {
            match part {
                TemplatePart::Literal(text) => rendered.push_str(text),
                TemplatePart::Placeholder(placeholder) => {
                    if let Some(value) = snapshot_refs.get(placeholder.as_str()) {
                        rendered.push_str(value);
                    }
                }
            }
        }
        let snapshot: BTreeMap<String, String> = snapshot_refs
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        PreviewOutcome::Preview(RecipientPreview {
            row_index: row.row_index,
            data_version: table.version.clone(),
            recipient,
            fields: snapshot,
            rendered,
        })
    }

    /// Record a row's valid recipient email as the first occurrence when it is
    /// not already present, mirroring the duplicate tracking in
    /// [`Self::evaluate_row`].
    fn register_valid_recipient(
        &self,
        table: &DataTable,
        row: &DataRow,
        seen_recipients: &mut BTreeMap<String, usize>,
    ) {
        let Some(column_index) = table.header_index(&self.recipient_column) else {
            return;
        };
        let Some(cell) = row.cells.get(column_index) else {
            return;
        };
        if cell_blocks_value(cell) {
            return;
        }
        let Some(email) = cell.display_text() else {
            return;
        };
        if !is_valid_email_address(&email) {
            return;
        }
        let normalized = email.to_ascii_lowercase();
        seen_recipients.entry(normalized).or_insert(row.row_index);
    }
}

fn cell_blocks_value(cell: &Cell) -> bool {
    cell.formula.is_blocking() || matches!(cell.value, CellValue::Error(_))
}

fn cell_display_str(cell: &Cell) -> Option<&str> {
    if matches!(
        cell.formula,
        FormulaStatus::UnconfirmedFormula { .. } | FormulaStatus::FormulaError { .. }
    ) {
        return None;
    }
    match &cell.value {
        CellValue::Text(text) => Some(text.as_str()),
        CellValue::Number { raw } => Some(raw.as_str()),
        CellValue::Boolean(value) => Some(if *value { "TRUE" } else { "FALSE" }),
        CellValue::Date { iso, .. } => Some(iso.as_str()),
        CellValue::Error(_) | CellValue::Empty => None,
    }
}

fn field_display_value<'a>(table: &DataTable, row: &'a DataRow, field: &FieldMapping) -> &'a str {
    table
        .header_index(&field.column)
        .and_then(|column_index| row.cells.get(column_index))
        .and_then(cell_display_str)
        .filter(|text| !text.trim().is_empty())
        .unwrap_or("")
}

fn check_output_budget(
    row: usize,
    used_bytes: usize,
    row_bytes: usize,
) -> Result<usize, PreviewOutcome> {
    if row_bytes > MAX_RENDERED_ROW_BYTES {
        return Err(output_budget_blocked(
            row,
            row_bytes,
            MAX_RENDERED_ROW_BYTES,
        ));
    }
    let Some(next_batch_bytes) = used_bytes.checked_add(row_bytes) else {
        return Err(output_budget_blocked(
            row,
            usize::MAX,
            MAX_BATCH_RENDERED_BYTES,
        ));
    };
    if next_batch_bytes > MAX_BATCH_RENDERED_BYTES {
        return Err(output_budget_blocked(
            row,
            next_batch_bytes,
            MAX_BATCH_RENDERED_BYTES,
        ));
    }
    Ok(next_batch_bytes)
}

fn output_budget_blocked(row: usize, bytes: usize, limit: usize) -> PreviewOutcome {
    PreviewOutcome::Blocked {
        row,
        diagnostics: vec![RowDiagnostic::OutputBudgetExceeded { bytes, limit }],
    }
}

fn column_name(table: &DataTable, index: usize) -> String {
    table
        .headers
        .get(index)
        .cloned()
        .unwrap_or_else(|| format!("column_{}", index + 1))
}

fn column_name_len(table: &DataTable, index: usize) -> usize {
    table
        .headers
        .get(index)
        .map_or_else(|| format!("column_{}", index + 1).len(), String::len)
}

pub(crate) fn parse_template(template: &str) -> Result<Vec<TemplatePart>, MailMergeError> {
    let mut parts = Vec::new();
    let mut cursor = 0usize;
    let mut literal_start = 0usize;
    while let Some(relative) = template.get(cursor..).and_then(|rest| rest.find("{{")) {
        let open = cursor + relative;
        if open > literal_start {
            parts.push(TemplatePart::Literal(
                template[literal_start..open].to_string(),
            ));
        }
        let name_start = open + 2;
        let Some(close) = template
            .get(name_start..)
            .and_then(|rest| rest.find("}}"))
            .map(|relative| name_start + relative)
        else {
            return Err(MailMergeError::MalformedTemplate { offset: open });
        };
        let name = template[name_start..close].trim();
        if name.is_empty()
            || name
                .chars()
                .any(|character| character.is_control() || character == '{' || character == '}')
        {
            return Err(MailMergeError::InvalidMapping(format!(
                "invalid template placeholder at offset {open}"
            )));
        }
        parts.push(TemplatePart::Placeholder(name.to_string()));
        cursor = close + 2;
        literal_start = cursor;
    }
    if literal_start < template.len() {
        if let Some(rest) = template.get(literal_start..) {
            if !rest.is_empty() {
                parts.push(TemplatePart::Literal(rest.to_string()));
            }
        }
    }
    Ok(parts)
}

pub(crate) fn is_valid_email_address(value: &str) -> bool {
    if value.is_empty() || value.len() > 254 || !value.is_ascii() {
        return false;
    }
    let mut parts = value.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 253
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    let local_allowed = |character: char| {
        character.is_ascii_alphanumeric()
            || matches!(
                character,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
                    | '.'
            )
    };
    if !local.chars().all(local_allowed) {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let mut last_label = "";
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return false;
        }
        last_label = label;
    }
    last_label.len() >= 2
        && last_label
            .chars()
            .all(|character| character.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::{
        cell_display_str, check_output_budget, column_name, is_valid_email_address,
        DiagnosticBudget, FieldMapping, MergeMapping, OutputBudget, PreviewOutcome, RowDiagnostic,
        MAX_BATCH_RENDERED_BYTES, MAX_RENDERED_ROW_BYTES,
    };
    use crate::mail_merge::{
        Cell, CellValue, DataRow, DataSourceFormat, DataTable, DataVersion, DateSystem,
        FormulaStatus, MailMergeError, SourceEncoding,
    };
    use std::collections::BTreeMap;

    fn make_table(headers: &[&str], rows: Vec<DataRow>) -> DataTable {
        DataTable {
            format: DataSourceFormat::Csv,
            version: DataVersion::from_bytes(b"unit-test"),
            encoding: SourceEncoding::Utf8,
            sheet: None,
            headers: headers.iter().map(|h| h.to_string()).collect(),
            rows,
        }
    }

    #[test]
    fn row_diagnostic_codes_cover_all_variants() {
        let cases = [
            (
                RowDiagnostic::RaggedRow {
                    expected: 2,
                    found: 1,
                },
                "ragged_row",
            ),
            (
                RowDiagnostic::MissingRequiredValue {
                    field: "name".to_string(),
                    column: "Name".to_string(),
                },
                "missing_required_value",
            ),
            (
                RowDiagnostic::MissingPlaceholderField {
                    placeholder: "name".to_string(),
                    column: None,
                },
                "missing_placeholder_field",
            ),
            (
                RowDiagnostic::DuplicateRecipient {
                    email: "a@example.com".to_string(),
                    first_row: 2,
                },
                "duplicate_recipient",
            ),
            (
                RowDiagnostic::InvalidEmailAddress {
                    column: "email".to_string(),
                    value: "bad".to_string(),
                },
                "invalid_email_address",
            ),
            (
                RowDiagnostic::UnconfirmedFormula {
                    column: "total".to_string(),
                    formula: "1+1".to_string(),
                    reason: "stale".to_string(),
                },
                "unconfirmed_formula",
            ),
            (
                RowDiagnostic::FormulaError {
                    column: "total".to_string(),
                    formula: "1/0".to_string(),
                    code: "#DIV/0!".to_string(),
                },
                "formula_error",
            ),
            (RowDiagnostic::ForeignRow { row_index: 9 }, "foreign_row"),
            (
                RowDiagnostic::DiagnosticsTruncated { omitted: 3 },
                "diagnostics_truncated",
            ),
            (
                RowDiagnostic::OutputBudgetExceeded {
                    bytes: 10,
                    limit: 5,
                },
                "output_budget_exceeded",
            ),
        ];
        for (diag, expected) in cases {
            assert_eq!(diag.code(), expected);
        }
    }

    #[test]
    fn mapping_validation_and_accessors() {
        let err = MergeMapping::new(
            "Hi {{name}}",
            "email",
            vec![FieldMapping::new("name", "  ", true)],
        )
        .expect_err("empty source column must fail");
        assert_eq!(
            err,
            MailMergeError::InvalidMapping(
                "placeholder \"name\" has an empty source column".to_string()
            )
        );

        let err = MergeMapping::new("Hi {{bad{name}}", "email", vec![])
            .expect_err("brace in template placeholder must fail");
        assert_eq!(
            err,
            MailMergeError::InvalidMapping("invalid template placeholder at offset 3".to_string())
        );

        let mapping = MergeMapping::new(
            "Hi {{name}}!",
            "email",
            vec![FieldMapping::new("name", "Name", true)],
        )
        .expect("valid mapping");
        assert_eq!(mapping.template(), "Hi {{name}}!");
        assert_eq!(mapping.recipient_column(), "email");
        assert_eq!(mapping.fields(), &[FieldMapping::new("name", "Name", true)]);
    }

    #[test]
    fn evaluate_row_covers_literal_error_and_missing_recipients() {
        let mapping = MergeMapping::new(
            "Hi {{name}}!",
            "email",
            vec![FieldMapping::new("name", "Name", false)],
        )
        .expect("mapping");

        // Missing recipient header + literal CellValue::Error in extra ragged cell
        let table = make_table(
            &["Name"],
            vec![DataRow {
                row_index: 2,
                cells: vec![
                    Cell::literal_text("Alice"),
                    Cell::literal(CellValue::Error("#REF!".to_string())),
                ],
            }],
        );
        let outcomes = mapping.preview_batch(&table);
        assert_eq!(
            outcomes,
            vec![PreviewOutcome::Blocked {
                row: 2,
                diagnostics: vec![
                    RowDiagnostic::RaggedRow {
                        expected: 1,
                        found: 2,
                    },
                    RowDiagnostic::FormulaError {
                        column: "column_2".to_string(),
                        formula: String::new(),
                        code: "#REF!".to_string(),
                    },
                    RowDiagnostic::MissingRequiredValue {
                        field: "recipient_email".to_string(),
                        column: "email".to_string(),
                    },
                ],
            }]
        );
        assert_eq!(column_name(&table, 5), "column_6");

        // Recipient column exists in headers, but row is short, empty cell, and whitespace cell
        let table = make_table(
            &["Name", "email"],
            vec![
                DataRow {
                    row_index: 2,
                    cells: vec![Cell::literal_text("Short")],
                },
                DataRow {
                    row_index: 3,
                    cells: vec![Cell::literal_text("Empty"), Cell::empty()],
                },
                DataRow {
                    row_index: 4,
                    cells: vec![Cell::literal_text("Blank"), Cell::literal_text("   ")],
                },
                DataRow {
                    row_index: 5,
                    cells: vec![
                        Cell::literal_text("Blocked"),
                        Cell::literal(CellValue::Error("#VALUE!".to_string())),
                    ],
                },
                DataRow {
                    row_index: 6,
                    cells: vec![Cell::literal_text("Invalid"), Cell::literal_text("nope")],
                },
                DataRow {
                    row_index: 7,
                    cells: vec![
                        Cell::literal_text("Ok"),
                        Cell::literal_text("ok@example.com"),
                    ],
                },
            ],
        );
        let outcomes = mapping.preview_batch(&table);
        assert!(matches!(
            &outcomes[0],
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.contains(&RowDiagnostic::MissingRequiredValue {
                    field: "recipient_email".to_string(),
                    column: "email".to_string(),
                })
        ));
        assert!(matches!(
            &outcomes[1],
            PreviewOutcome::Blocked { row: 3, diagnostics }
                if diagnostics == &[RowDiagnostic::MissingRequiredValue {
                    field: "recipient_email".to_string(),
                    column: "email".to_string(),
                }]
        ));
        assert!(matches!(
            &outcomes[2],
            PreviewOutcome::Blocked { row: 4, diagnostics }
                if diagnostics == &[RowDiagnostic::MissingRequiredValue {
                    field: "recipient_email".to_string(),
                    column: "email".to_string(),
                }]
        ));
        // preview_record on the last row walks register_valid_recipient over all prior rows
        let last_preview = mapping.preview_record(&table, &table.rows[5]);
        assert!(matches!(
            last_preview,
            PreviewOutcome::Preview(preview) if preview.rendered == "Hi Ok!" && preview.recipient == "ok@example.com"
        ));

        // Also cover register_valid_recipient when the recipient header itself is missing
        let missing_header_table = make_table(
            &["Name"],
            vec![
                DataRow {
                    row_index: 2,
                    cells: vec![Cell::literal_text("A")],
                },
                DataRow {
                    row_index: 3,
                    cells: vec![Cell::literal_text("B")],
                },
            ],
        );
        assert!(matches!(
            mapping.preview_record(&missing_header_table, &missing_header_table.rows[1]),
            PreviewOutcome::Blocked { row: 3, .. }
        ));
    }

    #[test]
    fn cell_display_str_covers_booleans_and_dates() {
        assert_eq!(
            cell_display_str(&Cell::literal(CellValue::Boolean(true))),
            Some("TRUE")
        );
        assert_eq!(
            cell_display_str(&Cell::literal(CellValue::Boolean(false))),
            Some("FALSE")
        );
        assert_eq!(
            cell_display_str(&Cell::literal(CellValue::Date {
                serial: Some("1".to_string()),
                iso: "1900-01-01".to_string(),
                system: Some(DateSystem::Excel1900),
            })),
            Some("1900-01-01")
        );
        assert_eq!(cell_display_str(&Cell::empty()), None);
    }

    #[test]
    fn output_budget_blocks_recipient_and_overflow() {
        let overflow = check_output_budget(2, usize::MAX, 1)
            .expect_err("batch byte addition overflow must block");
        assert_eq!(
            overflow,
            PreviewOutcome::Blocked {
                row: 2,
                diagnostics: vec![RowDiagnostic::OutputBudgetExceeded {
                    bytes: usize::MAX,
                    limit: MAX_BATCH_RENDERED_BYTES,
                }],
            }
        );

        let over_row = check_output_budget(2, 0, MAX_RENDERED_ROW_BYTES + 1)
            .expect_err("row exceeding limit must block");
        assert_eq!(
            over_row,
            PreviewOutcome::Blocked {
                row: 2,
                diagnostics: vec![RowDiagnostic::OutputBudgetExceeded {
                    bytes: MAX_RENDERED_ROW_BYTES + 1,
                    limit: MAX_RENDERED_ROW_BYTES,
                }],
            }
        );

        let mapping = MergeMapping::new("Hi", "email", vec![]).expect("mapping");
        let table = make_table(
            &["email"],
            vec![DataRow {
                row_index: 2,
                cells: vec![Cell::literal_text("alice@example.com")],
            }],
        );
        let mut seen = BTreeMap::new();
        let mut diag_budget = DiagnosticBudget::new();
        let mut out_budget = OutputBudget::new();
        out_budget.used_bytes = MAX_BATCH_RENDERED_BYTES;
        let outcome = mapping.evaluate_row(
            &table,
            &table.rows[0],
            &mut seen,
            &mut diag_budget,
            &mut out_budget,
        );
        assert_eq!(
            outcome,
            PreviewOutcome::Blocked {
                row: 2,
                diagnostics: vec![RowDiagnostic::OutputBudgetExceeded {
                    bytes: MAX_BATCH_RENDERED_BYTES + "alice@example.com".len(),
                    limit: MAX_BATCH_RENDERED_BYTES,
                }],
            }
        );

        // Also cover formula-confirmed display value
        let mapping_with_confirmed = MergeMapping::new(
            "V={{val}}",
            "email",
            vec![FieldMapping::new("val", "Val", true)],
        )
        .expect("mapping");
        let table = make_table(
            &["email", "Val"],
            vec![DataRow {
                row_index: 2,
                cells: vec![
                    Cell::literal_text("bob@example.com"),
                    Cell {
                        value: CellValue::Boolean(true),
                        formula: FormulaStatus::ConfirmedValue {
                            formula: "TRUE()".to_string(),
                            value: "TRUE".to_string(),
                        },
                    },
                ],
            }],
        );
        assert!(matches!(
            mapping_with_confirmed.preview_batch(&table).as_slice(),
            [PreviewOutcome::Preview(preview)] if preview.rendered == "V=TRUE"
        ));
    }

    #[test]
    fn email_validator_rejects_all_malformed_shapes() {
        assert!(!is_valid_email_address(""));
        assert!(!is_valid_email_address("ü@example.com"));
        assert!(!is_valid_email_address("a@b@example.com"));
        assert!(!is_valid_email_address(".a@example.com"));
        assert!(!is_valid_email_address("a.@example.com"));
        assert!(!is_valid_email_address("a..b@example.com"));
        assert!(!is_valid_email_address("a b@example.com"));
        assert!(!is_valid_email_address("a@localhost"));
        assert!(!is_valid_email_address("a@.example.com"));
        assert!(!is_valid_email_address("a@-bad.com"));
        assert!(!is_valid_email_address("a@bad-.com"));
        assert!(!is_valid_email_address("a@bad_domain.com"));
        assert!(is_valid_email_address(
            "a+tag!#$%&'*+-/=?^_`{|}~@sub.example.com"
        ));
    }
}
