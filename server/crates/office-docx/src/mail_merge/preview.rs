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
        }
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
enum TemplatePart {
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
        for row in &table.rows {
            outcomes.push(self.evaluate_row(table, row, &mut seen_recipients));
        }
        outcomes
    }

    /// Preview one isolated record using the table's full duplicate-recipient
    /// context: the first valid occurrence of a recipient renders, while a
    /// later duplicate is blocked with the same diagnostic as
    /// [`Self::preview_batch`].
    pub fn preview_record(&self, table: &DataTable, row: &DataRow) -> PreviewOutcome {
        let mut seen_recipients: BTreeMap<String, usize> = BTreeMap::new();
        let target_position = table
            .rows
            .iter()
            .position(|candidate| std::ptr::eq(candidate, row))
            .or_else(|| {
                table
                    .rows
                    .iter()
                    .position(|candidate| candidate.row_index == row.row_index)
            });
        let prefix_end = target_position.unwrap_or(table.rows.len());
        for candidate in &table.rows[..prefix_end] {
            self.register_valid_recipient(table, candidate, &mut seen_recipients);
        }
        self.evaluate_row(table, row, &mut seen_recipients)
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
    ) -> PreviewOutcome {
        let mut diagnostics: Vec<RowDiagnostic> = Vec::new();
        if row.cells.len() != table.headers.len() {
            diagnostics.push(RowDiagnostic::RaggedRow {
                expected: table.headers.len(),
                found: row.cells.len(),
            });
        }

        for (index, cell) in row.cells.iter().enumerate() {
            let column = table
                .headers
                .get(index)
                .cloned()
                .unwrap_or_else(|| format!("column_{}", index + 1));
            match &cell.formula {
                FormulaStatus::UnconfirmedFormula { formula, reason } => {
                    diagnostics.push(RowDiagnostic::UnconfirmedFormula {
                        column,
                        formula: formula.clone(),
                        reason: reason.clone(),
                    });
                }
                FormulaStatus::FormulaError { formula, code } => {
                    diagnostics.push(RowDiagnostic::FormulaError {
                        column,
                        formula: formula.clone(),
                        code: code.clone(),
                    });
                }
                FormulaStatus::Literal => {
                    if let CellValue::Error(code) = &cell.value {
                        diagnostics.push(RowDiagnostic::FormulaError {
                            column,
                            formula: String::new(),
                            code: code.clone(),
                        });
                    }
                }
                FormulaStatus::ConfirmedValue { .. } => {}
            }
        }

        let mut recipient: Option<String> = None;
        match table.header_index(&self.recipient_column) {
            None => diagnostics.push(RowDiagnostic::MissingRequiredValue {
                field: "recipient_email".to_string(),
                column: self.recipient_column.clone(),
            }),
            Some(index) => match row.cells.get(index) {
                None => diagnostics.push(RowDiagnostic::MissingRequiredValue {
                    field: "recipient_email".to_string(),
                    column: self.recipient_column.clone(),
                }),
                Some(cell) if cell_blocks_value(cell) => {}
                Some(cell) => match cell.display_text() {
                    None => diagnostics.push(RowDiagnostic::MissingRequiredValue {
                        field: "recipient_email".to_string(),
                        column: self.recipient_column.clone(),
                    }),
                    Some(email) if email.trim().is_empty() => {
                        diagnostics.push(RowDiagnostic::MissingRequiredValue {
                            field: "recipient_email".to_string(),
                            column: self.recipient_column.clone(),
                        });
                    }
                    Some(email) => {
                        if is_valid_email_address(&email) {
                            let normalized = email.to_ascii_lowercase();
                            match seen_recipients.get(&normalized) {
                                Some(first_row) => {
                                    diagnostics.push(RowDiagnostic::DuplicateRecipient {
                                        email: email.clone(),
                                        first_row: *first_row,
                                    });
                                }
                                None => {
                                    seen_recipients.insert(normalized, row.row_index);
                                }
                            }
                            recipient = Some(email);
                        } else {
                            diagnostics.push(RowDiagnostic::InvalidEmailAddress {
                                column: self.recipient_column.clone(),
                                value: email,
                            });
                        }
                    }
                },
            },
        }

        let mut snapshot: BTreeMap<String, String> = BTreeMap::new();
        for field in &self.fields {
            let Some(column_index) = table.header_index(&field.column) else {
                diagnostics.push(RowDiagnostic::MissingPlaceholderField {
                    placeholder: field.placeholder.clone(),
                    column: Some(field.column.clone()),
                });
                snapshot.insert(field.placeholder.clone(), String::new());
                continue;
            };
            let cell = row.cells.get(column_index);
            let blocked = cell.is_some_and(cell_blocks_value);
            let value = cell.and_then(Cell::display_text);
            match value.as_deref().filter(|text| !text.trim().is_empty()) {
                Some(text) => {
                    snapshot.insert(field.placeholder.clone(), text.to_string());
                }
                None => {
                    if field.required && !blocked {
                        diagnostics.push(RowDiagnostic::MissingRequiredValue {
                            field: field.placeholder.clone(),
                            column: field.column.clone(),
                        });
                    }
                    snapshot.insert(field.placeholder.clone(), String::new());
                }
            }
        }

        let mapped_placeholders: BTreeSet<&str> = self
            .fields
            .iter()
            .map(|field| field.placeholder.as_str())
            .collect();
        let mut reported_unknown: BTreeSet<String> = BTreeSet::new();
        for part in &self.parts {
            if let TemplatePart::Placeholder(placeholder) = part {
                if !mapped_placeholders.contains(placeholder.as_str())
                    && reported_unknown.insert(placeholder.clone())
                {
                    diagnostics.push(RowDiagnostic::MissingPlaceholderField {
                        placeholder: placeholder.clone(),
                        column: None,
                    });
                }
            }
        }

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
        let mut rendered = String::new();
        for part in &self.parts {
            match part {
                TemplatePart::Literal(text) => rendered.push_str(text),
                TemplatePart::Placeholder(placeholder) => {
                    if let Some(value) = snapshot.get(placeholder) {
                        rendered.push_str(value);
                    }
                }
            }
        }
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

fn parse_template(template: &str) -> Result<Vec<TemplatePart>, MailMergeError> {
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

fn is_valid_email_address(value: &str) -> bool {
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
