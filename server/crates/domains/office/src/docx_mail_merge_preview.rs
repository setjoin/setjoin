//! B09 (#1026). Scoped, in-memory previews of a pinned text template and table.
//! No file access, draft creation, approval or delivery.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_office_docx::mail_merge::{
    compute_data_table_content_sha256, parse_csv, parse_xlsx, ApprovalPolicy, CsvOptions,
    DataTable, DataVersion, FieldMapping, FormulaPolicy, MergeMapping, PreviewOutcome,
    RecipientPreview, RowDiagnostic, SourceEncoding, TableLimits, XlsxOptions,
};

use crate::docx_mail_merge_plan::MergePolicy;

const MAX_SOURCE_BYTES: usize = 4_194_304;
const MAX_ROWS: usize = 1_000;
const MAX_COLUMNS: usize = 64;
const MAX_NAME_BYTES: usize = 128;
const MAX_TEMPLATE_BYTES: usize = 16_384;
const MAX_SUBSTITUTIONS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant: NonZeroU64,
    pub actor: ActorId,
    pub mailbox: MailboxId,
    pub sender: NonZeroU64,
    pub merge_id: NonZeroU64,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Source {
    Csv {
        encoding: SourceEncoding,
        delimiter: u8,
    },
    Xlsx {
        sheet: String,
        formula_policy: FormulaPolicy,
    },
}

/// Trusted selection for one merge. Advance revision on any edit or permission
/// change, including a revert. The attachment version identifies the ordered
/// per-row manifest, including the empty manifest when there are no attachments.
#[derive(Clone, PartialEq, Eq)]
pub struct PreviewGrant {
    pub scope: Scope,
    pub revision: NonZeroU64,
    pub policy: MergePolicy,
    pub attachment_version: DataVersion,
    pub template_version: DataVersion,
    pub data_version: DataVersion,
    pub source: Source,
    pub headers: Vec<String>,
    pub recipient_column: String,
    pub fields: Vec<FieldMapping>,
}

/// Resolve independently of the renderer on every call. None denies access.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub active: Scope,
    pub grant: Option<&'a PreviewGrant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    SelectionChanged,
    InvalidSelection,
    InvalidMapping,
    InvalidSource,
    /// Stable engine error code without source values or workbook contents.
    Reader(&'static str),
    VersionMismatch,
    HeaderMismatch,
    EmptyTable,
    UnknownRow,
}

/// A ready row binds the exact recipient and body to the parsed snapshot and
/// grant. Discard the borrowed view when switching records or losing access.
pub enum Record<'a> {
    Ready {
        grant: &'a PreviewGrant,
        source_content_sha256: &'a str,
        preview: &'a RecipientPreview,
        body_sha256: String,
    },
    Blocked {
        row: usize,
        diagnostics: &'a [RowDiagnostic],
    },
}

pub struct PreviewPlan {
    grant: PreviewGrant,
    source_content_sha256: String,
    rows: BTreeMap<usize, PreviewOutcome>,
}

fn valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES && !name.trim().is_empty() && !name.chars().any(char::is_control)
}

impl<'a> Access<'a> {
    fn resolve(self) -> Result<&'a PreviewGrant, Error> {
        let grant = self
            .grant
            .filter(|g| g.scope == self.active)
            .ok_or(Error::Denied)?;
        if grant.policy.policy == ApprovalPolicy::Unknown || grant.policy.version == 0 {
            return Err(Error::Denied);
        }
        if !(1..=MAX_COLUMNS).contains(&grant.headers.len())
            || grant.fields.len() > MAX_COLUMNS
            || !valid_name(&grant.recipient_column)
            || grant.headers.iter().any(|name| !valid_name(name))
            || grant
                .fields
                .iter()
                .any(|field| !valid_name(&field.column) || !valid_name(&field.placeholder))
            || matches!(&grant.source, Source::Xlsx { sheet, .. } if !valid_name(sheet))
        {
            return Err(Error::InvalidSelection);
        }
        Ok(grant)
    }
}

impl Source {
    fn parse(&self, bytes: &[u8]) -> Result<DataTable, Error> {
        let limits = TableLimits {
            max_input_bytes: MAX_SOURCE_BYTES,
            max_rows: MAX_ROWS,
            max_columns: MAX_COLUMNS,
            max_cell_bytes: 8_192,
            max_materialized_bytes: 8_388_608,
            ..TableLimits::default()
        };
        match self {
            Self::Csv {
                encoding,
                delimiter,
            } => parse_csv(
                bytes,
                &CsvOptions {
                    encoding: *encoding,
                    delimiter: *delimiter,
                    limits,
                },
            )
            .map_err(|error| Error::Reader(error.code())),
            Self::Xlsx {
                sheet,
                formula_policy,
            } => {
                let table = parse_xlsx(
                    bytes,
                    &XlsxOptions {
                        sheet_name: sheet.clone(),
                        formula_policy: *formula_policy,
                        limits,
                    },
                )
                .map_err(|error| Error::Reader(error.code()))?;
                // The reader allows case-insensitive lookup. The selected
                // sheet must also agree exactly with the reviewed spelling.
                if table.sheet.as_ref() != Some(sheet)
                    || table.rows.iter().any(|row| row.row_index > 1_048_576)
                {
                    return Err(Error::InvalidSource);
                }
                Ok(table)
            }
        }
    }
}

impl PreviewPlan {
    /// Parse internally so a caller cannot substitute edited cells under a
    /// genuine source digest. Row 1 supplies the exact ordered header list.
    pub fn open(access: Access<'_>, template: &str, bytes: &[u8]) -> Result<Self, Error> {
        let grant = access.resolve()?;
        if template.len() > MAX_TEMPLATE_BYTES
            || template.trim().is_empty()
            || template.contains('\0')
            || template.matches("{{").count() > MAX_SUBSTITUTIONS
        {
            return Err(Error::InvalidMapping);
        }
        if bytes.is_empty() || bytes.len() > MAX_SOURCE_BYTES {
            return Err(Error::InvalidSource);
        }
        if DataVersion::from_bytes(template.as_bytes()) != grant.template_version
            || DataVersion::from_bytes(bytes) != grant.data_version
        {
            return Err(Error::VersionMismatch);
        }
        let mapping = MergeMapping::new(
            template,
            grant.recipient_column.clone(),
            grant.fields.clone(),
        )
        .map_err(|_| Error::InvalidMapping)?;
        let table = grant.source.parse(bytes)?;
        if table.headers != grant.headers {
            return Err(Error::HeaderMismatch);
        }
        if table.rows.is_empty() {
            return Err(Error::EmptyTable);
        }

        // One batch preserves duplicate detection and output/diagnostic
        // budgets even if the user jumps straight to the last source row.
        let mut rows = BTreeMap::new();
        for outcome in mapping.preview_batch(&table) {
            let index = match &outcome {
                PreviewOutcome::Preview(preview) => preview.row_index,
                PreviewOutcome::Blocked { row, .. } => *row,
            };
            if rows.insert(index, outcome).is_some() {
                return Err(Error::InvalidSource);
            }
        }
        Ok(Self {
            grant: grant.clone(),
            source_content_sha256: compute_data_table_content_sha256(&table),
            rows,
        })
    }

    fn check(&self, access: Access<'_>) -> Result<(), Error> {
        if access.resolve()? != &self.grant {
            return Err(Error::SelectionChanged);
        }
        Ok(())
    }

    /// XLSX source row numbers may have gaps. Never substitute a position.
    pub fn row_numbers(
        &self,
        access: Access<'_>,
    ) -> Result<impl Iterator<Item = usize> + '_, Error> {
        self.check(access)?;
        Ok(self.rows.keys().copied())
    }

    pub fn select(&self, access: Access<'_>, row: usize) -> Result<Record<'_>, Error> {
        self.check(access)?;
        match self.rows.get(&row).ok_or(Error::UnknownRow)? {
            PreviewOutcome::Preview(preview) => Ok(Record::Ready {
                grant: &self.grant,
                source_content_sha256: &self.source_content_sha256,
                preview,
                body_sha256: crate::token_hash(&preview.rendered),
            }),
            PreviewOutcome::Blocked { diagnostics, .. } => Ok(Record::Blocked { row, diagnostics }),
        }
    }
}

#[cfg(test)]
mod tests;
