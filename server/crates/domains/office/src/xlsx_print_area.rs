//! C08. Review a pinned CSV and stage a single-sheet report in memory.
//! The host supplies authenticated scope, current visibility and explicit
//! approval. No Drive reads, storage writes or permission decisions here.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_spreadsheet::print_pdf::{
    export_workbook_pdf, parse_csv, CellRange, ColumnType, CsvImport, CsvOptions, PrintSettings,
    SourceBinding, SourceEncoding,
};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use sha2::{Digest as ShaDigest, Sha256};
use std::num::NonZeroU64;

const MAX_BYTES: usize = 1_048_576;
const MAX_ROWS: usize = 255; // plus the header
const MAX_COLUMNS: usize = 32;
const MAX_PAGES: usize = 100;
const MAX_PDF_BYTES: usize = 8_388_608;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: NonZeroU64,
    pub actor: ActorId,
    pub space: SpaceId,
    pub file: NodeId,
}

/// Trusted snapshot. Hidden coordinates are strictly increasing and one-based
/// in the original import, before print-area selection or pagination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Source {
    pub scope: Scope,
    pub version: VersionId,
    pub csv_sha256: Digest,
    pub hidden_rows: Vec<u32>,
    pub hidden_columns: Vec<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Import {
    pub delimiter: u8,
    pub encoding: SourceEncoding,
    /// Exactly one choice per column. Auto is an explicit choice.
    pub columns: Vec<ColumnType>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Layout {
    /// Include row one, the repeated CSV header, and at least one detail row.
    pub area: CellRange,
    pub header_template: String,
    /// Break before these original worksheet rows, in ascending order.
    pub row_breaks: Vec<u32>,
    pub expected_pages: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    WrongScope,
    SourceMismatch,
    Limit,
    InvalidImport,
    InvalidVisibility,
    InvalidLayout,
    RenderFailed,
    PageMismatch,
    ApprovalMismatch,
    ReportChanged,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Review {
    pub source: Source,
    pub import: Import,
    pub layout: Layout,
    pub pdf_sha256: Digest,
    /// Per-slot sequence. Even two layouts with identical bytes compete.
    pub generation: u64,
}

/// Only the checked renderer constructs reports. Neither the review nor the
/// PDF can be edited between inspection and publication.
pub struct Report {
    review: Review,
    pdf: Vec<u8>,
}

impl Report {
    pub fn review(&self) -> &Review {
        &self.review
    }

    pub fn pdf(&self) -> &[u8] {
        &self.pdf
    }
}

pub struct ReportSlot {
    scope: Scope,
    current: Option<Report>,
}

impl ReportSlot {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            current: None,
        }
    }

    pub fn current(&self) -> Option<&Report> {
        self.current.as_ref()
    }

    fn next_generation(&self) -> Result<u64, Refusal> {
        self.current()
            .map_or(0, |report| report.review.generation)
            .checked_add(1)
            .ok_or(Refusal::Limit)
    }

    pub fn preview(
        &self,
        source: Source,
        bytes: &[u8],
        import: Import,
    ) -> Result<Preview, Refusal> {
        if source.scope != self.scope {
            return Err(Refusal::WrongScope);
        }
        if bytes.len() > MAX_BYTES || !(1..=MAX_COLUMNS).contains(&import.columns.len()) {
            return Err(Refusal::Limit);
        }
        let digest = Sha256::digest(bytes);
        if Digest(digest.into()) != source.csv_sha256 {
            return Err(Refusal::SourceMismatch);
        }
        let options = CsvOptions {
            delimiter: import.delimiter,
            has_header: true,
            allow_ragged: false,
            allow_formulas: false,
            max_rows: MAX_ROWS,
            max_columns: import.columns.len(),
            max_field_chars: 256,
            max_input_bytes: MAX_BYTES,
            column_types: import.columns.clone(),
        };
        let csv = parse_csv(bytes, &options).map_err(|_| Refusal::InvalidImport)?;
        if csv.encoding != import.encoding
            || csv.column_count() != import.columns.len()
            || csv.rows.is_empty()
            || csv.headers.iter().any(|name| name.trim().is_empty())
            || csv.rows.iter().flat_map(|row| &row.cells).any(|cell| {
                cell.formula.is_some()
                    || matches!(cell.value, CellValue::Number(n) if !n.is_finite())
            })
        {
            return Err(Refusal::InvalidImport);
        }
        let height = csv.row_count().checked_add(1).ok_or(Refusal::Limit)?;
        if !valid_positions(&source.hidden_rows, height)
            || !valid_positions(&source.hidden_columns, csv.column_count())
        {
            return Err(Refusal::InvalidVisibility);
        }
        Ok(Preview {
            source,
            import,
            csv,
            sha256: format!("{digest:x}"),
            generation: self.next_generation()?,
        })
    }

    /// Recheck fresh host evidence and the exact approved review before the
    /// only mutation. A failed or competing export leaves the prior PDF intact.
    pub fn publish(
        &mut self,
        live: &Source,
        approved: &Review,
        report: Report,
    ) -> Result<(), Refusal> {
        if live.scope != self.scope || report.review.source.scope != self.scope {
            return Err(Refusal::WrongScope);
        }
        if live != &report.review.source {
            return Err(Refusal::SourceMismatch);
        }
        if approved != &report.review {
            return Err(Refusal::ApprovalMismatch);
        }
        if self.next_generation()? != report.review.generation {
            return Err(Refusal::ReportChanged);
        }
        self.current = Some(report);
        Ok(())
    }
}

fn valid_positions(positions: &[u32], limit: usize) -> bool {
    positions.len() <= limit
        && positions.is_sorted_by(|a, b| a < b)
        && positions
            .iter()
            .all(|&p| usize::try_from(p).is_ok_and(|n| (1..=limit).contains(&n)))
}

pub struct Preview {
    source: Source,
    import: Import,
    csv: CsvImport,
    sha256: String,
    generation: u64,
}

impl Preview {
    /// Full source preview for the authorized importer only. This includes
    /// per-column samples and warnings that must never accompany the PDF.
    pub fn csv(&self) -> &CsvImport {
        &self.csv
    }

    pub fn prepare(&self, layout: Layout) -> Result<Report, Refusal> {
        let end = layout.area.end();
        let height = self.csv.row_count().checked_add(1).ok_or(Refusal::Limit)?;
        if layout.area.start().row() != 1
            || usize::try_from(end.row()).map_err(|_| Refusal::Limit)? > height
            || usize::try_from(end.column()).map_err(|_| Refusal::Limit)? > self.csv.column_count()
            || layout.header_template.len() > 128
            || layout.header_template.trim().is_empty()
            || layout.header_template.chars().any(char::is_control)
            || !(1..=MAX_PAGES).contains(&layout.expected_pages)
            || !valid_positions(&layout.row_breaks, height)
            || layout.row_breaks.len() >= layout.expected_pages
        {
            return Err(Refusal::InvalidLayout);
        }

        // Project first. Neither repeated bands nor an engine fallback to the
        // used range can reach a hidden or out-of-area cell.
        let rows: Vec<_> = (1..=end.row())
            .filter(|r| self.source.hidden_rows.binary_search(r).is_err())
            .collect();
        let columns: Vec<_> = (layout.area.start().column()..=end.column())
            .filter(|c| self.source.hidden_columns.binary_search(c).is_err())
            .collect();
        if rows.first() != Some(&1) || rows.len() < 2 || columns.is_empty() {
            return Err(Refusal::InvalidVisibility);
        }
        let mut row_breaks = Vec::with_capacity(layout.row_breaks.len());
        for row in &layout.row_breaks {
            let index = rows
                .binary_search(row)
                .map_err(|_| Refusal::InvalidLayout)?;
            if index < 2 {
                return Err(Refusal::InvalidLayout);
            }
            row_breaks.push(one_based(index)?);
        }
        let workbook = self.project(&rows, &columns)?;
        let area = CellRange::new(
            address(1, 1)?,
            address(
                u32::try_from(rows.len()).map_err(|_| Refusal::Limit)?,
                u32::try_from(columns.len()).map_err(|_| Refusal::Limit)?,
            )?,
        );
        let binding = SourceBinding {
            label: None,
            revision: Some(self.source.version.decimal()),
            sha256: self.sha256.clone(),
        };
        let settings = PrintSettings {
            area: Some(area),
            header_template: Some(layout.header_template.clone()),
            repeat_rows: Some((1, 1)),
            row_breaks,
            max_pages: MAX_PAGES,
            max_printed_cells: 8192,
            source_binding: Some(binding.clone()),
            ..PrintSettings::default()
        };
        let output =
            export_workbook_pdf(&workbook, &settings).map_err(|_| Refusal::RenderFailed)?;
        let diagnostics = &output.diagnostics;
        if diagnostics.page_count != layout.expected_pages {
            return Err(Refusal::PageMismatch);
        }
        if output.bytes.is_empty()
            || output.bytes.len() > MAX_PDF_BYTES
            || output.source_binding != binding
            || diagnostics.source_binding != binding
            || diagnostics.print_area != area
            || diagnostics.excluded_cells != 0
            || !diagnostics.formula_cells.is_empty()
            || !diagnostics.overflows.is_empty()
        {
            return Err(Refusal::RenderFailed);
        }
        Ok(Report {
            review: Review {
                source: self.source.clone(),
                import: self.import.clone(),
                layout,
                pdf_sha256: Digest(Sha256::digest(&output.bytes).into()),
                generation: self.generation,
            },
            pdf: output.bytes,
        })
    }

    fn project(&self, rows: &[u32], columns: &[u32]) -> Result<Workbook, Refusal> {
        let original = self
            .csv
            .to_workbook("Details")
            .map_err(|_| Refusal::InvalidImport)?;
        let mut book = Workbook::with_sheet_name("Details").map_err(|_| Refusal::RenderFailed)?;
        let mut has_detail = false;
        for (y, &row) in rows.iter().enumerate() {
            for (x, &column) in columns.iter().enumerate() {
                if let Some(cell) = original.cell(0, address(row, column)?) {
                    has_detail |= row > 1 && !cell.value.is_empty();
                    book.set_cell_value(
                        0,
                        address(one_based(y)?, one_based(x)?)?,
                        cell.value.clone(),
                    )
                    .map_err(|_| Refusal::RenderFailed)?;
                }
            }
        }
        if !has_detail {
            return Err(Refusal::InvalidLayout);
        }
        Ok(book)
    }
}

fn one_based(index: usize) -> Result<u32, Refusal> {
    u32::try_from(index)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(Refusal::Limit)
}

fn address(row: u32, column: u32) -> Result<CellAddr, Refusal> {
    CellAddr::new(row, column).map_err(|_| Refusal::InvalidLayout)
}

#[cfg(test)]
mod tests;
