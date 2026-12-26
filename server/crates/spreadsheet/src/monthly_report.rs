//! I01. One caller-owned personal draft per approved monthly report.
//! There is no submission capability or persistent store in this module.

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::fmt;

use crate::charts::PlotValue;
use crate::monthly_report_recovery::Pending;
use crate::print_pdf::{
    export_workbook_pdf, hash_layout, parse_iso_date, sha256_hex, CanonicalHasher, PrintPdfError,
    PrintSettings, SourceBinding,
};
use crate::{pivot, recalc, Cell, CellAddr, CellValue, ExcelDate, Limits, RecalcMode, Workbook};

pub const MAX_RECIPIENTS: usize = 32;
pub const MAX_PDF_BYTES: usize = 8 * 1024 * 1024;
const MAX_PAGES: usize = 100;
const MAX_CELLS: usize = 8192;
const MAX_XLSX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct MonthlyReportRequest {
    /// Caller-approved revision and lowercase SHA-256 of the original XLSX.
    pub source: SourceBinding,
    /// ISO calendar day within the reporting month. Also fixes TODAY and NOW.
    pub as_of: String,
    pub recipients: Vec<String>,
    /// Both sheet name and print area must be explicit.
    pub print: PrintSettings,
    /// Numeric cells on the printed sheet, including fresh pivot display cells.
    pub expected_totals: BTreeMap<CellAddr, f64>,
    pub expected_pages: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DraftMessage {
    pub recipients: Vec<String>,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, PartialEq)]
pub struct MonthlyReportDraft {
    pub idempotency_key: String,
    pub source: SourceBinding,
    pub as_of: String,
    pub message: DraftMessage,
    pub totals: BTreeMap<CellAddr, f64>,
    pub pages: usize,
    pub refreshed_pivots: Vec<String>,
    pub refreshed_charts: Vec<String>,
    pub pdf_bytes: Vec<u8>,
    pub pdf_sha256: String,
    pub send_allowed: bool,
}

/// Verified export, before attaching it to a personal message.
pub(crate) struct ReportPdf {
    pub(crate) sha256: String,
    bytes: Vec<u8>,
    totals: BTreeMap<CellAddr, f64>,
    pages: usize,
    refreshed_pivots: Vec<String>,
    refreshed_charts: Vec<String>,
}

#[derive(Debug)]
pub enum MonthlyReportError {
    InvalidRecipients,
    InvalidPeriod,
    InvalidSettings,
    SourceMismatch,
    CalculationFailed,
    UnstablePivot,
    TotalMismatch(CellAddr),
    PageMismatch { expected: usize, actual: usize },
    ClippedOutput,
    LimitExceeded,
    Workbook(crate::Error),
    Print(PrintPdfError),
    DraftModified,
    DraftDeleted,
    DraftAlreadySent,
    UnknownDraft,
    UnknownRun,
    NewRunRequired,
    InvalidRunBinding,
    StaleCredential,
    ExpiredToken,
    PermissionRevoked,
    BatchApprovalForbidden,
    PdfMismatch,
}

impl fmt::Display for MonthlyReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workbook(e) => e.fmt(f),
            Self::Print(e) => e.fmt(f),
            other => write!(f, "monthly report refused: {other:?}"),
        }
    }
}

impl std::error::Error for MonthlyReportError {}

impl From<crate::Error> for MonthlyReportError {
    fn from(e: crate::Error) -> Self {
        Self::Workbook(e)
    }
}

use MonthlyReportError as Error;
type Result<T> = std::result::Result<T, Error>;

// A single ASCII dot-atom mailbox, never a display name or header fragment.
fn valid_recipient(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl MonthlyReportRequest {
    pub(crate) fn validate(&self, xlsx: &[u8]) -> Result<(ExcelDate, String)> {
        let mut seen = BTreeSet::new();
        if !(1..=MAX_RECIPIENTS).contains(&self.recipients.len())
            || self
                .recipients
                .iter()
                .any(|a| !valid_recipient(a) || !seen.insert(a.to_ascii_lowercase()))
        {
            return Err(Error::InvalidRecipients);
        }
        let date = parse_iso_date(&self.as_of)
            .filter(|_| self.as_of.len() == 10)
            .ok_or(Error::InvalidPeriod)?;
        let s = &self.print;
        let (Some(sheet), Some(area)) = (&s.sheet_name, s.area) else {
            return Err(Error::InvalidSettings);
        };
        if sheet.chars().take(32).count() > 31
            || !(1..=MAX_PAGES).contains(&self.expected_pages)
            || !(1..=MAX_CELLS).contains(&self.expected_totals.len())
            || s.row_breaks.len() > MAX_CELLS
            || s.column_breaks.len() > MAX_CELLS
            || [s.header_template.as_ref(), s.footer_template.as_ref()]
                .into_iter()
                .flatten()
                .any(|v| v.len() > 1024)
        {
            return Err(Error::InvalidSettings);
        }
        if xlsx.len() > MAX_XLSX_BYTES {
            return Err(Error::LimitExceeded);
        }
        let valid_id =
            |v: &str| v.len() <= 256 && !v.trim().is_empty() && !v.contains(char::is_control);
        if !self.source.revision.as_deref().is_some_and(valid_id)
            || !self.source.label.as_deref().is_none_or(valid_id)
            || s.source_binding.as_ref().is_some_and(|b| b != &self.source)
            || self.source.sha256 != sha256_hex(xlsx)
        {
            return Err(Error::SourceMismatch);
        }

        // Key only approved inputs. Never let a changed rendering mint a second receipt.
        let mut hash = CanonicalHasher::with_domain(b"setjoin-monthly-report-draft-v1");
        hash.string(&self.source.sha256);
        hash.opt_string(self.source.revision.as_deref());
        hash.opt_string(self.source.label.as_deref());
        hash.string(&self.as_of);
        hash.u64(self.recipients.len() as u64);
        for address in &self.recipients {
            hash.string(address);
        }
        hash_layout(
            &mut hash,
            sheet,
            s,
            area,
            [s.row_breaks.iter(), s.column_breaks.iter()],
        );
        hash.u64(self.expected_pages as u64);
        for (addr, amount) in &self.expected_totals {
            if !area.contains(*addr) || !amount.is_finite() {
                return Err(Error::TotalMismatch(*addr));
            }
            hash.string(&addr.to_a1());
            hash.f64(*amount);
        }
        Ok((date, hash.finish()))
    }

    pub(crate) fn admit(xlsx: &[u8], date: ExcelDate) -> Result<Workbook> {
        let limits = Limits {
            max_package_bytes: MAX_XLSX_BYTES,
            max_entries: 128,
            max_part_bytes: 4 * 1024 * 1024,
            max_uncompressed_bytes: 12 * 1024 * 1024,
            max_sheets: 32,
            max_cells: MAX_CELLS,
        };
        let mut book = Workbook::from_bytes_with_limits(xlsx, &limits)?;
        refresh(&mut book, date)?;
        Ok(book)
    }

    pub(crate) fn export(&self, book: &Workbook) -> Result<ReportPdf> {
        let mut print = self.print.clone();
        print.max_pages = print.max_pages.min(MAX_PAGES);
        print.max_printed_cells = print.max_printed_cells.min(MAX_CELLS);
        print.source_binding = Some(self.source.clone());
        let sheet = print
            .sheet_name
            .as_deref()
            .and_then(|name| book.sheet_index(name))
            .ok_or(Error::InvalidSettings)?;
        let staged = print_copy(book, sheet, &print)?;
        let mut totals = BTreeMap::new();
        for (&addr, &expected) in &self.expected_totals {
            let Some(CellValue::Number(actual)) = staged.cell(sheet, addr).map(|c| &c.value) else {
                return Err(Error::TotalMismatch(addr));
            };
            if *actual != expected {
                return Err(Error::TotalMismatch(addr));
            }
            totals.insert(addr, *actual);
        }
        let pdf = export_workbook_pdf(&staged, &print).map_err(Error::Print)?;
        let d = &pdf.diagnostics;
        if pdf.bytes.len() > MAX_PDF_BYTES {
            return Err(Error::LimitExceeded);
        }
        if pdf.source_binding != self.source || d.source_binding != self.source {
            return Err(Error::SourceMismatch);
        }
        if d.page_count != self.expected_pages {
            return Err(Error::PageMismatch {
                expected: self.expected_pages,
                actual: d.page_count,
            });
        }
        for &addr in self.expected_totals.keys() {
            if d.hidden_rows.contains(&addr.row()) || d.hidden_columns.contains(&addr.column()) {
                return Err(Error::TotalMismatch(addr));
            }
        }
        if !d.overflows.is_empty() {
            return Err(Error::ClippedOutput);
        }
        Ok(ReportPdf {
            totals,
            pages: d.page_count,
            refreshed_pivots: book
                .pivot_tables()
                .iter()
                .map(|p| p.definition().name.clone())
                .collect(),
            refreshed_charts: book
                .charts()
                .iter()
                .map(|c| c.definition().name.clone())
                .collect(),
            sha256: sha256_hex(&pdf.bytes),
            bytes: pdf.bytes,
        })
    }

    pub(crate) fn attach(&self, key: String, pdf: ReportPdf) -> MonthlyReportDraft {
        MonthlyReportDraft {
            idempotency_key: key,
            source: self.source.clone(),
            as_of: self.as_of.clone(),
            message: DraftMessage {
                recipients: self.recipients.clone(),
                subject: format!("Monthly report {}", &self.as_of[..7]),
                body: format!("Attached is the monthly report as of {}.", self.as_of),
            },
            totals: pdf.totals,
            pages: pdf.pages,
            refreshed_pivots: pdf.refreshed_pivots,
            refreshed_charts: pdf.refreshed_charts,
            pdf_sha256: pdf.sha256,
            pdf_bytes: pdf.bytes,
            send_allowed: false,
        }
    }
}

fn refresh(book: &mut Workbook, date: ExcelDate) -> Result<()> {
    book.set_local_clock(Some(date));
    // On reopen GETPIVOTDATA has no current snapshot. Seed all pivots from
    // calculated rows before the final formula and C07 projection pass.
    if !book.pivot_tables().is_empty() {
        book.set_random_seed(0);
        if recalc::recalculate(book, RecalcMode::Full)?.has_cycles() {
            return Err(Error::CalculationFailed);
        }
        for i in 0..book.pivot_tables().len() {
            book.publish_pivot(i, book.pivot_tables()[i].version())?;
        }
    }
    let before = book.pivot_tables().to_vec();
    book.set_random_seed(0);
    let report = book.recalculate()?;
    if report.has_cycles() || report.total_formulas != report.recalculated {
        return Err(Error::CalculationFailed);
    }
    for (i, previous) in before.iter().enumerate() {
        // C07 rebuilt linked pivots. Explicitly rebuild every unlinked one
        // from this very same calculation, without resampling volatiles.
        if book.pivot_tables()[i].version() == previous.version() {
            let version = previous
                .version()
                .checked_add(1)
                .ok_or(Error::CalculationFailed)?;
            book.publish_pivot(i, version)?;
        }
        let current = book.pivot_tables()[i]
            .current()
            .ok_or(Error::CalculationFailed)?;
        if previous
            .current()
            .is_none_or(|s| s.records != current.records)
        {
            return Err(Error::UnstablePivot);
        }
    }
    for chart in book.charts() {
        let snapshot = chart.current().ok_or(Error::CalculationFailed)?;
        if snapshot
            .series
            .iter()
            .flat_map(|s| &s.points)
            .any(|p| matches!(p.value, PlotValue::Error(_)))
        {
            return Err(Error::CalculationFailed);
        }
    }
    Ok(())
}

fn print_copy(book: &Workbook, sheet: usize, print: &PrintSettings) -> Result<Workbook> {
    // C08 normally prints formula text. Flatten only the private C06 display
    // projection, including ghost cells that have no authored worksheet row.
    let mut copy = pivot::display::stage(book)?;
    for s in &mut copy.sheets {
        for cell in s.rows.values_mut().flat_map(|r| r.cells.values_mut()) {
            if cell.formula.take().is_some() {
                cell.value = cell.cached.take().ok_or(Error::CalculationFailed)?;
            }
            if matches!(cell.value, CellValue::Error(_)) {
                return Err(Error::CalculationFailed);
            }
        }
    }
    let area = print.area.ok_or(Error::InvalidSettings)?;
    let in_scope = |addr: CellAddr| {
        let row = addr.row();
        let col = addr.column();
        ((area.start().row()..=area.end().row()).contains(&row)
            || print
                .repeat_rows
                .is_some_and(|(a, b)| (a..=b).contains(&row)))
            && ((area.start().column()..=area.end().column()).contains(&col)
                || print
                    .repeat_columns
                    .is_some_and(|(a, b)| (a..=b).contains(&col)))
    };
    let target = &mut copy.sheets[sheet];
    for (&(index, addr), value) in &book.calc.spill.ghost_values {
        if matches!(value, CellValue::Error(_)) {
            return Err(Error::CalculationFailed);
        }
        if index == sheet && in_scope(addr) {
            let row = target.rows.entry(addr.row()).or_default();
            let cell = row.cells.entry(addr.column()).or_insert(Cell {
                formula: None,
                cached: None,
                style: None,
                value: CellValue::Empty,
            });
            cell.value = value.clone();
        }
    }
    // Bound expansion before C08 allocates pages, including repeated bands.
    if target.cells().any(|(addr, c)| in_scope(addr) &&
        matches!(&c.value, CellValue::Text(t) if t.len() > 1024 || t.matches(['\n', '\r']).count() >= 8)) {
        return Err(Error::LimitExceeded);
    }
    Ok(copy)
}

pub(crate) enum Stored {
    Pending(Pending),
    Personal {
        draft: Box<MonthlyReportDraft>,
        modified: bool,
    },
    Deleted,
    Sent,
}

impl Stored {
    pub(crate) fn confirmed(&self) -> Result<&MonthlyReportDraft> {
        match self {
            Self::Personal { modified: true, .. } => Err(Error::DraftModified),
            Self::Personal { draft, .. } => Ok(draft),
            Self::Deleted => Err(Error::DraftDeleted),
            Self::Sent => Err(Error::DraftAlreadySent),
            Self::Pending(_) => Err(Error::UnknownDraft),
        }
    }
}

/// Keep one store per personal mailbox, including its terminal tombstones.
#[derive(Default)]
pub struct MonthlyReportStore {
    pub(crate) records: BTreeMap<String, Stored>,
}

impl MonthlyReportStore {
    /// Validate before lookup. Publish only after every calculation and PDF check succeeds.
    pub fn prepare(
        &mut self,
        xlsx: &[u8],
        request: &MonthlyReportRequest,
    ) -> Result<&MonthlyReportDraft> {
        let (date, key) = request.validate(xlsx)?;
        let record = match self.records.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let book = MonthlyReportRequest::admit(xlsx, date)?;
                let draft = request.attach(entry.key().clone(), request.export(&book)?);
                entry.insert(Stored::Personal {
                    draft: Box::new(draft),
                    modified: false,
                })
            }
        };
        record.confirmed()
    }

    pub fn draft_count(&self) -> usize {
        self.records
            .values()
            .filter(|r| matches!(r, Stored::Personal { .. }))
            .count()
    }

    pub fn get(&self, key: &str) -> Option<&MonthlyReportDraft> {
        match self.records.get(key)? {
            Stored::Personal { draft, .. } => Some(draft),
            _ => None,
        }
    }

    /// Handing out edit access permanently invalidates automatic replay.
    pub fn edit(&mut self, key: &str) -> Result<&mut DraftMessage> {
        match self.personal(key)? {
            Stored::Personal { draft, modified } => {
                *modified = true;
                Ok(&mut draft.message)
            }
            _ => Err(Error::UnknownDraft),
        }
    }

    pub fn mark_deleted(&mut self, key: &str) -> Result<()> {
        *self.personal(key)? = Stored::Deleted;
        Ok(())
    }

    /// Record an external lifecycle observation. This cannot submit mail.
    pub fn mark_sent(&mut self, key: &str) -> Result<()> {
        *self.personal(key)? = Stored::Sent;
        Ok(())
    }

    fn personal(&mut self, key: &str) -> Result<&mut Stored> {
        match self.records.get_mut(key) {
            Some(Stored::Sent) => Err(Error::DraftAlreadySent),
            Some(Stored::Deleted) => Err(Error::DraftDeleted),
            Some(record @ Stored::Personal { .. }) => Ok(record),
            Some(Stored::Pending(_)) | None => Err(Error::UnknownDraft),
        }
    }
}
