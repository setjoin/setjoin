//! Pinned XLSX editing through the Office save contract.
#![forbid(unsafe_code)]

use crate::external_editor::valid_lock;
use crate::{deadline, decode, invalid, sql, token_hash, token_hash_bytes, user_envelope, Launch};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::ActorId;
use setjoin_pg::{CommandOutcome, ReadWrite, Rejection, StatementFailure, UserTx};
use setjoin_spreadsheet::{CellAddr, CellFormat, CellValue, Error, Limits, Workbook};
use std::io::Cursor;
use zip::ZipArchive;

pub const CONTENT_TYPE: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
pub(super) const LIMITS: Limits = Limits {
    max_package_bytes: 4 * 1024 * 1024,
    max_entries: 128,
    max_part_bytes: 4 * 1024 * 1024,
    max_uncompressed_bytes: 12 * 1024 * 1024,
    max_sheets: 32,
    max_cells: 8192,
};
const MAX_MANIFEST: usize = 8192;
const MAX_FONT_NAME_BYTES: usize = 256;
const MAX_NUMBER_FORMAT_BYTES: usize = 1024;

/// All local refusals precede storage and database writes. Retain the input.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    InvalidLaunch,
    WrongFormat,
    SourceMismatch,
    Limit,
    InvalidPackage,
    Engine(Error),
    Unfaithful,
    FormulaError,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Engine(error)
    }
}

/// Only a reducer-minted Launch can supply identity. Never refresh the base
/// from the current session while preparing or retrying an edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub actor_user_id: ActorId,
    pub launch_id: String,
    pub session_id: String,
    pub file_node_id: i64,
    pub expected_base_version_id: i64,
    pub source_content_sha256: String,
    pub sheets: Value,
    space: i64,
    acl_epoch: Option<i64>,
}

pub struct Edit {
    pin: Pin,
    workbook: Workbook,
    edited_sheets: Option<Value>,
}

pub(super) fn valid_filename(name: &str) -> bool {
    !name.contains(['/', '\\', '\0'])
        && name
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| !stem.trim().is_empty() && ext.eq_ignore_ascii_case("xlsx"))
}

fn identity(book: &Workbook) -> Value {
    let sheets: Vec<_> = book
        .sheets()
        .iter()
        .map(|s| json!({"sheetId": s.sheet_id(), "name": s.name()}))
        .collect();
    json!({"sheetCount": sheets.len(), "sheets": sheets})
}

fn read(bytes: &[u8]) -> Result<Workbook, Refusal> {
    if bytes.len() > LIMITS.max_package_bytes {
        return Err(Refusal::Limit);
    }
    // Admit only single-disk, comment-free classic ZIP. Bound the directory
    // before ZIP allocation. C01 independently checks actual entries and
    // limits both declared and streamed expansion, parts, cells and sheets.
    let end = &bytes[bytes.len().saturating_sub(22)..];
    if !bytes.starts_with(b"PK\x03\x04")
        || end.len() != 22
        || !end.starts_with(b"PK\x05\x06\0\0\0\0")
        || end[8..10] != end[10..12]
        || end[20..] != [0, 0]
    {
        return Err(Refusal::InvalidPackage);
    }
    let count = usize::from(u16::from_le_bytes([end[10], end[11]]));
    if count > LIMITS.max_entries {
        return Err(Refusal::Limit);
    }
    let directory_size = u32::from_le_bytes([end[12], end[13], end[14], end[15]]);
    let directory_offset = u32::from_le_bytes([end[16], end[17], end[18], end[19]]);
    if u64::from(directory_offset) + u64::from(directory_size) != (bytes.len() - 22) as u64
        || bytes[bytes.len().saturating_sub(42)..].starts_with(b"PK\x06\x07")
    {
        return Err(Refusal::InvalidPackage);
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|_| Refusal::InvalidPackage)?;
    if archive.len() != count
        || archive.offset() != 0
        || archive.central_directory_start() != u64::from(directory_offset)
    {
        return Err(Refusal::InvalidPackage);
    }
    // Detect hidden local entries, overlapping data and ambiguous names
    // before the engine sees the central directory's view of the package.
    archive
        .validate_header_consistency()
        .map_err(|_| Refusal::InvalidPackage)?;
    let mut limits = LIMITS;
    let mut remaining = limits.max_uncompressed_bytes as u64;
    for index in 0..count {
        let entry = archive
            .by_index_data(index)
            .map_err(|_| Refusal::InvalidPackage)?;
        if entry.size() > remaining.min(LIMITS.max_part_bytes as u64) {
            return Err(Refusal::Limit);
        }
        if entry.encrypted() || !entry.is_file() && !(entry.is_dir() && entry.size() == 0) {
            return Err(Refusal::InvalidPackage);
        }
        // C01 clones shared strings into cells before check_usage can see
        // them. Budget 64 MiB for the worst case of one string reused in
        // every cell (at most three UTF-8 bytes per UTF-16 code unit).
        if entry.name().map_err(|_| Refusal::InvalidPackage)? == "xl/sharedStrings.xml" {
            let largest = (entry.size() as usize).clamp(1, 3 * setjoin_spreadsheet::MAX_TEXT_UNITS);
            limits.max_cells = limits.max_cells.min(64 * 1024 * 1024 / largest);
        }
        remaining -= entry.size();
    }
    Ok(Workbook::from_bytes_with_limits(bytes, &limits)?)
}

fn calculate(book: &mut Workbook) -> Result<(), Refusal> {
    let report = book.recalculate()?;
    // C01 reports some unsupported expressions as native error results.
    // Never accept input caches as proof of a successful computation.
    if report.has_cycles() || report.recalculated != report.total_formulas {
        return Err(Refusal::FormulaError);
    }
    let mut result_text = 0usize;
    for (index, sheet) in book.sheets().iter().enumerate() {
        for (addr, cell) in sheet.cells() {
            if cell.is_formula() {
                match book.effective_value(index, addr) {
                    None | Some(CellValue::Error(_)) => return Err(Refusal::FormulaError),
                    Some(value) => result_text = result_text.saturating_add(cell_text_bytes(value)),
                }
            }
        }
    }
    check_usage(book, None, result_text)
}

fn cell_text_bytes(value: &CellValue) -> usize {
    match value {
        CellValue::Text(text) | CellValue::Error(text) => text.len(),
        _ => 0,
    }
}

// Bound the expanded model even when many cells share one string. Count
// the proposed replacement instead of the old cell before applying an edit.
fn check_usage(
    book: &Workbook,
    replace: Option<(usize, CellAddr)>,
    mut text: usize,
) -> Result<(), Refusal> {
    let mut cells = usize::from(replace.is_some());
    for (index, sheet) in book.sheets().iter().enumerate() {
        for (addr, cell) in sheet.cells() {
            if Some((index, addr)) != replace {
                cells += 1;
                text = text.saturating_add(
                    cell_text_bytes(&cell.value) + cell.formula.as_ref().map_or(0, String::len),
                );
            }
        }
    }
    if book.sheet_count() > LIMITS.max_sheets
        || cells > LIMITS.max_cells
        || text > LIMITS.max_part_bytes
    {
        return Err(Refusal::Limit);
    }
    Ok(())
}

fn checked_bytes(book: &mut Workbook, sheets: &Value) -> Result<Vec<u8>, Refusal> {
    check_usage(book, None, 0)?;
    if identity(book) != *sheets {
        return Err(Refusal::Unfaithful);
    }
    calculate(book)?;
    let bytes = book.to_bytes()?;
    let mut reopened = read(&bytes)?;
    calculate(&mut reopened)?;
    // Cell equality includes style indices. Resolve each shared style only once.
    let mut styles = std::collections::BTreeSet::new();
    // Both models have now undergone independent full calculations.
    if identity(&reopened) != *sheets
        || book.date1904() != reopened.date1904()
        || book.active_sheet_index() != reopened.active_sheet_index()
        || book.all_defined_names()? != reopened.all_defined_names()?
        || book
            .sheets()
            .iter()
            .zip(reopened.sheets())
            .enumerate()
            .any(|(index, (a, b))| {
                !a.cells().eq(b.cells())
                    || a.cells().any(|(addr, cell)| {
                        styles.insert(cell.style.unwrap_or(0))
                            && book.cell_format(index, addr) != reopened.cell_format(index, addr)
                    })
            })
    {
        return Err(Refusal::Unfaithful);
    }
    Ok(bytes)
}

impl Edit {
    /// Open the exact bytes retrieved for the selected Drive version.
    pub fn open(p: &Launch, expected_base_version_id: i64, bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > LIMITS.max_package_bytes {
            return Err(Refusal::Limit);
        }
        let positive = |key: &str| {
            p[key]
                .as_i64()
                .filter(|v| *v > 0)
                .ok_or(Refusal::InvalidLaunch)
        };
        let uuid = |key: &str| {
            p[key]
                .as_str()
                .and_then(setjoin_contracts::ids::parse_nonzero_uuid)
                .ok_or(Refusal::InvalidLaunch)
        };
        if p["canWrite"] != true || positive("versionId")? != expected_base_version_id {
            return Err(Refusal::InvalidLaunch);
        }
        if p["contentType"] != CONTENT_TYPE || !p["name"].as_str().is_some_and(valid_filename) {
            return Err(Refusal::WrongFormat);
        }
        let source_content_sha256 = token_hash_bytes(bytes);
        if p["size"] != bytes.len() || p["contentSha256"] != source_content_sha256 {
            return Err(Refusal::SourceMismatch);
        }
        let acl_epoch = match p["aclMode"].as_str() {
            Some("legacy" | "shadow") => None,
            Some("acl") => Some(
                p["aclEpoch"]
                    .as_i64()
                    .filter(|v| *v >= 0)
                    .ok_or(Refusal::InvalidLaunch)?,
            ),
            _ => return Err(Refusal::InvalidLaunch),
        };
        let mut workbook = read(bytes)?;
        let pin = Pin {
            actor_user_id: p.actor_user_id().ok_or(Refusal::InvalidLaunch)?,
            launch_id: uuid("launchId")?,
            session_id: uuid("sessionId")?,
            file_node_id: positive("fileNodeId")?,
            space: positive("spaceId")?,
            acl_epoch,
            expected_base_version_id,
            source_content_sha256,
            sheets: identity(&workbook),
        };
        checked_bytes(&mut workbook, &pin.sheets)?;
        Ok(Self {
            pin,
            workbook,
            edited_sheets: None,
        })
    }

    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    pub fn workbook(&self) -> &Workbook {
        &self.workbook
    }

    // Never expose dirty caches through workbook(), even between an edit
    // and prepare(). A failed calculation leaves the prior model intact.
    fn apply(
        &mut self,
        edit: impl FnOnce(&mut Workbook) -> Result<(), Error>,
    ) -> Result<(), Refusal> {
        let mut candidate = self.workbook.clone();
        edit(&mut candidate)?;
        check_usage(&candidate, None, 0)?;
        calculate(&mut candidate)?;
        self.workbook = candidate;
        Ok(())
    }

    pub fn set_value(
        &mut self,
        sheet: usize,
        addr: CellAddr,
        value: CellValue,
    ) -> Result<(), Refusal> {
        check_usage(&self.workbook, Some((sheet, addr)), cell_text_bytes(&value))?;
        self.apply_style_edit(|book| book.set_cell_value(sheet, addr, value))
    }

    pub fn set_formula(
        &mut self,
        sheet: usize,
        addr: CellAddr,
        formula: &str,
    ) -> Result<(), Refusal> {
        check_usage(&self.workbook, Some((sheet, addr)), formula.len())?;
        self.apply_style_edit(|book| book.set_formula(sheet, addr, formula))
    }

    pub fn set_format(
        &mut self,
        sheet: usize,
        addr: CellAddr,
        format: &CellFormat,
    ) -> Result<(), Refusal> {
        if format
            .font_name
            .as_ref()
            .is_some_and(|name| name.len() > MAX_FONT_NAME_BYTES)
            || format.number_format.len() > MAX_NUMBER_FORMAT_BYTES
        {
            return Err(Refusal::Limit);
        }
        self.apply_style_edit(|book| book.set_cell_format(sheet, addr, format))
    }

    // Date/number changes can append styles just like explicit formatting.
    // Check the escaped xl/styles.xml before replacing the last good workbook.
    fn apply_style_edit(
        &mut self,
        edit: impl FnOnce(&mut Workbook) -> Result<(), Error>,
    ) -> Result<(), Refusal> {
        let mut candidate = self.workbook.clone();
        edit(&mut candidate)?;
        let sheets = self.edited_sheets.as_ref().unwrap_or(&self.pin.sheets);
        checked_bytes(&mut candidate, sheets)?;
        self.workbook = candidate;
        Ok(())
    }

    pub fn set_active_sheet(&mut self, index: usize) -> Result<(), Refusal> {
        self.apply(|book| book.set_active_sheet(index))
    }

    // Only explicit structural operations may advance the expected sheet list.
    // Keep the launch pin immutable even after preparing a new version.
    fn restructure(
        &mut self,
        edit: impl FnOnce(&mut Workbook) -> Result<usize, Error>,
    ) -> Result<usize, Refusal> {
        if identity(&self.workbook) != *self.edited_sheets.as_ref().unwrap_or(&self.pin.sheets) {
            return Err(Refusal::Unfaithful);
        }
        let mut candidate = self.workbook.clone();
        let index = edit(&mut candidate)?;
        let sheets = identity(&candidate);
        checked_bytes(&mut candidate, &sheets)?;
        self.workbook = candidate;
        self.edited_sheets = Some(sheets);
        Ok(index)
    }

    pub fn insert_sheet(&mut self, index: usize, name: &str) -> Result<usize, Refusal> {
        self.restructure(|book| book.insert_sheet(index, name))
    }

    pub fn copy_sheet(&mut self, source: usize, name: Option<&str>) -> Result<usize, Refusal> {
        // The engine copies cells but leaves workbook-owned objects behind.
        let book = &self.workbook;
        if book
            .tables()
            .iter()
            .any(|table| table.sheet_index == source)
            || book
                .pivot_tables()
                .iter()
                .any(|pivot| book.sheet_index(&pivot.definition().sheet) == Some(source))
            || book
                .charts()
                .iter()
                .any(|chart| book.sheet_index(&chart.definition().sheet) == Some(source))
        {
            return Err(Refusal::Unfaithful);
        }
        self.restructure(|book| book.copy_sheet(source, name))
    }

    pub fn move_sheet(&mut self, from: usize, to: usize) -> Result<usize, Refusal> {
        self.restructure(|book| book.move_sheet(from, to))
    }

    /// Freeze a deterministic retry payload before starting any I/O.
    pub fn prepare(&mut self) -> Result<Prepared, Refusal> {
        let sheets = self.edited_sheets.as_ref().unwrap_or(&self.pin.sheets);
        let bytes = checked_bytes(&mut self.workbook.clone(), sheets)?;
        let sha = token_hash_bytes(&bytes);
        let manifest = json!([{"sha256":sha, "size":bytes.len(), "xlsx":sheets}]).to_string();
        if manifest.len() > MAX_MANIFEST {
            return Err(Refusal::Limit);
        }
        Ok(Prepared {
            pin: self.pin.clone(),
            sheets: sheets.clone(),
            bytes,
            sha,
            manifest,
        })
    }
}

pub struct Prepared {
    pin: Pin,
    sheets: Value,
    bytes: Vec<u8>,
    sha: String,
    manifest: String,
}

pub struct Request<'a> {
    pub token: &'a str,
    pub operation_key: &'a str,
    pub lock: Option<&'a str>,
    pub operation: [u8; 16],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub version_id: i64,
    pub branch_id: Option<i64>,
    pub conflict: bool,
    pub replayed: bool,
    pub content_sha256: String,
    pub size: usize,
    pub content_type: &'static str,
    pub sheets: Value,
}

impl Prepared {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn receipt(&self, result: Value) -> Result<Receipt, StatementFailure> {
        let version_id = result["versionId"]
            .as_i64()
            .filter(|v| *v > self.pin.expected_base_version_id)
            .ok_or_else(invalid)?;
        let conflict = result["conflict"].as_bool().ok_or_else(invalid)?;
        let replayed = result["replayed"].as_bool().ok_or_else(invalid)?;
        let branch_id = match result.get("branchId") {
            Some(Value::Null) if !conflict => None,
            Some(id) if conflict => Some(id.as_i64().filter(|v| *v > 0).ok_or_else(invalid)?),
            _ => return Err(invalid()),
        };
        // V013 omits responseClass on replay.
        let class = if conflict { "branched" } else { "accepted" };
        let check_class = !replayed || result.get("responseClass").is_some();
        if check_class && result["responseClass"] != class {
            return Err(invalid());
        }
        Ok(Receipt {
            version_id,
            branch_id,
            conflict,
            replayed,
            content_sha256: self.sha.clone(),
            size: self.bytes.len(),
            content_type: CONTENT_TYPE,
            sheets: self.sheets.clone(),
        })
    }

    async fn register(&self, tx: &mut UserTx<ReadWrite>) -> Result<String, StatementFailure> {
        let pin = &self.pin;
        let actor = pin.actor_user_id.get();
        let size = self.bytes.len() as i32;
        // Both registration reducers hold the Drive chunk advisory lock
        // until this transaction ends, including during storage promotion.
        let rows = if let Some(epoch) = pin.acl_epoch {
            tx.query_contract(
                &sql::CHUNK_REGISTER_BOUND,
                &[
                    &actor,
                    &pin.space,
                    &pin.file_node_id,
                    &epoch,
                    &self.sha,
                    &size,
                ],
            )
            .await?
        } else {
            let scope = tx
                .query_contract(&sql::CHUNK_UPLOAD_REQUIRE, &[&actor, &pin.space])
                .await?;
            tx.query_contract(
                &sql::CHUNK_REGISTER,
                &[&actor, &pin.space, &self.sha, &size],
            )
            .await?;
            scope
        };
        let scope: &str = rows
            .first()
            .ok_or_else(invalid)?
            .try_get(0)
            .map_err(|_| invalid())?;
        Ok(format!("drive/{scope}/{}", self.sha))
    }

    /// The trusted store must durably publish these exact bytes at the supplied
    /// content address before returning Ok. Never delete on an unknown commit.
    /// Retry with the same Prepared and operation_key, even after head movement.
    pub async fn save<'a, F, Fut>(
        &'a self,
        factory: &TxFactory,
        user: &UserPrincipal,
        request: Request<'_>,
        promote: F,
    ) -> CommandOutcome<Receipt, StatementFailure>
    where
        F: FnOnce(String, &'a [u8]) -> Fut + Send,
        Fut: std::future::Future<Output = Result<(), StatementFailure>> + Send,
    {
        let pin = &self.pin;
        let key = request.operation_key;
        if user.user() != pin.actor_user_id
            || key.is_empty()
            || key.len() > 200
            || key.contains('\0')
            || request.token.is_empty()
            || request.token.len() > 4096
            || request.lock.is_some_and(|v| !valid_lock(v.as_bytes()))
        {
            return CommandOutcome::RolledBack(Rejection::Body(invalid()));
        }
        let hash = token_hash(request.token);
        let lock = request.lock.map(token_hash);
        let env = user_envelope(user.user(), user.generation(), request.operation);
        let mut replay = None;
        let outcome = factory
            .run_user_effect_write(user, &env, deadline(), async |tx| {
                tx.query_contract(&sql::HANDOFF_SPACE_LOCK, &[&pin.space])
                    .await?;
                let rows = tx
                    .query_contract(
                        &sql::XLSX_NEEDS_UPLOAD,
                        &[&pin.launch_id, &hash, &user.user().get(), &key],
                    )
                    .await?;
                let upload: bool = rows
                    .first()
                    .ok_or_else(invalid)?
                    .try_get(0)
                    .map_err(|_| invalid())?;
                let staged = if upload {
                    let path = self.register(tx).await?;
                    let before = crate::change_seq(tx, user.user(), &pin.launch_id).await?;
                    Some((path, before))
                } else {
                    None
                };
                let rows = tx
                    .query_contract(
                        &sql::WOPI_SAVE_ACCEPT,
                        &[
                            &pin.launch_id,
                            &hash,
                            &key,
                            &pin.expected_base_version_id,
                            &self.sha,
                            &(self.bytes.len() as i64),
                            &CONTENT_TYPE,
                            &self.manifest,
                            &lock,
                        ],
                    )
                    .await?;
                let raw: &str = rows
                    .first()
                    .ok_or_else(invalid)?
                    .try_get(0)
                    .map_err(|_| invalid())?;
                if raw.len() > 4096 {
                    return Err(invalid());
                }
                let receipt = self.receipt(decode(&rows)?)?;
                if receipt.replayed {
                    if staged.is_some() {
                        replay = Some(receipt);
                        return Err(invalid());
                    }
                    return Ok(receipt);
                }
                let (path, before) = staged.ok_or_else(invalid)?;
                if crate::change_seq(tx, user.user(), &pin.launch_id).await? <= before {
                    return Err(invalid());
                }
                promote(path, &self.bytes).await?;
                Ok(receipt)
            })
            .await;
        crate::finish_save(outcome, replay)
    }
}

#[cfg(test)]
mod xlsx_handoff_tests;
