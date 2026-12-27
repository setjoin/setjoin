//! C01. Stage one ordered batch against a pinned original. Only a fully
//! verified batch yields the existing Office handoff payload.
#![forbid(unsafe_code)]

use crate::xlsx_coauthor_policy::{Cell, WorkbookId};
use crate::xlsx_handoff::{Edit, Prepared, Refusal, LIMITS};
use crate::Launch;
use setjoin_contracts::ids::{ActorId, VersionId};
use setjoin_spreadsheet::{
    named_range_guard::validate_named_ranges, rewrite_sheet_references, CellAddr, CellFormat,
    CellValue, LimitProfile, Workbook, MAX_TEXT_UNITS,
};

pub const MAX_CHANGES: usize = 32;
// Up to four UTF-8 bytes per character. The engine applies character limits.
const MAX_FORMULA_BYTES: usize = LimitProfile::EXCEL_LTSC_2024
    .max_formula_chars
    .saturating_mul(4);
const MAX_SHEET_NAME_BYTES: usize = 124;

pub struct Batch<'a> {
    pub workbook: WorkbookId,
    pub actor: ActorId,
    pub base: VersionId,
    pub changes: &'a [Change<'a>],
}

/// Targets are stable sheetIds. Only insertion and final move positions
/// are zero-based indices. New tabs take the next ID above the current max.
#[derive(Clone, Copy)]
pub enum Change<'a> {
    Insert { at: usize, name: &'a str },
    Copy { source: u32, name: &'a str },
    Move { sheet_id: u32, to: usize },
    Activate(u32),
    Value(Cell, &'a CellValue),
    Formula(Cell, &'a str),
    Format(Cell, &'a CellFormat),
}

#[derive(Debug, PartialEq)]
pub enum Error {
    WrongScope,
    InvalidBatch,
    UnknownSheet,
    UnsafeObject,
    Drift,
    Handoff(Refusal),
}

impl From<Refusal> for Error {
    fn from(error: Refusal) -> Self {
        Self::Handoff(error)
    }
}

/// The host supplies the current tenant, account and document epoch alongside
/// the authenticated launch. Never derive that context from the submitted batch.
pub fn prepare(
    current: WorkbookId,
    launch: &Launch,
    original: &[u8],
    batch: Batch<'_>,
) -> Result<Prepared, Error> {
    let document = current.document;
    if current.tenant_id <= 0
        || current != batch.workbook
        || launch.actor_user_id() != Some(batch.actor)
        || launch.get("spaceId").and_then(|v| v.as_i64()) != Some(document.space_id.get())
        || launch.get("fileNodeId").and_then(|v| v.as_i64()) != Some(document.node_id.get())
        || launch.get("versionId").and_then(|v| v.as_i64()) != Some(batch.base.get())
    {
        return Err(Error::WrongScope);
    }
    if batch.changes.is_empty() || batch.changes.len() > MAX_CHANGES {
        return Err(Error::InvalidBatch);
    }
    let mut edit = Edit::open(launch, batch.base.get(), original)?;
    check_profile(edit.workbook())?;
    check_names(edit.workbook())?;
    for &change in batch.changes {
        apply(&mut edit, change)?;
        check_profile(edit.workbook())?;
    }
    Ok(edit.prepare()?)
}

// An unused defined name can carry a dangling qualifier without ever
// producing a calculation error. Reject it before an insert can mask it.
fn check_names(book: &Workbook) -> Result<(), Error> {
    let names = book.all_defined_names().map_err(Refusal::from)?;
    let sheets: Vec<_> = book.sheets().iter().map(|sheet| sheet.name()).collect();
    validate_named_ranges(&sheets, &names).map_err(|_| Error::UnsafeObject)
}

// Stage A has no preservation proof for these objects, even on other tabs.
// Edit::open and each edit bound the model before any traversal here.
fn check_profile(book: &Workbook) -> Result<(), Error> {
    if !book.tables().is_empty() || !book.pivot_tables().is_empty() || !book.charts().is_empty() {
        return Err(Error::UnsafeObject);
    }
    for (index, sheet) in book.sheets().iter().enumerate() {
        if !sheet.legacy_notes().is_empty()
            || !sheet.threaded_comments().is_empty()
            || !book.data_validations(index).is_empty()
            || !book.conditional_formats(index).is_empty()
            || !book.spill_ranges(index).is_empty()
            || sheet
                .cells()
                .any(|(addr, _)| book.is_array_formula(index, addr))
        {
            return Err(Error::UnsafeObject);
        }
    }
    Ok(())
}

fn position(book: &Workbook, id: u32) -> Result<usize, Error> {
    book.sheets()
        .iter()
        .position(|sheet| sheet.sheet_id() == id)
        .ok_or(Error::UnknownSheet)
}

fn apply(edit: &mut Edit, change: Change<'_>) -> Result<(), Error> {
    let book = edit.workbook();
    match change {
        Change::Activate(id) => edit.set_active_sheet(position(book, id)?)?,
        Change::Value(cell, value) => {
            match value {
                CellValue::Number(n) if !n.is_finite() => return Err(Error::InvalidBatch),
                CellValue::Text(s)
                    if s.len() > MAX_TEXT_UNITS.saturating_mul(3)
                        || s.encode_utf16().count() > MAX_TEXT_UNITS =>
                {
                    return Err(Refusal::Limit.into());
                }
                CellValue::Error(_) => return Err(Error::InvalidBatch),
                _ => {}
            }
            edit.set_value(position(book, cell.sheet_id)?, cell.address, value.clone())?;
        }
        Change::Formula(cell, formula) => {
            if formula.len() > MAX_FORMULA_BYTES {
                return Err(Refusal::Limit.into());
            }
            edit.set_formula(position(book, cell.sheet_id)?, cell.address, formula)?;
        }
        Change::Format(cell, format) => {
            if format.font_size.is_some_and(|size| !size.is_finite()) {
                return Err(Error::InvalidBatch);
            }
            edit.set_format(position(book, cell.sheet_id)?, cell.address, format)?;
        }
        Change::Insert { at, name } => {
            let mut expected = Structure::capture(book)?;
            let id = expected.next_id(name)?;
            edit.insert_sheet(at, name)?;
            check_names(edit.workbook())?;
            expected.insert(
                at,
                Tab {
                    id,
                    name: name.to_owned(),
                    cells: Vec::new(),
                    names: Vec::new(),
                },
            )?;
            expected.verify(edit.workbook())?;
        }
        Change::Copy { source, name } => {
            let from = position(book, source)?;
            let mut expected = Structure::capture(book)?;
            let id = expected.next_id(name)?;
            let at = from.checked_add(1).ok_or(Error::Drift)?;
            edit.copy_sheet(from, Some(name))?;
            check_names(edit.workbook())?;
            let tab = expected
                .tabs
                .get(from)
                .ok_or(Error::Drift)?
                .copy_as(id, name)?;
            expected.insert(at, tab)?;
            expected.verify(edit.workbook())?;
        }
        Change::Move { sheet_id, to } => {
            let from = position(book, sheet_id)?;
            let mut expected = Structure::capture(book)?;
            edit.move_sheet(from, to)?;
            if from >= expected.tabs.len() {
                return Err(Error::Drift);
            }
            let tab = expected.tabs.remove(from);
            expected.insert(to, tab)?;
            expected.verify(edit.workbook())?;
        }
    }
    Ok(())
}

// Compare authored data across the edit itself. The handoff independently
// compares the edited model with its serialized, fully recalculated reopen.
#[derive(PartialEq)]
struct Structure {
    date1904: bool,
    active: u32,
    tabs: Vec<Tab>,
    names: Vec<(String, String)>,
}

#[derive(Clone, PartialEq)]
struct Tab {
    id: u32,
    name: String,
    cells: Vec<(CellAddr, setjoin_spreadsheet::Cell)>,
    names: Vec<(String, String)>,
}

impl Structure {
    fn capture(book: &Workbook) -> Result<Self, Error> {
        let active = book.active_sheet().ok_or(Error::Drift)?.sheet_id();
        let mut tabs = Vec::new();
        for sheet in book.sheets() {
            let mut cells = Vec::new();
            for (addr, cell) in sheet.cells() {
                // Formula caches can legitimately change during recalculation.
                let authored = setjoin_spreadsheet::Cell {
                    value: cell.value.clone(),
                    formula: cell.formula.clone(),
                    style: cell.style,
                    cached: None,
                };
                cells.push((addr, authored));
            }
            tabs.push(Tab {
                id: sheet.sheet_id(),
                name: sheet.name().to_owned(),
                cells,
                names: Vec::new(),
            });
        }
        let mut names = Vec::new();
        // The source and new name inventories passed validate_named_ranges.
        for entry in book.all_defined_names().map_err(Refusal::from)? {
            // Bind localSheetId to its owning object before comparing order.
            let target = match entry.local_sheet_id {
                Some(index) => &mut tabs.get_mut(index).ok_or(Error::Drift)?.names,
                None => &mut names,
            };
            target.push((entry.name, entry.formula));
        }
        Ok(Self {
            date1904: book.date1904(),
            active,
            tabs,
            names,
        })
    }

    fn next_id(&self, name: &str) -> Result<u32, Error> {
        if name.len() > MAX_SHEET_NAME_BYTES || self.tabs.len() >= LIMITS.max_sheets {
            return Err(Refusal::Limit.into());
        }
        self.tabs
            .iter()
            .map(|tab| tab.id)
            .max()
            .and_then(|id| id.checked_add(1))
            .ok_or(Refusal::Limit.into())
    }

    fn insert(&mut self, at: usize, tab: Tab) -> Result<(), Error> {
        if at > self.tabs.len() {
            return Err(Error::Drift);
        }
        self.tabs.insert(at, tab);
        Ok(())
    }

    fn verify(self, book: &Workbook) -> Result<(), Error> {
        if self != Self::capture(book)? {
            return Err(Error::Drift);
        }
        Ok(())
    }
}

impl Tab {
    fn copy_as(&self, id: u32, name: &str) -> Result<Self, Error> {
        let mut copy = self.clone();
        copy.id = id;
        copy.name = name.to_owned();
        let formulas = copy
            .cells
            .iter_mut()
            .filter_map(|(_, cell)| cell.formula.as_mut());
        for formula in formulas.chain(copy.names.iter_mut().map(|(_, formula)| formula)) {
            *formula = rewrite_sheet_references(formula, &self.name, name)
                .map_err(Refusal::from)?
                .0;
        }
        Ok(copy)
    }
}

#[cfg(test)]
mod tests;
