//! C02 synthetic scalar replay. The spreadsheet engine owns calculation,
//! dependency discovery, grid translation and in-memory XLSX round trips.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use setjoin_spreadsheet::{
    formula_audit::classify_formula, formula_security_guard::scan_formula, is_supported_error,
    CalcMode, CancelToken, Cell, CellLocation, CellValue, DefinedName, LimitProfile, Limits,
    RecalcError, RecalcMode, Workbook,
};

const MAX_STEPS: usize = 16;
const MAX_NAMES: usize = 16;
const MAX_TEXT: usize = 512;
const PACKAGE: Limits = Limits {
    max_package_bytes: 524_288,
    max_entries: 64,
    max_part_bytes: 524_288,
    max_uncompressed_bytes: 1_048_576,
    max_sheets: 8,
    max_cells: 256,
};
const CALC: LimitProfile = LimitProfile {
    max_rows: 4096,
    max_columns: 256,
    max_arguments: 32,
    max_nesting_depth: 16,
    max_formula_chars: MAX_TEXT,
    max_cells: PACKAGE.max_cells,
    max_estimated_bytes: 8_388_608,
    max_work_units: 262_144,
    max_elapsed: None,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: u64,
    pub workbook_id: u64,
    pub revision: u64,
}

/// Stored formula text (without '=') and its independently specified scalar.
#[derive(Debug)]
pub struct Formula<'a> {
    pub at: CellLocation,
    pub text: &'a str,
    pub expected: CellValue,
}

#[derive(Debug)]
pub enum Edit {
    Set(CellLocation, CellValue),
    InsertRow {
        sheet_index: usize,
        before: u32,
    },
    CopyFormula {
        from: CellLocation,
        to: CellLocation,
    },
}

pub struct Step<'a> {
    pub edit: Edit,
    /// Complete dirty closure after this operation, in post-edit coordinates.
    pub expected_dirty: &'a [Formula<'a>],
}

pub struct Sample<'a> {
    pub scope: Scope,
    pub sheets: &'a [&'a str],
    pub names: &'a [(&'a str, &'a str)],
    pub inputs: &'a [(CellLocation, CellValue)],
    pub formulas: &'a [Formula<'a>],
    /// One deliberately wrong display cache to persist before first import.
    pub stale: (CellLocation, CellValue),
    pub steps: &'a [Step<'a>],
}

#[derive(Debug)]
pub struct Snapshot {
    pub dirty: BTreeSet<CellLocation>,
    /// After all three passes agree, formula results are in Cell.cached.
    pub cells: BTreeMap<CellLocation, Cell>,
    pub names: Vec<DefinedName>,
}

#[derive(Debug)]
pub struct Replay {
    pub scope: Scope,
    pub baseline: Snapshot,
    pub steps: Vec<Snapshot>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Scope,
    Limit,
    InvalidSample,
    UnsupportedFormula,
    UnprovenStaleCache,
    Cycle,
    Calculation,
    DirtySet,
    Formula(CellLocation),
    Value(CellLocation),
    WorkbookMismatch,
}

impl From<setjoin_spreadsheet::Error> for Refusal {
    fn from(error: setjoin_spreadsheet::Error) -> Self {
        match error {
            setjoin_spreadsheet::Error::LimitExceeded(_) => Self::Limit,
            _ => Self::InvalidSample,
        }
    }
}

fn check_value(value: &CellValue) -> Result<(), Refusal> {
    match value {
        CellValue::Text(s) | CellValue::Error(s) if s.len() > MAX_TEXT => Err(Refusal::Limit),
        CellValue::Error(s) if !is_supported_error(s) => Err(Refusal::InvalidSample),
        CellValue::Number(n) if !n.is_finite() => Err(Refusal::InvalidSample),
        CellValue::Date(d) if !d.serial().is_finite() => Err(Refusal::InvalidSample),
        _ => Ok(()),
    }
}

fn check_formula(text: &str) -> Result<(), Refusal> {
    if text.len() > MAX_TEXT {
        return Err(Refusal::Limit);
    }
    if text.trim() != text
        || text.starts_with('=')
        || scan_formula(text).is_err()
        || CALC.check_formula(text).is_err()
        || !classify_formula(text)
            .map_err(|_| Refusal::UnsupportedFormula)?
            .volatile_functions
            .is_empty()
    {
        return Err(Refusal::UnsupportedFormula);
    }
    Ok(())
}

fn author(sample: &Sample<'_>) -> Result<Workbook, Refusal> {
    if sample.sheets.len() > PACKAGE.max_sheets
        || sample.names.len() > MAX_NAMES
        || sample.steps.len() > MAX_STEPS
        || sample
            .inputs
            .len()
            .checked_add(sample.formulas.len())
            .is_none_or(|n| n > PACKAGE.max_cells)
        || sample.sheets.iter().any(|s| s.len() > 124)
    {
        return Err(Refusal::Limit);
    }
    let [first, rest @ ..] = sample.sheets else {
        return Err(Refusal::InvalidSample);
    };
    if rest.is_empty() || sample.steps.is_empty() || sample.formulas.is_empty() {
        return Err(Refusal::InvalidSample);
    }
    let mut book = Workbook::with_sheet_name(first)?;
    book.set_calc_mode(CalcMode::Manual)?;
    for sheet in rest {
        book.add_sheet(sheet)?;
    }
    for &(name, text) in sample.names {
        if name.len() > 64 {
            return Err(Refusal::Limit);
        }
        check_formula(text)?;
        if book.defined_name(name)?.is_some() {
            return Err(Refusal::InvalidSample);
        }
        book.set_defined_name(name, text)?;
    }
    for (at, value) in sample.inputs {
        check_value(value)?;
        if book.cell(at.sheet_index, at.address).is_some() {
            return Err(Refusal::InvalidSample);
        }
        book.set_cell_value(at.sheet_index, at.address, value.clone())?;
    }
    for formula in sample.formulas {
        let at = formula.at;
        check_formula(formula.text)?;
        check_value(&formula.expected)?;
        if book.cell(at.sheet_index, at.address).is_some() {
            return Err(Refusal::InvalidSample);
        }
        book.set_formula(at.sheet_index, at.address, formula.text)?;
    }
    Ok(book)
}

fn reopen(book: &Workbook) -> Result<Workbook, Refusal> {
    let bytes = book.to_bytes()?;
    Ok(Workbook::from_bytes_with_limits(&bytes, &PACKAGE)?)
}

fn import_stale(book: &Workbook, stale: &(CellLocation, CellValue)) -> Result<Workbook, Refusal> {
    let (at, value) = stale;
    check_value(value)?;
    let text = book
        .cell(at.sheet_index, at.address)
        .and_then(|cell| cell.formula.as_deref())
        .ok_or(Refusal::UnprovenStaleCache)?;
    // Manual mode preserves the preceding literal as the formula's display value.
    let mut seeded = book.clone();
    seeded.set_cell_value(at.sheet_index, at.address, value.clone())?;
    seeded.set_formula(at.sheet_index, at.address, text)?;
    let imported = reopen(&seeded)?;
    if imported.calc_mode() != CalcMode::Manual
        || imported
            .cell(at.sheet_index, at.address)
            .and_then(|c| c.cached.as_ref())
            != Some(value)
    {
        return Err(Refusal::UnprovenStaleCache);
    }
    Ok(imported)
}

fn apply(book: &mut Workbook, edit: &Edit) -> Result<(), Refusal> {
    match edit {
        Edit::Set(at, value) => {
            check_value(value)?;
            if book
                .cell(at.sheet_index, at.address)
                .map_or(value.is_empty(), |c| c.is_formula() || c.value == *value)
            {
                return Err(Refusal::InvalidSample);
            }
            book.set_cell_value(at.sheet_index, at.address, value.clone())?;
        }
        Edit::InsertRow {
            sheet_index,
            before,
        } => {
            if *before > CALC.max_rows {
                return Err(Refusal::Limit);
            }
            book.insert_rows(*sheet_index, *before, 1)?;
        }
        Edit::CopyFormula { from, to } => {
            if from == to
                || !book
                    .cell(from.sheet_index, from.address)
                    .is_some_and(Cell::is_formula)
            {
                return Err(Refusal::InvalidSample);
            }
            book.copy_cells(
                from.sheet_index,
                from.address,
                from.address,
                to.sheet_index,
                to.address,
            )?;
        }
    }
    Ok(())
}

fn calculate(book: &mut Workbook, mode: RecalcMode, count: usize) -> Result<(), Refusal> {
    let report = book
        .recalculate_with_limits(mode, &CALC, &CancelToken::new())
        .result
        .map_err(|error| match error {
            RecalcError::Cycle(_) => Refusal::Cycle,
            RecalcError::LimitExceeded { .. } => Refusal::Limit,
            _ => Refusal::Calculation,
        })?;
    if report.has_cycles()
        || report.dirty != count
        || report.recalculated != count
        || (mode == RecalcMode::Full && report.total_formulas != count)
        || !book.dirty_cells()?.is_empty()
    {
        return Err(Refusal::Calculation);
    }
    // The strict calculation profile bounds all sheets and explicit cells.
    // A scalar comparison cannot attest to spill followers or obstructions.
    for (index, sheet) in book.sheets().iter().enumerate() {
        if sheet.cells().any(|(addr, _)| {
            book.spill_range(index, addr).is_some() || book.spill_diagnostic(index, addr).is_some()
        }) {
            return Err(Refusal::UnsupportedFormula);
        }
    }
    Ok(())
}

fn snapshot(book: &Workbook, dirty: BTreeSet<CellLocation>) -> Result<Snapshot, Refusal> {
    let mut cells = BTreeMap::new();
    for (sheet_index, sheet) in book.sheets().iter().enumerate() {
        for (address, cell) in sheet.cells() {
            let at = CellLocation {
                sheet_index,
                address,
            };
            if let Some(text) = &cell.formula {
                if text.len() > MAX_TEXT {
                    return Err(Refusal::Limit);
                }
                check_value(cell.cached.as_ref().ok_or(Refusal::Value(at))?)?;
            }
            check_value(&cell.value)?;
            cells.insert(at, cell.clone());
        }
    }
    let names = book.defined_names()?;
    if names.iter().any(|n| n.formula.len() > MAX_TEXT) {
        return Err(Refusal::Limit);
    }
    Ok(Snapshot {
        dirty,
        cells,
        names,
    })
}

fn compare(reference: &Workbook, other: &Workbook) -> Result<(), Refusal> {
    if reference.sheet_count() != other.sheet_count()
        || reference.all_defined_names()? != other.all_defined_names()?
        || reference.date1904() != other.date1904()
    {
        return Err(Refusal::WorkbookMismatch);
    }
    for (sheet_index, (left, right)) in reference.sheets().iter().zip(other.sheets()).enumerate() {
        if left.name() != right.name()
            || left.sheet_id() != right.sheet_id()
            || left.cell_count() != right.cell_count()
        {
            return Err(Refusal::WorkbookMismatch);
        }
        for (address, cell) in left.cells() {
            let at = CellLocation {
                sheet_index,
                address,
            };
            let actual = right.cell(address).ok_or(Refusal::WorkbookMismatch)?;
            if cell.formula != actual.formula {
                return Err(Refusal::Formula(at));
            }
            if cell != actual {
                return Err(Refusal::Value(at));
            }
        }
    }
    Ok(())
}

fn checkpoint(
    incremental: &mut Workbook,
    full: &mut Workbook,
    expected: &[Formula<'_>],
) -> Result<Snapshot, Refusal> {
    if expected.len() > PACKAGE.max_cells {
        return Err(Refusal::Limit);
    }
    let dirty = incremental.dirty_cells()?;
    let mut requested = BTreeSet::new();
    for f in expected {
        check_value(&f.expected)?;
        if f.text.len() > MAX_TEXT {
            return Err(Refusal::Limit);
        }
        if !requested.insert(f.at) {
            return Err(Refusal::InvalidSample);
        }
    }
    if dirty != requested {
        return Err(Refusal::DirtySet);
    }
    calculate(incremental, RecalcMode::Incremental, dirty.len())?;
    let result = snapshot(incremental, dirty)?;
    for f in expected {
        let cell = result.cells.get(&f.at).ok_or(Refusal::WorkbookMismatch)?;
        if cell.formula.as_deref() != Some(f.text) {
            return Err(Refusal::Formula(f.at));
        }
        if cell.cached.as_ref() != Some(&f.expected) {
            return Err(Refusal::Value(f.at));
        }
    }

    let total = result.cells.values().filter(|c| c.is_formula()).count();
    calculate(full, RecalcMode::Full, total)?;
    compare(full, incremental)?;
    let mut reopened = reopen(incremental)?;
    // Detect loss during serialization even if a full run would repair it.
    compare(full, &reopened)?;
    calculate(&mut reopened, RecalcMode::Full, total)?;
    compare(full, &reopened)?;
    Ok(result)
}

/// Replay only host-approved synthetic cases. Supply the current scope
/// independently of the sample. No file, session or storage authority is issued.
pub fn verify(authority: Scope, sample: &Sample<'_>) -> Result<Replay, Refusal> {
    if authority != sample.scope
        || authority.tenant_id == 0
        || authority.workbook_id == 0
        || authority.revision == 0
    {
        return Err(Refusal::Scope);
    }
    let mut full = author(sample)?;
    let mut incremental = import_stale(&full, &sample.stale)?;
    let baseline = checkpoint(&mut incremental, &mut full, sample.formulas)?;
    let (at, stale) = &sample.stale;
    if full.effective_value(at.sheet_index, at.address) == Some(stale) {
        return Err(Refusal::UnprovenStaleCache);
    }
    let mut steps = Vec::new();
    let mut crosses_sheets = false;
    for step in sample.steps {
        apply(&mut incremental, &step.edit)?;
        apply(&mut full, &step.edit)?;
        let observed = checkpoint(&mut incremental, &mut full, step.expected_dirty)?;
        if let Edit::Set(source, _) = &step.edit {
            crosses_sheets |= observed
                .dirty
                .iter()
                .any(|c| c.sheet_index != source.sheet_index);
        }
        steps.push(observed);
    }
    if !crosses_sheets {
        return Err(Refusal::InvalidSample);
    }
    Ok(Replay {
        scope: authority,
        baseline,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::{CellAddr, CellValue::*, ExcelDate};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        workbook_id: 42,
        revision: 3,
    };

    fn at(sheet_index: usize, addr: &str) -> CellLocation {
        CellLocation {
            sheet_index,
            address: CellAddr::from_a1(addr).expect("fixture address"),
        }
    }

    fn formula(at: CellLocation, text: &'static str, expected: CellValue) -> Formula<'static> {
        Formula { at, text, expected }
    }

    #[test]
    fn monthly_cents_follow_insert_copy_and_subsequent_input_edits() -> Result<(), Refusal> {
        let sum = at(1, "A1");
        let total = at(2, "A1");
        let mixed = at(1, "C1");
        let copy = at(2, "D2");
        let unrelated = at(2, "D4");
        let revenue = |cents| formula(sum, "SUM(Revenue)", Number(cents));
        let payable = |cents| formula(total, "1+Calc!A1*2", Number(cents));
        let original = "'Raw Data'!B3+'Raw Data'!$B$2+'Raw Data'!$B3+'Raw Data'!B$2";
        let shifted = "'Raw Data'!B4+'Raw Data'!$B$2+'Raw Data'!$B4+'Raw Data'!B$2";
        let copied = "'Raw Data'!C5+'Raw Data'!$B$2+'Raw Data'!$B5+'Raw Data'!C$2";
        let sample = Sample {
            scope: SCOPE,
            sheets: &["Raw Data", "Calc", "Report"],
            names: &[("Revenue", "'Raw Data'!$B$2:$B$3")],
            inputs: &[
                (at(0, "B2"), Number(1000.0)),
                (at(0, "B3"), Number(2000.0)),
                (at(0, "B4"), Number(5.0)),
                (at(0, "C2"), Number(7.0)),
                (at(0, "C4"), Number(9.0)),
            ],
            formulas: &[
                revenue(3000.0),
                payable(6001.0),
                formula(mixed, original, Number(6000.0)),
                formula(unrelated, "2^3^2", Number(64.0)),
            ],
            stale: (sum, Number(99999.0)),
            steps: &[
                Step {
                    edit: Edit::Set(at(0, "B3"), Number(2500.0)),
                    expected_dirty: &[
                        revenue(3500.0),
                        payable(7001.0),
                        formula(mixed, original, Number(7000.0)),
                    ],
                },
                Step {
                    edit: Edit::InsertRow {
                        sheet_index: 0,
                        before: 3,
                    },
                    expected_dirty: &[
                        revenue(3500.0),
                        payable(7001.0),
                        formula(mixed, shifted, Number(7000.0)),
                    ],
                },
                Step {
                    edit: Edit::CopyFormula {
                        from: mixed,
                        to: copy,
                    },
                    expected_dirty: &[formula(copy, copied, Number(1021.0))],
                },
                Step {
                    edit: Edit::Set(at(0, "B3"), Number(50.0)),
                    expected_dirty: &[revenue(3550.0), payable(7101.0)],
                },
                Step {
                    edit: Edit::Set(at(0, "C5"), Number(10.0)),
                    expected_dirty: &[formula(copy, copied, Number(1022.0))],
                },
            ],
        };
        let replay = verify(SCOPE, &sample)?;
        assert_eq!(
            replay
                .baseline
                .cells
                .get(&sum)
                .and_then(|c| c.cached.as_ref()),
            Some(&Number(3000.0))
        );
        assert_eq!(replay.steps.len(), 5);
        for step in &replay.steps {
            assert!(!step.dirty.contains(&unrelated));
        }
        let last = replay.steps.last().ok_or(Refusal::InvalidSample)?;
        assert_eq!(
            last.names.first().map(|n| n.formula.as_str()),
            Some("'Raw Data'!$B$2:$B$4")
        );
        assert_eq!(last.dirty, BTreeSet::from([copy]));
        Ok(())
    }

    #[test]
    fn coercion_preserves_literals_and_propagates_typed_errors() -> Result<(), Refusal> {
        let amount = |value| formula(at(1, "A1"), "Data!A1+Data!A2+Data!A3+Data!A4", value);
        let positive = |value| formula(at(1, "A2"), "Data!A1>0", value);
        let label = |value| formula(at(1, "A3"), "Data!A1&\"!\"", value);
        let ratio = |value| formula(at(1, "A4"), "1/Data!A1", value);
        let next = |value| formula(at(1, "A5"), "A4+1", value);
        let div = || Error("#DIV/0!".into());
        let na = || Error("#N/A".into());
        let date = Date(ExcelDate::from_ymd(2026, 12, 23)?);
        let sample = Sample {
            scope: SCOPE,
            sheets: &["Data", "Summary"],
            names: &[],
            inputs: &[
                (at(0, "A1"), Number(1.0)),
                (at(0, "A2"), Empty),
                (at(0, "A3"), Boolean(true)),
                (at(0, "A4"), Text("4".into())),
                (at(0, "A5"), Text("#N/A".into())),
                (at(0, "A6"), date),
            ],
            formulas: &[
                amount(Number(6.0)),
                positive(Boolean(true)),
                label(Text("1!".into())),
                ratio(Number(1.0)),
                next(Number(2.0)),
                formula(at(1, "A6"), "Data!A5+1", Error("#VALUE!".into())),
                formula(at(1, "A7"), "Data!A6+1", Number(46_380.0)),
            ],
            stale: (at(1, "A2"), Number(1.0)),
            steps: &[
                Step {
                    edit: Edit::Set(at(0, "A1"), Number(0.0)),
                    expected_dirty: &[
                        amount(Number(5.0)),
                        positive(Boolean(false)),
                        label(Text("0!".into())),
                        ratio(div()),
                        next(div()),
                    ],
                },
                Step {
                    edit: Edit::Set(at(0, "A1"), na()),
                    expected_dirty: &[
                        amount(na()),
                        positive(na()),
                        label(na()),
                        ratio(na()),
                        next(na()),
                    ],
                },
            ],
        };
        let replay = verify(SCOPE, &sample)?;
        let last = replay.steps.last().ok_or(Refusal::InvalidSample)?;
        for (location, value) in sample.inputs.iter().skip(1) {
            assert_eq!(last.cells.get(location).map(|c| &c.value), Some(value));
        }
        Ok(())
    }

    fn small<'a>(formulas: &'a [Formula<'a>], steps: &'a [Step<'a>]) -> Sample<'a> {
        Sample {
            scope: SCOPE,
            sheets: &["Data", "Report"],
            names: &[],
            inputs: &[],
            formulas,
            stale: (at(1, "A1"), Number(999.0)),
            steps,
        }
    }

    fn set_input<'a>(expected_dirty: &'a [Formula<'a>]) -> Step<'a> {
        Step {
            edit: Edit::Set(at(0, "A1"), Number(2.0)),
            expected_dirty,
        }
    }

    #[test]
    fn refuses_partial_closure_formula_drift_and_equal_looking_values() {
        let first = at(1, "A1");
        let second = at(1, "B1");
        let initial = [
            formula(first, "Data!A1+1", Number(1.0)),
            formula(second, "A1*2", Number(2.0)),
        ];
        let check = |expected: &[Formula<'static>]| {
            verify(SCOPE, &small(&initial, &[set_input(expected)])).map(|_| ())
        };
        let direct = || formula(first, "Data!A1+1", Number(3.0));
        assert_eq!(check(&[direct()]), Err(Refusal::DirtySet));
        assert_eq!(check(&[direct(), direct()]), Err(Refusal::InvalidSample));
        assert_eq!(
            check(&[direct(), formula(second, "2*A1", Number(6.0))]),
            Err(Refusal::Formula(second))
        );
        assert_eq!(
            check(&[direct(), formula(second, "A1*2", Text("6".into()))]),
            Err(Refusal::Value(second))
        );
        assert_eq!(
            check(&[direct(), formula(second, "A1*2", Number(6.0))]),
            Ok(())
        );
    }

    #[test]
    fn rejects_wrong_error_class_and_edits_without_cross_sheet_dependencies() {
        let target = at(1, "A1");
        let initial = [formula(target, "1/Data!A1", Error("#DIV/0!".into()))];
        let expected = [formula(target, "1/Data!A1", Error("#VALUE!".into()))];
        let steps = [Step {
            edit: Edit::Set(at(0, "A1"), Error("#N/A".into())),
            expected_dirty: &expected,
        }];
        assert_eq!(
            verify(SCOPE, &small(&initial, &steps)).err(),
            Some(Refusal::Value(target))
        );
        let unrelated = [Step {
            edit: Edit::Set(at(0, "B1"), Number(2.0)),
            expected_dirty: &[],
        }];
        assert_eq!(
            verify(SCOPE, &small(&initial, &unrelated)).err(),
            Some(Refusal::InvalidSample)
        );
    }

    #[test]
    fn rejects_false_staleness_bad_scope_and_unbounded_inputs() {
        let target = at(1, "A1");
        let initial = [formula(target, "Data!A1+1", Number(1.0))];
        let expected = [formula(target, "Data!A1+1", Number(3.0))];
        let steps = [set_input(&expected)];
        let mut sample = small(&initial, &steps);
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                workbook_id: 7,
                ..SCOPE
            },
            Scope {
                revision: 4,
                ..SCOPE
            },
        ] {
            assert_eq!(verify(scope, &sample).err(), Some(Refusal::Scope));
        }
        sample.stale.1 = Number(1.0);
        assert_eq!(
            verify(SCOPE, &sample).err(),
            Some(Refusal::UnprovenStaleCache)
        );
        sample.stale.1 = Number(f64::NAN);
        assert_eq!(verify(SCOPE, &sample).err(), Some(Refusal::InvalidSample));
        sample.stale.1 = Text("a".repeat(513));
        assert_eq!(verify(SCOPE, &sample).err(), Some(Refusal::Limit));
        let oversized = vec![(at(0, "A1"), Empty); PACKAGE.max_cells];
        let mut large = small(&initial, &steps);
        large.inputs = &oversized;
        assert_eq!(verify(SCOPE, &large).err(), Some(Refusal::Limit));
        let invalid = [Step {
            edit: Edit::Set(at(0, "A1"), Number(f64::INFINITY)),
            expected_dirty: &expected,
        }];
        assert_eq!(
            verify(SCOPE, &small(&initial, &invalid)).err(),
            Some(Refusal::InvalidSample)
        );
    }

    #[test]
    fn refuses_cycles_volatile_names_and_invalid_or_external_formulas() {
        let steps = [set_input(&[])];
        let test = |text| {
            let initial = [formula(at(1, "A1"), text, Number(0.0))];
            verify(SCOPE, &small(&initial, &steps)).err()
        };
        assert_eq!(test("A1+1"), Some(Refusal::Cycle));
        for text in [
            "1+",
            "RAND()",
            "SEQUENCE(2)",
            "[Other.xlsx]Data!A1",
            "INDIRECT(\"A1\")",
        ] {
            assert_eq!(test(text), Some(Refusal::UnsupportedFormula));
        }
        let initial = [formula(at(1, "A1"), "Rate", Number(0.0))];
        let mut sample = small(&initial, &steps);
        sample.names = &[("Rate", "NOW()")];
        assert_eq!(
            verify(SCOPE, &sample).err(),
            Some(Refusal::UnsupportedFormula)
        );
    }
}
