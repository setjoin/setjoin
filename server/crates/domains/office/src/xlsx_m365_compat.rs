//! C15 Stage A (#1031). Plan isolated synthetic comparisons against the two
//! spreadsheet catalogs. No native verdict, service call or workbook mutation.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use setjoin_spreadsheet::compat_365::{load, Catalog, LTSC_2024, MICROSOFT_365};
pub use setjoin_spreadsheet::compat_365::{Classification, Entry};
use setjoin_spreadsheet::{is_supported_error, CellValue};

const MAX_FUNCTIONS: usize = 128;
const MAX_ALIASES: usize = 8;
const MAX_FIXTURES: usize = 256;
const MAX_LABEL_BYTES: usize = 128;
const MAX_CELLS: usize = 1024;
const MAX_TEXT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Scope,
    Build,
    UnknownName,
    PreviewRequiresSeparateBuild,
    Limit,
    InvalidSample,
    DuplicateSample,
    InvalidTolerance,
    MissingTolerance,
    WrongCapture,
    InvalidGrid,
    NonFinite,
}

/// Supplied by the host from the approved synthetic run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: u64,
    pub run_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Case {
    Normal,
    Boundary,
    ErrorInput,
}

/// Digests of the complete synthetic workbook and redacted operation script.
/// The catalog formula hash alone does not identify either artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Input {
    pub sample_id: u64,
    pub workbook_sha256: [u8; 32],
    pub steps_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub input: Input,
    pub reference_copy: u64,
    pub candidate_copy: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tolerance {
    pub absolute: f64,
    pub relative: f64,
}

/// Register all three inputs before comparison. Aliases get independent copies
/// and share the canonical function's numeric policy within the same build.
#[derive(Clone, Copy, Debug)]
pub struct Fixture<'a> {
    pub scope: Scope,
    pub target: &'a str,
    pub spelling: &'a str,
    pub tolerance: Option<Tolerance>,
    pub normal: Sample,
    pub boundary: Sample,
    pub error_input: Sample,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Environment<'a> {
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub settings: &'a str,
}

/// Observed behavior when opening a separate read-only copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOnlyOpen {
    Refused,
    Cached,
    Recalculated,
}

/// Row-major result at the catalog's fixed D1 anchor, including spill extent.
#[derive(Clone, Copy, Debug)]
pub struct Grid<'a> {
    pub rows: usize,
    pub columns: usize,
    pub cells: &'a [CellValue],
}

#[derive(Clone, Copy, Debug)]
pub struct Capture<'a> {
    pub scope: Scope,
    pub build: &'a str,
    pub environment: Environment<'a>,
    pub input: Input,
    pub copy_id: u64,
    pub read_only: ReadOnlyOpen,
    /// All three results follow the same scripted source edit.
    pub incremental: Grid<'a>,
    pub full: Grid<'a>,
    pub reopened: Grid<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalResult {
    MissingSample,
    MissingCapture,
    ReadOnlyDifference,
    IncrementalDifference,
    FullDifference,
    ReopenDifference,
    InconsistentRecalculation,
    SyntheticMatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingNative {
    Ltsc2024,
    Microsoft365,
    SeparatePreview,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review<'a> {
    pub scope: Scope,
    pub target: &'static str,
    pub candidate_build: &'a str,
    pub spelling: &'static str,
    pub case: Case,
    pub input: Option<Input>,
    /// Carries the per-function license, availability, service and limitations.
    pub entry: &'static Entry,
    pub local: LocalResult,
    pub pending: PendingNative,
}

type Key = (&'static str, &'static str);

pub struct Plan<'a> {
    scope: Scope,
    ltsc: &'static Catalog,
    microsoft_365: &'static Catalog,
    candidate_build: &'a str,
    fixtures: BTreeMap<Key, Fixture<'a>>,
}

fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LABEL_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn catalog(target: &str) -> Result<&'static Catalog, Error> {
    if !label(target) {
        return Err(Error::Build);
    }
    load(target).ok_or(Error::Build)
}

impl<'a> Plan<'a> {
    // Resolve the registered spelling so case changes cannot bypass uniqueness
    // or merge aliases. Only search the two inventories bounded at load time.
    fn resolve(&self, target: &str, spelling: &str) -> Result<(Key, &'static Entry), Error> {
        if !label(target) {
            return Err(Error::Build);
        }
        let source = [self.ltsc, self.microsoft_365]
            .into_iter()
            .find(|source| source.build == target)
            .ok_or(Error::Build)?;
        if !label(spelling) {
            return Err(Error::UnknownName);
        }
        let entry = source.lookup(spelling).ok_or(Error::UnknownName)?;
        let registered = std::iter::once(entry.name)
            .chain(entry.aliases.iter().copied())
            .find(|name| name.eq_ignore_ascii_case(spelling))
            .ok_or(Error::UnknownName)?;
        Ok(((source.build, registered), entry))
    }

    /// Freeze one run. An empty fixture list permits inventory review only.
    pub fn load(
        scope: Scope,
        ltsc: &str,
        microsoft_365: &str,
        candidate_build: &'a str,
        fixtures: &[Fixture<'a>],
    ) -> Result<Self, Error> {
        if scope.tenant_id == 0 || scope.run_id == 0 {
            return Err(Error::Scope);
        }
        let ltsc = catalog(ltsc)?;
        let microsoft_365 = catalog(microsoft_365)?;
        if ltsc.build != LTSC_2024.build
            || microsoft_365.build != MICROSOFT_365.build
            || !label(candidate_build)
            || load(candidate_build).is_some()
        {
            return Err(Error::Build);
        }
        if fixtures.len() > MAX_FIXTURES {
            return Err(Error::Limit);
        }
        for source in [ltsc, microsoft_365] {
            if source.entries.len() > MAX_FUNCTIONS
                || source
                    .entries
                    .iter()
                    .any(|entry| entry.aliases.len() > MAX_ALIASES)
            {
                return Err(Error::Limit);
            }
        }

        let mut plan = Self {
            scope,
            ltsc,
            microsoft_365,
            candidate_build,
            fixtures: BTreeMap::new(),
        };
        let mut policies = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut copies = BTreeSet::new();
        let mut workbooks = BTreeSet::new();
        for &fixture in fixtures {
            if fixture.scope != scope {
                return Err(Error::Scope);
            }
            let (key, entry) = plan.resolve(fixture.target, fixture.spelling)?;
            if entry.class == Classification::PreviewOnly {
                return Err(Error::PreviewRequiresSeparateBuild);
            }
            if let Some(t) = fixture.tolerance {
                if !t.absolute.is_finite() || t.absolute < 0.0 || !(0.0..1.0).contains(&t.relative)
                {
                    return Err(Error::InvalidTolerance);
                }
            }
            let policy = policies
                .entry((fixture.target, entry.name))
                .or_insert(fixture.tolerance);
            if *policy != fixture.tolerance {
                return Err(Error::InvalidTolerance);
            }
            for sample in [fixture.normal, fixture.boundary, fixture.error_input] {
                let input = sample.input;
                if input.sample_id == 0
                    || input.workbook_sha256 == [0; 32]
                    || input.steps_sha256 == [0; 32]
                    || sample.reference_copy == 0
                    || sample.candidate_copy == 0
                {
                    return Err(Error::InvalidSample);
                }
                if !ids.insert(input.sample_id)
                    || !workbooks.insert(input.workbook_sha256)
                    || !copies.insert(sample.reference_copy)
                    || !copies.insert(sample.candidate_copy)
                {
                    return Err(Error::DuplicateSample);
                }
            }
            if plan.fixtures.insert(key, fixture).is_some() {
                return Err(Error::DuplicateSample);
            }
        }
        Ok(plan)
    }

    /// Public catalog metadata only. Previews are a separate inventory.
    pub fn rows(&self, class: Classification) -> impl Iterator<Item = &'static Entry> {
        let source = if class == Classification::LtscBaseline {
            self.ltsc
        } else {
            self.microsoft_365
        };
        source.by_class(class)
    }

    /// Compare one case without updating controls or issuing a parity verdict.
    pub fn review(
        &self,
        scope: Scope,
        target: &str,
        spelling: &str,
        case: Case,
        captures: Option<(&Capture<'_>, &Capture<'_>)>,
    ) -> Result<Review<'a>, Error> {
        if scope != self.scope {
            return Err(Error::Scope);
        }
        let (key, entry) = self.resolve(target, spelling)?;
        let pending = match entry.class {
            Classification::LtscBaseline => PendingNative::Ltsc2024,
            Classification::PreviewOnly => PendingNative::SeparatePreview,
            Classification::ChangedBehavior | Classification::AddedIn365 => {
                PendingNative::Microsoft365
            }
        };
        let planned = self.fixtures.get(&key).map(|fixture| {
            let sample = match case {
                Case::Normal => fixture.normal,
                Case::Boundary => fixture.boundary,
                Case::ErrorInput => fixture.error_input,
            };
            (sample, fixture.tolerance)
        });
        let local = match (planned, captures) {
            (None, None) => LocalResult::MissingSample,
            (None, Some(_)) => return Err(Error::WrongCapture),
            (Some(_), None) => LocalResult::MissingCapture,
            (Some((sample, tolerance)), Some((reference, candidate))) => {
                for (run, build, copy) in [
                    (reference, target, sample.reference_copy),
                    (candidate, self.candidate_build, sample.candidate_copy),
                ] {
                    if run.scope != scope {
                        return Err(Error::Scope);
                    }
                    let env = run.environment;
                    if !label(run.build)
                        || run.build != build
                        || run.input != sample.input
                        || run.copy_id != copy
                        || ![env.role, env.language, env.region, env.settings]
                            .into_iter()
                            .all(label)
                    {
                        return Err(Error::WrongCapture);
                    }
                    for grid in [run.incremental, run.full, run.reopened] {
                        grid.validate(tolerance)?;
                    }
                }
                if reference.environment != candidate.environment {
                    return Err(Error::WrongCapture);
                }
                compare(reference, candidate, tolerance)?
            }
        };
        Ok(Review {
            scope,
            target: key.0,
            candidate_build: self.candidate_build,
            spelling: key.1,
            case,
            input: planned.map(|(sample, _)| sample.input),
            entry,
            local,
            pending,
        })
    }
}

impl Grid<'_> {
    fn validate(self, tolerance: Option<Tolerance>) -> Result<(), Error> {
        if self.cells.len() > MAX_CELLS {
            return Err(Error::Limit);
        }
        if self.cells.is_empty() || self.rows.checked_mul(self.columns) != Some(self.cells.len()) {
            return Err(Error::InvalidGrid);
        }
        for cell in self.cells {
            match cell {
                CellValue::Number(n) if !n.is_finite() => return Err(Error::NonFinite),
                CellValue::Number(_) if tolerance.is_none() => return Err(Error::MissingTolerance),
                CellValue::Date(d) if !d.serial().is_finite() => return Err(Error::NonFinite),
                CellValue::Text(s) if s.len() > MAX_TEXT_BYTES => return Err(Error::Limit),
                CellValue::Error(s) if s.len() > 32 || !is_supported_error(s) => {
                    return Err(Error::InvalidGrid);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn matches(self, other: Grid<'_>, tolerance: Option<Tolerance>) -> Result<bool, Error> {
        if self.rows != other.rows || self.columns != other.columns {
            return Ok(false);
        }
        for (left, right) in self.cells.iter().zip(other.cells) {
            if let (CellValue::Number(a), CellValue::Number(b)) = (left, right) {
                let t = tolerance.ok_or(Error::MissingTolerance)?;
                let distance = (a - b).abs();
                let relative = t.relative * a.abs().max(b.abs());
                if !distance.is_finite() || !relative.is_finite() {
                    return Err(Error::NonFinite);
                }
                if distance > t.absolute.max(relative) {
                    return Ok(false);
                }
            } else if left != right {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn compare(
    reference: &Capture<'_>,
    candidate: &Capture<'_>,
    tolerance: Option<Tolerance>,
) -> Result<LocalResult, Error> {
    use LocalResult::*;
    if reference.read_only != candidate.read_only {
        return Ok(ReadOnlyDifference);
    }
    for (expected, actual, difference) in [
        (
            reference.incremental,
            candidate.incremental,
            IncrementalDifference,
        ),
        (reference.full, candidate.full, FullDifference),
        (reference.reopened, candidate.reopened, ReopenDifference),
    ] {
        if !expected.matches(actual, tolerance)? {
            return Ok(difference);
        }
    }
    for run in [reference, candidate] {
        if !run.full.matches(run.incremental, tolerance)?
            || !run.full.matches(run.reopened, tolerance)?
            || !run.incremental.matches(run.reopened, tolerance)?
        {
            return Ok(InconsistentRecalculation);
        }
    }
    Ok(SyntheticMatch)
}

#[cfg(test)]
mod tests;
