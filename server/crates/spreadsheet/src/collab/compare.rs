use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use super::{limit, validate_author};
use crate::receipt::sha256;
use crate::{CellAddr, Error, Limits, Result, Workbook};

const MAX_XLSX: usize = 16 * 1024 * 1024;
const MAX_REGIONS: usize = 2048;
const MAX_CONFLICTS: usize = 8192;
const MAX_SCAN: usize = 2_000_000;
const MAX_DEPTH: usize = 64;

/// An immutable copy of the author's actual package, bound to the declared
/// parent bytes. SHA-256 receipts are integrity checks, not authentication.
#[derive(Clone)]
pub struct Revision {
    author: String,
    base_sha256: String,
    sha256: String,
    bytes: Arc<[u8]>,
}

impl Revision {
    /// Capture before comparison. Neither package is normalized or rewritten.
    pub fn new(author: &str, base: &[u8], bytes: &[u8]) -> Result<Self> {
        validate_author(author)?;
        limit(base.len().max(bytes.len()) > MAX_XLSX, "revision bytes")?;
        Ok(Self {
            author: author.to_owned(),
            base_sha256: sha256(base),
            sha256: sha256(bytes),
            bytes: Arc::from(bytes),
        })
    }

    pub fn author(&self) -> &str {
        &self.author
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn base_sha256(&self) -> &str {
        &self.base_sha256
    }

    pub fn verify_original(&self, original: &[u8]) -> bool {
        self.bytes() == original && sha256(original) == self.sha256
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Conflict,
    Disjoint,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Region {
    pub sheet: Arc<str>,
    pub start: CellAddr,
    pub end: CellAddr,
}

impl Region {
    fn overlaps(&self, other: &Self) -> bool {
        self.sheet == other.sheet
            && self.start.row() <= other.end.row()
            && other.start.row() <= self.end.row()
            && self.start.column() <= other.end.column()
            && other.start.column() <= self.end.column()
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}!{}", crate::quote_sheet_name(&self.sheet), self.start)?;
        if self.end != self.start {
            write!(f, ":{}", self.end)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EditKind {
    Cell,
    Formula,
    Merge,
    Thread,
    Note,
}

/// A changed target and one of its affected rectangles, possibly on another sheet.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edit {
    pub kind: EditKind,
    pub target: Region,
    pub affected: Region,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub left: Edit,
    pub right: Edit,
}

/// Both inputs remain available in caller order, even for disjoint changes.
pub struct Comparison {
    versions: [Revision; 2],
    conflicts: Vec<Conflict>,
}

impl Comparison {
    pub fn versions(&self) -> &[Revision; 2] {
        &self.versions
    }
    pub fn conflicts(&self) -> &[Conflict] {
        &self.conflicts
    }

    /// A complete, displayable notice for callers that present conflicts only.
    pub fn conflict_notice(&self) -> Option<String> {
        (!self.conflicts.is_empty()).then(|| self.to_string())
    }

    pub fn classification(&self) -> Classification {
        if self.conflicts.is_empty() {
            Classification::Disjoint
        } else {
            Classification::Conflict
        }
    }
}

impl fmt::Display for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b] = &self.versions;
        write!(
            f,
            "{:?} between {:?} and {:?}. Both versions preserved. No merge performed.",
            self.classification(),
            a.author(),
            b.author()
        )?;
        for conflict in &self.conflicts {
            let (l, r) = (&conflict.left, &conflict.right);
            write!(
                f,
                "\n{:?} {} ({}) overlaps {:?} {} ({})",
                l.kind, l.target, l.affected, r.kind, r.target, r.affected
            )?;
        }
        Ok(())
    }
}

/// Compare two authors against the exact same original. Unsupported inputs
/// and exhausted budgets return an error, never an incomplete disjoint result.
pub fn compare(base: &[u8], left: &Revision, right: &Revision) -> Result<Comparison> {
    limit(base.len() > MAX_XLSX, "base bytes")?;
    if left.author == right.author
        || left.base_sha256 != right.base_sha256
        || left.base_sha256 != sha256(base)
    {
        return Err(Error::Invalid(
            "expected two authors and one common base".into(),
        ));
    }
    let original = Snapshot::open(base)?;
    let a = original.changes(&Snapshot::open(left.bytes())?)?;
    let b = original.changes(&Snapshot::open(right.bytes())?)?;
    let mut conflicts = Vec::new();
    for l in a {
        for r in &b {
            if l.affected.overlaps(&r.affected) {
                limit(conflicts.len() >= MAX_CONFLICTS, "conflict pairs")?;
                conflicts.push(Conflict {
                    left: l.clone(),
                    right: r.clone(),
                });
            }
        }
    }
    Ok(Comparison {
        versions: [left.clone(), right.clone()],
        conflicts,
    })
}

struct Snapshot {
    book: Workbook,
    merges: BTreeSet<Region>,
    outputs: BTreeSet<Region>,
    inputs: BTreeMap<Region, Vec<Region>>,
}

fn area(sheet: &str, start: CellAddr, end: CellAddr) -> Region {
    Region {
        sheet: Arc::from(sheet),
        start,
        end,
    }
}

impl Snapshot {
    fn open(bytes: &[u8]) -> Result<Self> {
        let mut book = Workbook::from_bytes_with_limits(
            bytes,
            &Limits {
                max_package_bytes: MAX_XLSX,
                max_cells: 100_000,
                max_uncompressed_bytes: 32 * 1024 * 1024,
                ..Limits::default()
            },
        )?;
        let mut merges = BTreeSet::new();
        let mut inputs = BTreeMap::<Region, Vec<Region>>::new();
        let mut outputs = BTreeSet::new();
        for sheet in book.sheets() {
            for (start, end) in crate::spill::parse_merge_ranges(sheet)? {
                merges.insert(area(sheet.name(), start, end));
                limit(merges.len() > MAX_REGIONS, "merged ranges")?;
            }
        }
        let mut count = 0;
        crate::recalc::visit_dependencies(&book, |(sheet, at), source, start, end| {
            count += 1;
            limit(count > 100_000, "formula references")?;
            let formula = area(book.sheets()[sheet].name(), at, at);
            inputs
                .entry(formula)
                .or_default()
                .push(area(book.sheets()[source].name(), start, end));
            Ok(())
        })?;
        // Serialized array refs can be absent, stale or anchor-only. Only
        // recalculated and blocked targets describe the current footprint.
        let mut run = crate::limits::RecalcRun::for_comparison();
        crate::recalc::run_controlled(&mut book, crate::RecalcMode::Full, &mut run)?;
        for spill in book.calc.spill.ranges.values() {
            outputs.insert(area(
                book.sheets()[spill.sheet_index].name(),
                spill.anchor,
                spill.end,
            ));
        }
        // Earlier revisions allowed a top-level IFERROR/IFNA to return an
        // array. Reserve its computed target for explicit array anchors even
        // when X09 rejects the selected array as a scalar. Never read XML ref.
        let blocked = book
            .calc
            .spill
            .blocked
            .values()
            .map(|b| (b.anchor, (b.target_rows, b.target_cols)));
        for (anchor, (rows, cols)) in blocked.chain(run.comparison_shapes.into_iter().flatten()) {
            let at = anchor.address;
            let last = CellAddr::new(
                at.row()
                    .saturating_add(rows.saturating_sub(1))
                    .min(CellAddr::MAX_ROW),
                at.column()
                    .saturating_add(cols.saturating_sub(1))
                    .min(CellAddr::MAX_COLUMN),
            )?;
            outputs.insert(area(book.sheets()[anchor.sheet_index].name(), at, last));
        }
        limit(outputs.len() > MAX_REGIONS, "array ranges")?;
        Ok(Self {
            book,
            merges,
            outputs,
            inputs,
        })
    }

    // Saving after recalculation also marks implicit spills as array formulas.
    // Compare anchor membership independently of the cached XML extent.
    fn array_anchor(&self, index: usize, at: CellAddr) -> bool {
        self.book.calc.array_anchors.contains_key(&(index, at))
            || self.book.spill_range(index, at).is_some()
            || self.book.spill_diagnostic(index, at).is_some()
    }

    fn changes(&self, next: &Self) -> Result<BTreeSet<Edit>> {
        let (base, branch) = (&self.book, &next.book);
        if base.sheet_count() != branch.sheet_count()
            || base.tables() != branch.tables()
            || base.all_defined_names()? != branch.all_defined_names()?
            || base.meta.date_1904 != branch.meta.date_1904
        {
            return Err(Error::Unsupported(
                "comparison requires stable sheets, names, tables and date system".into(),
            ));
        }
        let mut changes = Changes::default();
        for range in self.merges.symmetric_difference(&next.merges) {
            changes.expand(self, EditKind::Merge, range)?;
            changes.expand(next, EditKind::Merge, range)?;
        }
        // An upstream edit can resize a spill without changing its formula.
        // Expand each anchor once below, covering both full output rectangles.
        let mut spill_changes = BTreeMap::<&str, BTreeSet<_>>::new();
        for range in self.outputs.symmetric_difference(&next.outputs) {
            spill_changes
                .entry(&range.sheet)
                .or_default()
                .insert((EditKind::Formula, range.start));
        }
        for (index, (a, b)) in base.sheets().iter().zip(branch.sheets()).enumerate() {
            if (a.sheet_id(), a.name()) != (b.sheet_id(), b.name()) {
                return Err(Error::Unsupported(
                    "worksheet identity or order changed".into(),
                ));
            }
            let mut changed = spill_changes.remove(a.name()).unwrap_or_default();
            for (at, _) in a.cells().chain(b.cells()) {
                let (old, new) = (a.cell(at), b.cell(at));
                // A recalculated cache is not an authored value.
                let same = match (old, new) {
                    (Some(x), Some(y)) => {
                        x.value == y.value
                            && x.formula == y.formula
                            && x.style == y.style
                            && base.cell_format(index, at) == branch.cell_format(index, at)
                            && self.array_anchor(index, at) == next.array_anchor(index, at)
                    }
                    _ => false,
                };
                if !same {
                    let formula = old.into_iter().chain(new).any(|c| c.is_formula());
                    changed.insert((
                        if formula {
                            EditKind::Formula
                        } else {
                            EditKind::Cell
                        },
                        at,
                    ));
                }
            }
            for at in a
                .threaded_comments()
                .keys()
                .chain(b.threaded_comments().keys())
            {
                if a.threaded_comments().get(at) != b.threaded_comments().get(at) {
                    changed.insert((EditKind::Thread, *at));
                }
            }
            for at in a.legacy_notes().keys().chain(b.legacy_notes().keys()) {
                if a.legacy_notes().get(at) != b.legacy_notes().get(at) {
                    changed.insert((EditKind::Note, *at));
                }
            }
            limit(changed.len() > MAX_REGIONS, "changed cells")?;
            for (kind, at) in changed {
                let target = area(a.name(), at, at);
                changes.expand(self, kind, &target)?;
                changes.expand(next, kind, &target)?;
            }
        }
        Ok(changes.edits)
    }
}

#[derive(Default)]
struct Changes {
    edits: BTreeSet<Edit>,
    work: usize,
}

impl Changes {
    fn record(&mut self, kind: EditKind, target: &Region, affected: &Region) -> Result<()> {
        self.edits.insert(Edit {
            kind,
            target: target.clone(),
            affected: affected.clone(),
        });
        limit(self.edits.len() > MAX_REGIONS, "affected regions")
    }

    /// Iterative closure over old and new dependency graphs separately.
    /// Retain rectangles as rectangles, including whole-column references.
    fn expand(&mut self, snap: &Snapshot, kind: EditKind, target: &Region) -> Result<()> {
        let mut queue = VecDeque::from([(target, 0)]);
        let mut seen = BTreeSet::new();
        while let Some((region, depth)) = queue.pop_front() {
            if !seen.insert(region) {
                continue;
            }
            limit(depth > MAX_DEPTH, "dependency depth")?;
            self.record(kind, target, region)?;
            self.work += snap.merges.len() + snap.outputs.len();
            limit(self.work > MAX_SCAN, "range scan")?;
            for range in &snap.merges {
                if region.overlaps(range) {
                    self.record(kind, target, range)?;
                }
            }
            for output in &snap.outputs {
                if region.overlaps(output) {
                    self.record(kind, target, output)?;
                    // A ghost cell reads the anchor's inputs, even if the
                    // reference does not contain the anchor itself.
                    if kind == EditKind::Formula {
                        let anchor = Region {
                            end: output.start,
                            ..output.clone()
                        };
                        if let Some((source, _)) = snap.inputs.get_key_value(&anchor) {
                            queue.push_back((source, depth + 1));
                        }
                    }
                }
            }
            if kind == EditKind::Formula {
                self.work += snap.inputs.len();
                limit(self.work > MAX_SCAN, "dependency scan")?;
                for (anchor, inputs) in &snap.inputs {
                    if region.overlaps(anchor) {
                        self.work += inputs.len();
                        limit(self.work > MAX_SCAN, "dependency expansion")?;
                        queue.extend(inputs.iter().map(|input| (input, depth + 1)));
                    }
                }
            }
        }
        Ok(())
    }
}
