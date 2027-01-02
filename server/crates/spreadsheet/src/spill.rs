//! Dynamic array spill range state, obstruction detection and diagnostics (C04).
//!
//! Spilled ghost cell values live in [`SpillState`] rather than as authored
//! entries in [`crate::model::Sheet::rows`]. That guarantees:
//!
//! - ordinary user-authored values/formulas are never confused with ghosts and
//!   are never overwritten when a spill is blocked or shrinks;
//! - empty formatted cells do not block spills;
//! - XLSX saves never emit ghost cells as fake literal values that would block
//!   their own anchor on reopen.

use std::collections::BTreeMap;

use roxmltree::Node;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::grid::{merge_cell_range, merge_input_bytes, with_merge_fragment};
use crate::model::Sheet;
use crate::recalc::CellLocation;
use crate::value::CellValue;

/// Hard cap on dense cells materialized by one spill target. Prevents a
/// pathological range such as `=A:XFD` from exhausting memory even when it
/// starts at `A1` and technically fits inside the worksheet grid.
pub(crate) const MAX_SPILL_CELLS: usize = 65_536;

/// Maximum number of concrete blocking coordinates captured in one diagnostic.
const MAX_DIAGNOSTIC_BLOCKERS: usize = 64;

/// Reason a dynamic array formula could not spill into its target rectangle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpillBlockerKind {
    /// One or more target cells already contain a non-empty value or formula.
    Occupied,
    /// The spill target extends beyond `MAX_ROW` or `MAX_COLUMN`.
    Boundary,
    /// The spill target overlaps a merged-cell range.
    Merged,
    /// The spill target overlaps another live dynamic array spill range.
    Overlap,
}

impl SpillBlockerKind {
    /// Short human-readable label for diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Occupied => "occupied",
            Self::Boundary => "boundary",
            Self::Merged => "merged",
            Self::Overlap => "overlap",
        }
    }
}

/// Diagnostic explaining why a spill anchor evaluated to `#SPILL!`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpillDiagnostic {
    /// Anchor formula cell that attempted to spill.
    pub anchor: CellLocation,
    /// Obstruction category.
    pub kind: SpillBlockerKind,
    /// Height (rows) of the desired spill rectangle.
    pub target_rows: u32,
    /// Width (columns) of the desired spill rectangle.
    pub target_cols: u32,
    /// Concrete blocking cell coordinates in row-major order (empty or edge
    /// coordinate for `Boundary`).
    pub blockers: Vec<CellAddr>,
    /// Human-readable diagnostic summary.
    pub message: String,
}

impl SpillDiagnostic {
    /// True when `addr` falls inside the anchor's desired spill rectangle
    /// (clamped to the worksheet grid).
    pub(crate) fn target_contains(&self, addr: CellAddr) -> bool {
        let end_row = self
            .anchor
            .address
            .row()
            .saturating_add(self.target_rows.saturating_sub(1))
            .min(CellAddr::MAX_ROW);
        let end_col = self
            .anchor
            .address
            .column()
            .saturating_add(self.target_cols.saturating_sub(1))
            .min(CellAddr::MAX_COLUMN);
        addr.row() >= self.anchor.address.row()
            && addr.row() <= end_row
            && addr.column() >= self.anchor.address.column()
            && addr.column() <= end_col
    }
}

/// A live multi-cell dynamic array spill anchored at `anchor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpillRange {
    /// Zero-based worksheet index.
    pub sheet_index: usize,
    /// Top-left formula anchor cell.
    pub anchor: CellAddr,
    /// Row count (>= 1).
    pub rows: u32,
    /// Column count (>= 1).
    pub cols: u32,
    /// Bottom-right corner of the spill rectangle (inclusive).
    pub end: CellAddr,
}

impl SpillRange {
    /// Build a spill range anchored at `anchor` with dimensions `rows x cols`.
    pub(crate) fn new(sheet_index: usize, anchor: CellAddr, rows: u32, cols: u32) -> Option<Self> {
        if rows == 0 || cols == 0 {
            return None;
        }
        let end_row = anchor.row().checked_add(rows - 1)?;
        let end_col = anchor.column().checked_add(cols - 1)?;
        let end = CellAddr::new(end_row, end_col).ok()?;
        Some(Self {
            sheet_index,
            anchor,
            rows,
            cols,
            end,
        })
    }

    /// True when `addr` is inside `anchor..=end` (inclusive of the anchor).
    pub fn contains(&self, addr: CellAddr) -> bool {
        addr.row() >= self.anchor.row()
            && addr.row() <= self.end.row()
            && addr.column() >= self.anchor.column()
            && addr.column() <= self.end.column()
    }

    /// True when two spill ranges on the same sheet share at least one cell.
    pub fn overlaps(&self, other: &SpillRange) -> bool {
        if self.sheet_index != other.sheet_index {
            return false;
        }
        self.anchor.row() <= other.end.row()
            && self.end.row() >= other.anchor.row()
            && self.anchor.column() <= other.end.column()
            && self.end.column() >= other.anchor.column()
    }

    /// Every spilled ghost cell in row-major order (excludes `anchor`).
    pub fn ghost_cells(&self) -> Vec<CellAddr> {
        let mut out = Vec::with_capacity(
            (self.rows as usize)
                .saturating_mul(self.cols as usize)
                .saturating_sub(1),
        );
        for row in self.anchor.row()..=self.end.row() {
            for col in self.anchor.column()..=self.end.column() {
                if row == self.anchor.row() && col == self.anchor.column() {
                    continue;
                }
                if let Ok(addr) = CellAddr::new(row, col) {
                    out.push(addr);
                }
            }
        }
        out
    }

    /// Render the range as an OOXML A1 reference (`A1:B2` or `A1`).
    pub fn to_a1_ref(&self) -> String {
        if self.anchor == self.end {
            self.anchor.to_a1()
        } else {
            format!("{}:{}", self.anchor.to_a1(), self.end.to_a1())
        }
    }
}

/// Live dynamic array spill state tracked alongside [`crate::recalc::CalcState`].
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SpillState {
    /// Active multi-cell spill ranges keyed by `(sheet_index, anchor)`.
    pub(crate) ranges: BTreeMap<(usize, CellAddr), SpillRange>,
    /// Reverse lookup from ghost cell `(sheet_index, ghost)` to its `anchor`.
    pub(crate) ghost_to_anchor: BTreeMap<(usize, CellAddr), CellAddr>,
    /// Live computed values for ghost cells (never stored in `Sheet::rows`).
    pub(crate) ghost_values: BTreeMap<(usize, CellAddr), CellValue>,
    /// Obstruction diagnostics for anchors currently evaluating to `#SPILL!`.
    pub(crate) blocked: BTreeMap<(usize, CellAddr), SpillDiagnostic>,
}

impl SpillState {
    /// Remove any live spill range, ghost cells and blocked diagnostic for
    /// `(sheet_index, anchor)`. Returns the removed ghost coordinates so
    /// dependents can be dirtied.
    pub(crate) fn clear_anchor(&mut self, sheet_index: usize, anchor: CellAddr) -> Vec<CellAddr> {
        let key = (sheet_index, anchor);
        self.blocked.remove(&key);
        let Some(range) = self.ranges.remove(&key) else {
            return Vec::new();
        };
        let ghosts = range.ghost_cells();
        for ghost in &ghosts {
            self.ghost_to_anchor.remove(&(sheet_index, *ghost));
            self.ghost_values.remove(&(sheet_index, *ghost));
        }
        ghosts
    }

    /// Record a live multi-cell spill range and its row-major finalized values.
    /// `values[0]` corresponds to `range.anchor`; remaining entries populate
    /// the ghost cells.
    pub(crate) fn record_range(&mut self, range: SpillRange, values: Vec<CellValue>) {
        let sheet_index = range.sheet_index;
        let anchor = range.anchor;
        self.clear_anchor(sheet_index, anchor);
        let cols = range.cols as usize;
        for row_offset in 0..range.rows as usize {
            for col_offset in 0..cols {
                if row_offset == 0 && col_offset == 0 {
                    continue;
                }
                let row = anchor.row() + row_offset as u32;
                let col = anchor.column() + col_offset as u32;
                let Ok(ghost) = CellAddr::new(row, col) else {
                    continue;
                };
                let value = values
                    .get(row_offset * cols + col_offset)
                    .cloned()
                    .unwrap_or(CellValue::Number(0.0));
                self.ghost_to_anchor.insert((sheet_index, ghost), anchor);
                self.ghost_values.insert((sheet_index, ghost), value);
            }
        }
        self.ranges.insert((sheet_index, anchor), range);
    }

    /// Record a `#SPILL!` obstruction diagnostic for `diagnostic.anchor`.
    pub(crate) fn record_blocked(&mut self, diagnostic: SpillDiagnostic) {
        let key = (diagnostic.anchor.sheet_index, diagnostic.anchor.address);
        self.clear_anchor(key.0, key.1);
        self.blocked.insert(key, diagnostic);
    }

    /// Find every live or blocked spill anchor whose range/target includes `addr`.
    pub(crate) fn anchors_overlapping_cell(
        &self,
        sheet_index: usize,
        addr: CellAddr,
    ) -> Vec<CellAddr> {
        let mut anchors = Vec::new();
        if let Some(anchor) = self.ghost_to_anchor.get(&(sheet_index, addr)) {
            anchors.push(*anchor);
        }
        for ((diag_sheet, anchor), diag) in &self.blocked {
            if *diag_sheet == sheet_index && diag.target_contains(addr) {
                anchors.push(*anchor);
            }
        }
        anchors.sort();
        anchors.dedup();
        anchors
    }

    /// Clear all live spill state (used before a full recalculation or after a
    /// structural grid edit).
    pub(crate) fn clear_all(&mut self) {
        self.ranges.clear();
        self.ghost_to_anchor.clear();
        self.ghost_values.clear();
        self.blocked.clear();
    }

    /// Shift sheet indices after inserting a worksheet at `inserted_at`.
    pub(crate) fn shift_sheet_indices(&mut self, inserted_at: usize) {
        let map = |s: usize| if s >= inserted_at { s + 1 } else { s };
        self.remap_sheets(map);
    }

    /// Remap sheet indices after `move_sheet(from, to)`.
    pub(crate) fn remap_sheet_indices_for_move(&mut self, from: usize, to: usize) {
        if from == to {
            return;
        }
        let map = |sheet_index: usize| {
            if sheet_index == from {
                to
            } else if from < sheet_index && sheet_index <= to {
                sheet_index - 1
            } else if to <= sheet_index && sheet_index < from {
                sheet_index + 1
            } else {
                sheet_index
            }
        };
        self.remap_sheets(map);
    }

    fn remap_sheets(&mut self, map: impl Fn(usize) -> usize) {
        let old_ranges = std::mem::take(&mut self.ranges);
        for ((sheet, anchor), mut range) in old_ranges {
            let mapped = map(sheet);
            range.sheet_index = mapped;
            self.ranges.insert((mapped, anchor), range);
        }
        let old_ghosts = std::mem::take(&mut self.ghost_to_anchor);
        for ((sheet, ghost), anchor) in old_ghosts {
            self.ghost_to_anchor.insert((map(sheet), ghost), anchor);
        }
        let old_values = std::mem::take(&mut self.ghost_values);
        for ((sheet, ghost), value) in old_values {
            self.ghost_values.insert((map(sheet), ghost), value);
        }
        let old_blocked = std::mem::take(&mut self.blocked);
        for ((sheet, anchor), mut diag) in old_blocked {
            let mapped = map(sheet);
            diag.anchor.sheet_index = mapped;
            self.blocked.insert((mapped, anchor), diag);
        }
    }
}

/// Extract validated merged-cell rectangles from a worksheet's preserved
/// `<mergeCells>` layout fragment.
pub(crate) fn parse_merge_ranges(sheet: &Sheet) -> Result<Vec<(CellAddr, CellAddr)>> {
    // The input package and XML parser already bound the worksheet. Read-only
    // placement checks apply tighter limits when revisiting the same fragment.
    bounded_merge_ranges(sheet, usize::MAX, usize::MAX)
}

pub(crate) fn bounded_merge_ranges(
    sheet: &Sheet,
    max_bytes: usize,
    max_ranges: usize,
) -> Result<Vec<(CellAddr, CellAddr)>> {
    let mut fragments = sheet
        .layout
        .after_data
        .iter()
        .filter(|(name, _)| name == "mergeCells");
    let Some((_, raw)) = fragments.next() else {
        return Ok(Vec::new());
    };
    if fragments.next().is_some() {
        return Err(Error::Invalid("duplicate mergeCells fragment".into()));
    }
    let attrs = &sheet.layout.root_attrs;
    if merge_input_bytes(raw, attrs) > max_bytes {
        return Err(Error::LimitExceeded("merge fragment size".into()));
    }
    with_merge_fragment(raw, attrs, |container| {
        let mut ranges = Vec::new();
        for entry in container.children().filter(Node::is_element) {
            if ranges.len() >= max_ranges {
                return Err(Error::LimitExceeded("merge range count".into()));
            }
            let (_, start, end) = merge_cell_range(entry, "worksheet mergeCells")?;
            ranges.push((start, end));
        }
        Ok(ranges)
    })
}

/// Inspect a candidate `rows x cols` spill anchored at `anchor` for boundary
/// overflow, merged-cell collisions, occupied user cells/formulas, and overlap
/// with other live spill ranges. Returns `None` when the spill can proceed.
pub(crate) fn check_spill_obstruction(
    sheet_index: usize,
    sheet: &Sheet,
    anchor: CellAddr,
    rows: u32,
    cols: u32,
    merges: &[(CellAddr, CellAddr)],
    live_ranges: &BTreeMap<(usize, CellAddr), SpillRange>,
) -> Option<SpillDiagnostic> {
    if rows == 0 || cols == 0 || (rows == 1 && cols == 1) {
        return None;
    }

    // 1. Worksheet boundary overflow.
    let (Some(end_row), Some(end_col)) = (
        anchor
            .row()
            .checked_add(rows - 1)
            .filter(|r| *r <= CellAddr::MAX_ROW),
        anchor
            .column()
            .checked_add(cols - 1)
            .filter(|c| *c <= CellAddr::MAX_COLUMN),
    ) else {
        return Some(SpillDiagnostic {
            anchor: CellLocation {
                sheet_index,
                address: anchor,
            },
            kind: SpillBlockerKind::Boundary,
            target_rows: rows,
            target_cols: cols,
            blockers: vec![anchor],
            message: format!(
                "spill from {} ({rows}x{cols}) overflows worksheet boundary ({} rows x {} cols)",
                anchor.to_a1(),
                CellAddr::MAX_ROW,
                CellAddr::MAX_COLUMN
            ),
        });
    };
    let end = CellAddr::new(end_row, end_col).ok()?;

    // 2. Merged-cell collisions.
    let mut merge_blockers = Vec::new();
    for (m_start, m_end) in merges {
        let overlaps = anchor.row() <= m_end.row()
            && end_row >= m_start.row()
            && anchor.column() <= m_end.column()
            && end_col >= m_start.column();
        if overlaps {
            let r_lo = anchor.row().max(m_start.row());
            let c_lo = anchor.column().max(m_start.column());
            if let Ok(coord) = CellAddr::new(r_lo, c_lo) {
                if merge_blockers.len() < MAX_DIAGNOSTIC_BLOCKERS
                    && !merge_blockers.contains(&coord)
                {
                    merge_blockers.push(coord);
                }
            }
        }
    }
    if !merge_blockers.is_empty() {
        merge_blockers.sort();
        let coords = merge_blockers
            .iter()
            .map(|c| c.to_a1())
            .collect::<Vec<_>>()
            .join(", ");
        return Some(SpillDiagnostic {
            anchor: CellLocation {
                sheet_index,
                address: anchor,
            },
            kind: SpillBlockerKind::Merged,
            target_rows: rows,
            target_cols: cols,
            blockers: merge_blockers,
            message: format!(
                "spill from {} ({}:{}) collides with merged cells at {coords}",
                anchor.to_a1(),
                anchor.to_a1(),
                end.to_a1()
            ),
        });
    }

    // 3. Occupied user cells (non-empty literal value or formula).
    let mut occupied = Vec::new();
    for (&row_index, row) in sheet.rows.range(anchor.row()..=end_row) {
        for (&col_index, cell) in row.cells.range(anchor.column()..=end_col) {
            if row_index == anchor.row() && col_index == anchor.column() {
                continue;
            }
            if cell.formula.is_some() || !cell.value.is_empty() {
                if let Ok(coord) = CellAddr::new(row_index, col_index) {
                    if occupied.len() < MAX_DIAGNOSTIC_BLOCKERS {
                        occupied.push(coord);
                    }
                }
            }
        }
    }
    if !occupied.is_empty() {
        let coords = occupied
            .iter()
            .map(|c| c.to_a1())
            .collect::<Vec<_>>()
            .join(", ");
        return Some(SpillDiagnostic {
            anchor: CellLocation {
                sheet_index,
                address: anchor,
            },
            kind: SpillBlockerKind::Occupied,
            target_rows: rows,
            target_cols: cols,
            blockers: occupied,
            message: format!(
                "spill from {} ({}:{}) is blocked by occupied cells at {coords}",
                anchor.to_a1(),
                anchor.to_a1(),
                end.to_a1()
            ),
        });
    }

    // 4. Overlap with another live spill range.
    let candidate = SpillRange {
        sheet_index,
        anchor,
        rows,
        cols,
        end,
    };
    let mut overlap_blockers = Vec::new();
    for ((other_sheet, other_anchor), other_range) in live_ranges {
        if *other_sheet != sheet_index || *other_anchor == anchor {
            continue;
        }
        if candidate.overlaps(other_range) {
            let r_lo = anchor.row().max(other_range.anchor.row());
            let c_lo = anchor.column().max(other_range.anchor.column());
            if let Ok(coord) = CellAddr::new(r_lo, c_lo) {
                if overlap_blockers.len() < MAX_DIAGNOSTIC_BLOCKERS
                    && !overlap_blockers.contains(&coord)
                {
                    overlap_blockers.push(coord);
                }
            }
        }
    }
    if !overlap_blockers.is_empty() {
        overlap_blockers.sort();
        let coords = overlap_blockers
            .iter()
            .map(|c| c.to_a1())
            .collect::<Vec<_>>()
            .join(", ");
        return Some(SpillDiagnostic {
            anchor: CellLocation {
                sheet_index,
                address: anchor,
            },
            kind: SpillBlockerKind::Overlap,
            target_rows: rows,
            target_cols: cols,
            blockers: overlap_blockers,
            message: format!(
                "spill from {} ({}:{}) overlaps another spill range at {coords}",
                anchor.to_a1(),
                anchor.to_a1(),
                end.to_a1()
            ),
        });
    }

    None
}

/// Shift array-anchor map keys after inserting a worksheet at `inserted_at`.
pub(crate) fn shift_array_anchors(
    anchors: &mut BTreeMap<(usize, CellAddr), Option<CellAddr>>,
    inserted_at: usize,
) {
    let old = std::mem::take(anchors);
    for ((sheet, addr), end) in old {
        let shifted = if sheet >= inserted_at {
            sheet + 1
        } else {
            sheet
        };
        anchors.insert((shifted, addr), end);
    }
}

/// Remap array-anchor map keys after `move_sheet(from, to)`.
pub(crate) fn remap_array_anchors_for_move(
    anchors: &mut BTreeMap<(usize, CellAddr), Option<CellAddr>>,
    from: usize,
    to: usize,
) {
    if from == to {
        return;
    }
    let old = std::mem::take(anchors);
    for ((sheet, addr), end) in old {
        let mapped = if sheet == from {
            to
        } else if from < sheet && sheet <= to {
            sheet - 1
        } else if to <= sheet && sheet < from {
            sheet + 1
        } else {
            sheet
        };
        anchors.insert((mapped, addr), end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a1(text: &str) -> CellAddr {
        CellAddr::from_a1(text).expect("addr")
    }

    #[test]
    fn spill_range_geometry_and_ghost_cells() {
        let range = SpillRange::new(0, a1("B2"), 2, 3).expect("range");
        assert_eq!(range.end, a1("D3"));
        assert_eq!(range.to_a1_ref(), "B2:D3");
        assert!(range.contains(a1("B2")));
        assert!(range.contains(a1("D3")));
        assert!(!range.contains(a1("A1")));
        assert_eq!(
            range.ghost_cells(),
            vec![a1("C2"), a1("D2"), a1("B3"), a1("C3"), a1("D3")]
        );
        let single = SpillRange::new(0, a1("A1"), 1, 1).expect("single");
        assert_eq!(single.to_a1_ref(), "A1");
        assert!(single.ghost_cells().is_empty());
        assert!(SpillRange::new(0, a1("A1"), 0, 1).is_none());
        assert!(SpillRange::new(0, a1("XFD1"), 1, 2).is_none());

        let other = SpillRange::new(0, a1("D3"), 2, 2).expect("overlap");
        assert!(range.overlaps(&other));
        let other_sheet = SpillRange::new(1, a1("B2"), 2, 2).expect("other sheet");
        assert!(!range.overlaps(&other_sheet));
    }

    #[test]
    fn spill_state_records_clears_and_remaps_sheets() {
        let mut state = SpillState::default();
        let range = SpillRange::new(0, a1("A1"), 2, 2).expect("range");
        state.record_range(
            range,
            vec![
                CellValue::Number(1.0),
                CellValue::Number(2.0),
                CellValue::Number(3.0),
                CellValue::Number(4.0),
            ],
        );
        assert_eq!(state.ghost_to_anchor.get(&(0, a1("B2"))), Some(&a1("A1")));
        assert_eq!(
            state.ghost_values.get(&(0, a1("B1"))),
            Some(&CellValue::Number(2.0))
        );
        assert_eq!(state.anchors_overlapping_cell(0, a1("B2")), vec![a1("A1")]);

        state.shift_sheet_indices(0);
        assert_eq!(state.ghost_to_anchor.get(&(1, a1("B2"))), Some(&a1("A1")));
        state.remap_sheet_indices_for_move(1, 1);
        assert_eq!(state.ghost_to_anchor.get(&(1, a1("B2"))), Some(&a1("A1")));
        state.remap_sheet_indices_for_move(0, 2);
        assert_eq!(state.ghost_to_anchor.get(&(0, a1("B2"))), Some(&a1("A1")));
        state.remap_sheet_indices_for_move(2, 0);
        assert_eq!(state.ghost_to_anchor.get(&(1, a1("B2"))), Some(&a1("A1")));
        state.remap_sheet_indices_for_move(1, 0);
        assert_eq!(state.ghost_to_anchor.get(&(0, a1("B2"))), Some(&a1("A1")));

        let mut anchors = BTreeMap::new();
        anchors.insert((0, a1("A1")), Some(a1("B2")));
        anchors.insert((1, a1("C3")), None);
        remap_array_anchors_for_move(&mut anchors, 0, 0);
        assert_eq!(anchors.len(), 2);
        remap_array_anchors_for_move(&mut anchors, 0, 2);
        assert!(anchors.contains_key(&(2, a1("A1"))));
        assert!(anchors.contains_key(&(0, a1("C3"))));
        remap_array_anchors_for_move(&mut anchors, 2, 0);
        assert!(anchors.contains_key(&(0, a1("A1"))));
        assert!(anchors.contains_key(&(1, a1("C3"))));

        let removed = state.clear_anchor(0, a1("A1"));
        assert_eq!(removed, vec![a1("B1"), a1("A2"), a1("B2")]);
        assert!(state.ranges.is_empty());
        assert!(state.ghost_to_anchor.is_empty());
        assert!(state.ghost_values.is_empty());
    }

    #[test]
    fn blocker_kind_labels_and_diagnostic_target_contains() {
        assert_eq!(SpillBlockerKind::Occupied.as_str(), "occupied");
        assert_eq!(SpillBlockerKind::Boundary.as_str(), "boundary");
        assert_eq!(SpillBlockerKind::Merged.as_str(), "merged");
        assert_eq!(SpillBlockerKind::Overlap.as_str(), "overlap");
        let diag = SpillDiagnostic {
            anchor: CellLocation {
                sheet_index: 0,
                address: a1("B2"),
            },
            kind: SpillBlockerKind::Boundary,
            target_rows: CellAddr::MAX_ROW,
            target_cols: 2,
            blockers: vec![a1("B2")],
            message: "overflow".to_owned(),
        };
        assert!(diag.target_contains(a1("C2")));
        assert!(!diag.target_contains(a1("A2")));
    }
}
