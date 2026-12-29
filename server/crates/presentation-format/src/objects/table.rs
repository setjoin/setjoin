//! Editable table semantics for the D03 object model slice.
//!
//! A table is a dense `rows × cols` grid. Every grid position carries a
//! [`TableCell`]; an unmerged cell is an origin with `row_span == 1` and
//! `col_span == 1`, a merged origin has spans greater than one, and every cell
//! inside a merged rectangle is marked `covered` with zero spans and no text.
//! [`EditableTable::validate`] proves non-overlap, in-bounds spans and full
//! coverage, so malformed grids fail closed instead of being rendered or
//! copied.
use std::fmt;

use super::{Bounds, ObjectMeta};

/// Maximum number of cells allocated for one editable table grid.
///
/// Dimensions whose product exceeds this cap are refused with
/// [`TableError::GridTooLarge`] before any grid allocation, so hostile inputs
/// such as `1 × usize::MAX` cannot reach `vec!` capacity-overflow.
pub const MAX_TABLE_CELLS: usize = 100_000;

/// One grid position of an [`EditableTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCell {
    /// Editable cell text. Covered cells must have empty text.
    pub text: String,
    /// Number of grid rows covered by this origin cell; `0` for covered cells.
    pub row_span: usize,
    /// Number of grid columns covered by this origin cell; `0` for covered cells.
    pub col_span: usize,
    /// True for a cell covered by another cell's merged rectangle.
    pub covered: bool,
}

impl TableCell {
    /// An unmerged, empty cell.
    pub fn origin() -> Self {
        Self {
            text: String::new(),
            row_span: 1,
            col_span: 1,
            covered: false,
        }
    }

    /// An unmerged cell carrying text.
    pub fn with_text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::origin()
        }
    }
}

/// Inclusive rectangular table range used by [`EditableTable::merge_cells`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableRange {
    pub start_row: usize,
    pub start_col: usize,
    pub end_row: usize,
    pub end_col: usize,
}

impl TableRange {
    /// Construct a normalized inclusive range; reversed bounds are rejected.
    pub fn new(
        start_row: usize,
        start_col: usize,
        end_row: usize,
        end_col: usize,
    ) -> Result<Self, TableError> {
        if end_row < start_row || end_col < start_col {
            return Err(TableError::InvalidRange);
        }
        Ok(Self {
            start_row,
            start_col,
            end_row,
            end_col,
        })
    }

    /// Number of rows in the inclusive range.
    pub fn rows(&self) -> Result<usize, TableError> {
        if self.end_row < self.start_row {
            return Err(TableError::InvalidRange);
        }
        self.end_row
            .checked_sub(self.start_row)
            .and_then(|span| span.checked_add(1))
            .ok_or(TableError::InvalidRange)
    }

    /// Number of columns in the inclusive range.
    pub fn cols(&self) -> Result<usize, TableError> {
        if self.end_col < self.start_col {
            return Err(TableError::InvalidRange);
        }
        self.end_col
            .checked_sub(self.start_col)
            .and_then(|span| span.checked_add(1))
            .ok_or(TableError::InvalidRange)
    }
}

/// Why a table operation or validation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableError {
    EmptyGrid,
    GridTooLarge,
    GridLengthMismatch {
        expected: usize,
        actual: usize,
    },
    CellOutOfBounds {
        row: usize,
        col: usize,
        rows: usize,
        cols: usize,
    },
    InvalidRange,
    OutOfBoundsRange {
        range: TableRange,
    },
    InvalidSpan {
        row: usize,
        col: usize,
    },
    SpanOutOfBounds {
        row: usize,
        col: usize,
    },
    Overlap {
        row: usize,
        col: usize,
    },
    UncoveredCell {
        row: usize,
        col: usize,
    },
    InvalidCoverage {
        row: usize,
        col: usize,
    },
    CoveredCellHasText {
        row: usize,
        col: usize,
    },
    CoveredCell {
        row: usize,
        col: usize,
    },
    OverlappingMerge {
        row: usize,
        col: usize,
    },
    NotMerged {
        row: usize,
        col: usize,
    },
}

impl fmt::Display for TableError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGrid => {
                formatter.write_str("table grid must have at least one row and column")
            }
            Self::GridTooLarge => write!(
                formatter,
                "table grid exceeds the limit of {MAX_TABLE_CELLS} cells or overflows"
            ),
            Self::GridLengthMismatch { expected, actual } => write!(
                formatter,
                "table grid needs {expected} cells, found {actual}"
            ),
            Self::CellOutOfBounds {
                row,
                col,
                rows,
                cols,
            } => write!(
                formatter,
                "cell ({row}, {col}) is outside the {rows}x{cols} table"
            ),
            Self::InvalidRange => formatter.write_str("table range is reversed or invalid"),
            Self::OutOfBoundsRange { range } => write!(
                formatter,
                "table range ({}, {})..=({}, {}) is out of bounds",
                range.start_row, range.start_col, range.end_row, range.end_col
            ),
            Self::InvalidSpan { row, col } => {
                write!(formatter, "cell ({row}, {col}) has an invalid span")
            }
            Self::SpanOutOfBounds { row, col } => write!(
                formatter,
                "cell ({row}, {col}) span extends outside the table"
            ),
            Self::Overlap { row, col } => {
                write!(formatter, "merged table range overlaps at ({row}, {col})")
            }
            Self::UncoveredCell { row, col } => {
                write!(formatter, "table cell ({row}, {col}) is not covered")
            }
            Self::InvalidCoverage { row, col } => {
                write!(
                    formatter,
                    "table cell ({row}, {col}) has inconsistent merge coverage"
                )
            }
            Self::CoveredCellHasText { row, col } => {
                write!(formatter, "covered table cell ({row}, {col}) carries text")
            }
            Self::CoveredCell { row, col } => write!(
                formatter,
                "table cell ({row}, {col}) is covered by another cell; edit the origin cell"
            ),
            Self::OverlappingMerge { row, col } => write!(
                formatter,
                "merge range includes already merged table cell ({row}, {col})"
            ),
            Self::NotMerged { row, col } => {
                write!(
                    formatter,
                    "table cell ({row}, {col}) is not part of a merged cell"
                )
            }
        }
    }
}

impl std::error::Error for TableError {}

/// Editable table object with strict merged-cell span integrity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditableTable {
    pub meta: ObjectMeta,
    pub bounds: Bounds,
    pub rows: usize,
    pub cols: usize,
    pub cells: Vec<TableCell>,
}

impl EditableTable {
    fn grid_len(rows: usize, cols: usize) -> Result<usize, TableError> {
        if rows == 0 || cols == 0 {
            return Err(TableError::EmptyGrid);
        }
        if rows > MAX_TABLE_CELLS || cols > MAX_TABLE_CELLS {
            return Err(TableError::GridTooLarge);
        }
        let count = rows.checked_mul(cols).ok_or(TableError::GridTooLarge)?;
        if count > MAX_TABLE_CELLS {
            return Err(TableError::GridTooLarge);
        }
        Ok(count)
    }

    /// Create an empty `rows × cols` table. Zero dimensions are refused.
    pub fn new(
        meta: ObjectMeta,
        bounds: Bounds,
        rows: usize,
        cols: usize,
    ) -> Result<Self, TableError> {
        let count = Self::grid_len(rows, cols)?;
        Ok(Self {
            meta,
            bounds,
            rows,
            cols,
            cells: vec![TableCell::origin(); count],
        })
    }

    fn expected_len(&self) -> Result<usize, TableError> {
        Self::grid_len(self.rows, self.cols)
    }

    fn index_of(&self, row: usize, col: usize) -> Result<usize, TableError> {
        if row >= self.rows || col >= self.cols {
            return Err(TableError::CellOutOfBounds {
                row,
                col,
                rows: self.rows,
                cols: self.cols,
            });
        }
        row.checked_mul(self.cols)
            .and_then(|base| base.checked_add(col))
            .ok_or(TableError::GridTooLarge)
    }

    /// Borrow one grid cell.
    pub fn cell(&self, row: usize, col: usize) -> Result<&TableCell, TableError> {
        let index = self.index_of(row, col)?;
        self.cells.get(index).ok_or(TableError::GridLengthMismatch {
            expected: self.expected_len()?,
            actual: self.cells.len(),
        })
    }

    /// Resolve the origin cell that displays `(row, col)`.
    pub fn owner_of(&self, row: usize, col: usize) -> Result<(usize, usize), TableError> {
        let index = self.index_of(row, col)?;
        let cell = self
            .cells
            .get(index)
            .ok_or(TableError::GridLengthMismatch {
                expected: self.expected_len()?,
                actual: self.cells.len(),
            })?;
        if !cell.covered {
            return Ok((row, col));
        }
        for candidate_row in 0..self.rows {
            for candidate_col in 0..self.cols {
                let candidate_index = self.index_of(candidate_row, candidate_col)?;
                let candidate =
                    self.cells
                        .get(candidate_index)
                        .ok_or(TableError::GridLengthMismatch {
                            expected: self.expected_len()?,
                            actual: self.cells.len(),
                        })?;
                if candidate.covered {
                    continue;
                }
                let end_row = candidate_row.checked_add(candidate.row_span).ok_or(
                    TableError::SpanOutOfBounds {
                        row: candidate_row,
                        col: candidate_col,
                    },
                )?;
                let end_col = candidate_col.checked_add(candidate.col_span).ok_or(
                    TableError::SpanOutOfBounds {
                        row: candidate_row,
                        col: candidate_col,
                    },
                )?;
                if candidate_row <= row && row < end_row && candidate_col <= col && col < end_col {
                    return Ok((candidate_row, candidate_col));
                }
            }
        }
        Err(TableError::InvalidCoverage { row, col })
    }

    /// Display text at `(row, col)`, resolving a covered cell to its origin.
    pub fn cell_text(&self, row: usize, col: usize) -> Result<&str, TableError> {
        let (origin_row, origin_col) = self.owner_of(row, col)?;
        let index = self.index_of(origin_row, origin_col)?;
        let cell = self
            .cells
            .get(index)
            .ok_or(TableError::GridLengthMismatch {
                expected: self.expected_len()?,
                actual: self.cells.len(),
            })?;
        Ok(cell.text.as_str())
    }

    /// Edit the text of an origin cell. Covered cells are refused explicitly.
    pub fn edit_cell_text(
        &mut self,
        row: usize,
        col: usize,
        text: impl Into<String>,
    ) -> Result<(), TableError> {
        let index = self.index_of(row, col)?;
        let covered = self
            .cells
            .get(index)
            .ok_or(TableError::GridLengthMismatch {
                expected: self.expected_len()?,
                actual: self.cells.len(),
            })?
            .covered;
        if covered {
            return Err(TableError::CoveredCell { row, col });
        }
        let text = text.into();
        let expected = self.expected_len()?;
        let actual = self.cells.len();
        let cell = self
            .cells
            .get_mut(index)
            .ok_or(TableError::GridLengthMismatch { expected, actual })?;
        cell.text = text;
        Ok(())
    }

    /// Validate non-overlap, in-bounds spans and full merge coverage.
    pub fn validate(&self) -> Result<(), TableError> {
        let expected = self.expected_len()?;
        if self.cells.len() != expected {
            return Err(TableError::GridLengthMismatch {
                expected,
                actual: self.cells.len(),
            });
        }
        let mut owners: Vec<Option<(usize, usize)>> = vec![None; expected];
        for row in 0..self.rows {
            for col in 0..self.cols {
                let index = self.index_of(row, col)?;
                let cell = self
                    .cells
                    .get(index)
                    .ok_or(TableError::GridLengthMismatch {
                        expected,
                        actual: self.cells.len(),
                    })?;
                if cell.covered {
                    if cell.row_span != 0 || cell.col_span != 0 {
                        return Err(TableError::InvalidSpan { row, col });
                    }
                    if !cell.text.is_empty() {
                        return Err(TableError::CoveredCellHasText { row, col });
                    }
                    continue;
                }
                if cell.row_span == 0 || cell.col_span == 0 {
                    return Err(TableError::InvalidSpan { row, col });
                }
                let end_row = row
                    .checked_add(cell.row_span)
                    .ok_or(TableError::SpanOutOfBounds { row, col })?;
                let end_col = col
                    .checked_add(cell.col_span)
                    .ok_or(TableError::SpanOutOfBounds { row, col })?;
                if end_row > self.rows || end_col > self.cols {
                    return Err(TableError::SpanOutOfBounds { row, col });
                }
                for target_row in row..end_row {
                    for target_col in col..end_col {
                        let target_index = self.index_of(target_row, target_col)?;
                        let slot =
                            owners
                                .get_mut(target_index)
                                .ok_or(TableError::GridLengthMismatch {
                                    expected,
                                    actual: self.cells.len(),
                                })?;
                        if slot.is_some() {
                            return Err(TableError::Overlap {
                                row: target_row,
                                col: target_col,
                            });
                        }
                        *slot = Some((row, col));
                    }
                }
            }
        }
        for row in 0..self.rows {
            for col in 0..self.cols {
                let index = self.index_of(row, col)?;
                let cell = self
                    .cells
                    .get(index)
                    .ok_or(TableError::GridLengthMismatch {
                        expected,
                        actual: self.cells.len(),
                    })?;
                let owner = owners.get(index).copied().flatten();
                match owner {
                    None if cell.covered => {
                        return Err(TableError::InvalidCoverage { row, col });
                    }
                    None => return Err(TableError::UncoveredCell { row, col }),
                    Some(origin) if cell.covered => {
                        if origin == (row, col) {
                            return Err(TableError::InvalidCoverage { row, col });
                        }
                        let origin_index = self.index_of(origin.0, origin.1)?;
                        let origin_cell =
                            self.cells
                                .get(origin_index)
                                .ok_or(TableError::GridLengthMismatch {
                                    expected,
                                    actual: self.cells.len(),
                                })?;
                        if origin_cell.covered {
                            return Err(TableError::InvalidCoverage { row, col });
                        }
                    }
                    Some(origin) if origin != (row, col) => {
                        return Err(TableError::InvalidCoverage { row, col });
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }

    /// Merge an inclusive rectangular range into its top-left origin cell.
    ///
    /// Every cell in the range must be an unmerged `1 × 1` origin. The origin
    /// joins non-empty cell texts in row-major order with a newline between
    /// cells. Overlapping or out-of-bounds ranges leave the table unchanged.
    pub fn merge_cells(&mut self, range: TableRange) -> Result<(), TableError> {
        let height = range.rows()?;
        let width = range.cols()?;
        if range.end_row >= self.rows || range.end_col >= self.cols {
            return Err(TableError::OutOfBoundsRange { range });
        }
        let mut merged_text = String::new();
        for row in range.start_row..=range.end_row {
            for col in range.start_col..=range.end_col {
                let cell = self.cell(row, col)?;
                if cell.covered || cell.row_span != 1 || cell.col_span != 1 {
                    return Err(TableError::OverlappingMerge { row, col });
                }
                if height == 1 && width == 1 {
                    return Ok(());
                }
                if !cell.text.is_empty() {
                    if !merged_text.is_empty() {
                        merged_text.push('\n');
                    }
                    merged_text.push_str(&cell.text);
                }
            }
        }
        let mut candidate = self.clone();
        for row in range.start_row..=range.end_row {
            for col in range.start_col..=range.end_col {
                let index = candidate.index_of(row, col)?;
                let expected = candidate.expected_len()?;
                let actual = candidate.cells.len();
                let cell = candidate
                    .cells
                    .get_mut(index)
                    .ok_or(TableError::GridLengthMismatch { expected, actual })?;
                if row == range.start_row && col == range.start_col {
                    cell.text = std::mem::take(&mut merged_text);
                    cell.row_span = height;
                    cell.col_span = width;
                    cell.covered = false;
                } else {
                    cell.text = String::new();
                    cell.row_span = 0;
                    cell.col_span = 0;
                    cell.covered = true;
                }
            }
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Split the merged cell containing `(row, col)` back into `1 × 1` cells.
    /// Validate ownership first. The origin keeps its text and every covered
    /// cell must already be empty before it can become an independent cell.
    pub fn split_cell(&mut self, row: usize, col: usize) -> Result<(), TableError> {
        self.validate()?;
        let (origin_row, origin_col) = self.owner_of(row, col)?;
        let origin_index = self.index_of(origin_row, origin_col)?;
        let origin = self
            .cells
            .get(origin_index)
            .ok_or(TableError::GridLengthMismatch {
                expected: self.expected_len()?,
                actual: self.cells.len(),
            })?;
        if origin.covered || (origin.row_span == 1 && origin.col_span == 1) {
            return Err(TableError::NotMerged { row, col });
        }
        let end_row =
            origin_row
                .checked_add(origin.row_span)
                .ok_or(TableError::SpanOutOfBounds {
                    row: origin_row,
                    col: origin_col,
                })?;
        let end_col =
            origin_col
                .checked_add(origin.col_span)
                .ok_or(TableError::SpanOutOfBounds {
                    row: origin_row,
                    col: origin_col,
                })?;
        let mut candidate = self.clone();
        for target_row in origin_row..end_row {
            for target_col in origin_col..end_col {
                let index = candidate.index_of(target_row, target_col)?;
                let expected = candidate.expected_len()?;
                let actual = candidate.cells.len();
                let cell = candidate
                    .cells
                    .get_mut(index)
                    .ok_or(TableError::GridLengthMismatch { expected, actual })?;
                cell.row_span = 1;
                cell.col_span = 1;
                cell.covered = false;
            }
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObjectId;

    fn table(rows: usize, cols: usize) -> EditableTable {
        let meta = ObjectMeta::new(ObjectId(2), "Table");
        let bounds = Bounds::new(0, 0, 300, 150).expect("valid bounds");
        EditableTable::new(meta, bounds, rows, cols).expect("valid table")
    }

    #[test]
    fn singleton_merge_requires_an_unmerged_origin() -> Result<(), TableError> {
        let mut table = table(1, 2);
        table.edit_cell_text(0, 0, "A")?;
        let original = table.clone();
        table.merge_cells(TableRange::new(0, 0, 0, 0)?)?;
        assert_eq!(table, original);

        table.merge_cells(TableRange::new(0, 0, 0, 1)?)?;
        let merged = table.clone();
        for col in 0..=1 {
            assert_eq!(
                table.merge_cells(TableRange::new(0, col, 0, col)?),
                Err(TableError::OverlappingMerge { row: 0, col })
            );
            assert_eq!(table, merged);
        }
        table.validate()
    }

    #[test]
    fn merge_and_split_keep_both_paragraphs_at_the_origin() -> Result<(), TableError> {
        let mut table = table(1, 2);
        table.edit_cell_text(0, 0, "A")?;
        table.edit_cell_text(0, 1, "B")?;

        table.merge_cells(TableRange::new(0, 0, 0, 1)?)?;
        assert_eq!(table.cell_text(0, 0)?, "A\nB");
        assert_eq!(table.cell_text(0, 1)?, "A\nB");
        assert!(table.cell(0, 1)?.text.is_empty());

        table.split_cell(0, 1)?;
        assert_eq!(table.cell_text(0, 0)?, "A\nB");
        assert_eq!(table.cell_text(0, 1)?, "");
        table.validate()
    }

    #[test]
    fn merge_skips_empty_cells_and_preserves_text_in_row_major_order() -> Result<(), TableError> {
        let mut table = table(2, 4);
        table.edit_cell_text(0, 0, "Outside")?;
        table.edit_cell_text(0, 2, "A\nB")?;
        table.edit_cell_text(0, 3, " C ")?;
        table.edit_cell_text(1, 1, "D")?;
        table.edit_cell_text(1, 3, "E")?;

        table.merge_cells(TableRange::new(0, 1, 1, 3)?)?;
        assert_eq!(table.cell_text(0, 1)?, "A\nB\n C \nD\nE");
        assert_eq!(table.cell_text(0, 0)?, "Outside");
        table.validate()
    }
}
