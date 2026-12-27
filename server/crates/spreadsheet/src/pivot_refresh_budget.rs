//! Allocation-free admission for one internal pivot refresh. Supply measurements
//! from a bounded preflight of the same workbook revision, never XLSX count
//! attributes or a previous snapshot. Abort on incomplete evidence or if any
//! bound changes during refresh. This check does not evaluate formulas, open
//! connections, reserve cells or publish a cache.

#![forbid(unsafe_code)]

use crate::pivot::{
    PivotDefinition, PivotSource, MAX_FIELDS, MAX_ITEMS, MAX_RECORDS, MAX_XML_BYTES,
};
use crate::pivot_aggregator::MAX_CELLS;
use crate::CellAddr;

const MAX_CALCULATED_FIELD_DEPTH: usize = 32;
const MAX_WORKBOOK_CELLS: usize = 2_000_000;

/// Evidence from the original package. An internal cache can request
/// refreshOnLoad. No such request authorizes an external connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionFlags {
    pub external_source: bool,
    /// Includes the presence of a connection ID, even if zero or unresolved.
    pub has_connection: bool,
    pub external_relationship: bool,
    pub external_refresh: bool,
}

/// All counts precede truncation. No defaults for missing security evidence.
#[derive(Clone, Copy)]
pub struct RefreshInput<'a> {
    pub connections: ConnectionFlags,
    /// False for unknown flags, partial reads, sampling or clipped projections.
    pub complete: bool,
    /// Full source body excluding headers and table totals, before filtering.
    pub source_rows: usize,
    /// Number of records accounted for by the preflight.
    pub cache_rows: usize,
    /// One count per source field, including the blank item when present.
    pub unique_items_per_field: &'a [usize],
    /// Expanded UTF-8 bytes, counting every occurrence of repeated strings.
    pub source_text_bytes: usize,
    pub display_text_bytes: usize,
    /// Distinct axis paths including subtotals and the empty grand-total
    /// path. An unused axis has exactly one path.
    pub row_keys: usize,
    pub column_keys: usize,
    /// Maximum validated depth across all calculated fields, including
    /// unused ones. Zero only when there are no calculated fields.
    pub calculated_field_depth: usize,
    /// Source and display cells held by the workbook's other reports.
    pub retained_cells: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefreshError {
    ExternalConnection,
    Incomplete,
    InvalidShape,
    SourceRows,
    SourceCells,
    UniqueItems,
    TextBytes,
    CalculatedFieldDepth,
    OutputCells,
    WorksheetBounds,
    WorkbookCells,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefreshBudget {
    pub source_cells: usize,
    pub unique_cache_items: usize,
    /// Full display rectangle, including empty intersections and labels.
    pub output_cells: usize,
}

/// Admit the complete refresh or return a blocking reason. The caller must
/// still apply the normal pivot schema, formula and destination checks.
pub fn admit_refresh(
    definition: &PivotDefinition,
    input: &RefreshInput<'_>,
) -> Result<RefreshBudget, RefreshError> {
    let flags = input.connections;
    if flags.external_source
        || flags.has_connection
        || flags.external_relationship
        || flags.external_refresh
    {
        return Err(RefreshError::ExternalConnection);
    }
    if !input.complete || input.cache_rows != input.source_rows {
        return Err(RefreshError::Incomplete);
    }
    if input.source_rows > MAX_RECORDS {
        return Err(RefreshError::SourceRows);
    }
    if input.source_text_bytes > MAX_XML_BYTES || input.display_text_bytes > MAX_XML_BYTES {
        return Err(RefreshError::TextBytes);
    }
    if input.calculated_field_depth > MAX_CALCULATED_FIELD_DEPTH
        || (input.calculated_field_depth == 0) != definition.calculated_fields.is_empty()
    {
        return Err(RefreshError::CalculatedFieldDepth);
    }

    let fields = input.unique_items_per_field.len();
    let total_fields = fields
        .checked_add(definition.calculated_fields.len())
        .and_then(|n| n.checked_add(definition.groups.len()));
    if fields == 0
        || total_fields.is_none_or(|n| n > MAX_FIELDS)
        || definition.calculated_fields.len() > 32
        || definition.calculated_items.len() > 32
    {
        return Err(RefreshError::InvalidShape);
    }
    match &definition.source {
        PivotSource::Deleted => return Err(RefreshError::InvalidShape),
        PivotSource::Range { start, end, .. } => {
            // The first row of an inclusive range contains the headers.
            let rows = end.row().checked_sub(start.row());
            let columns = end
                .column()
                .checked_sub(start.column())
                .and_then(|n| n.checked_add(1));
            if rows.and_then(|n| usize::try_from(n).ok()) != Some(input.source_rows)
                || columns.and_then(|n| usize::try_from(n).ok()) != Some(fields)
            {
                return Err(RefreshError::Incomplete);
            }
        }
        PivotSource::Table(_) => {}
    }
    let source_cells = input
        .source_rows
        .checked_mul(fields)
        .filter(|&n| n <= MAX_CELLS)
        .ok_or(RefreshError::SourceCells)?;
    let mut unique_cache_items = 0usize;
    for &items in input.unique_items_per_field {
        if items > MAX_ITEMS || items > input.source_rows || (items == 0 && input.source_rows != 0)
        {
            return Err(RefreshError::UniqueItems);
        }
        unique_cache_items = unique_cache_items
            .checked_add(items)
            .ok_or(RefreshError::UniqueItems)?;
    }

    let output_cells = display_cells(definition, input)?;
    input
        .retained_cells
        .checked_add(source_cells)
        .and_then(|n| n.checked_add(output_cells))
        .filter(|&n| n <= MAX_WORKBOOK_CELLS)
        .ok_or(RefreshError::WorkbookCells)?;
    Ok(RefreshBudget {
        source_cells,
        unique_cache_items,
        output_cells,
    })
}

fn display_cells(def: &PivotDefinition, input: &RefreshInput<'_>) -> Result<usize, RefreshError> {
    let axes = def
        .rows
        .len()
        .checked_add(def.columns.len())
        .and_then(|n| n.checked_add(def.pages.len()));
    if axes.is_none_or(|n| n > 16)
        || !(1..=32).contains(&def.values.len())
        || input.row_keys == 0
        || input.column_keys == 0
        || (def.rows.is_empty() && input.row_keys != 1)
        || (def.columns.is_empty() && input.column_keys != 1)
    {
        return Err(RefreshError::InvalidShape);
    }
    // Match pivot::display::render even when the aggregation grid is sparse.
    let height = input
        .row_keys
        .checked_add(def.columns.len())
        .and_then(|n| n.checked_add(1))
        .ok_or(RefreshError::OutputCells)?;
    let width = input
        .column_keys
        .checked_mul(def.values.len())
        .and_then(|n| n.checked_add(def.rows.len().max(1)))
        .ok_or(RefreshError::OutputCells)?;
    let cells = height
        .checked_mul(width)
        .filter(|&n| n <= MAX_CELLS)
        .ok_or(RefreshError::OutputCells)?;
    if !fits(def.anchor.row(), height, CellAddr::MAX_ROW)
        || !fits(def.anchor.column(), width, CellAddr::MAX_COLUMN)
    {
        return Err(RefreshError::WorksheetBounds);
    }
    Ok(cells)
}

fn fits(start: u32, length: usize, limit: u32) -> bool {
    u32::try_from(length)
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|offset| start.checked_add(offset))
        .is_some_and(|end| end <= limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TotalsRowFunction::Sum;

    fn fixture() -> (PivotDefinition, RefreshInput<'static>) {
        let mut def = PivotDefinition::new(
            "Sales",
            PivotSource::Table("Orders".into()),
            "Report",
            CellAddr::new(1, 1).unwrap(),
        );
        def.rows.push("Region".into());
        def.columns.push("Year".into());
        def.values.push(("Amount".into(), Sum));
        let input = RefreshInput {
            connections: ConnectionFlags {
                external_source: false,
                has_connection: false,
                external_relationship: false,
                external_refresh: false,
            },
            complete: true,
            source_rows: 10,
            cache_rows: 10,
            unique_items_per_field: &[3, 2, 10],
            source_text_bytes: 40,
            display_text_bytes: 80,
            row_keys: 4,
            column_keys: 3,
            calculated_field_depth: 0,
            retained_cells: 0,
        };
        (def, input)
    }

    #[test]
    fn charges_sparse_intersections_labels_and_every_measure() {
        let (mut def, input) = fixture();
        def.values
            .push(("Amount".into(), crate::TotalsRowFunction::Count));
        assert_eq!(
            admit_refresh(&def, &input),
            Ok(RefreshBudget {
                source_cells: 30,
                unique_cache_items: 15,
                output_cells: 6 * 7,
            })
        );
    }

    #[test]
    fn each_external_indicator_blocks_on_its_own() {
        let (def, input) = fixture();
        let local = input.connections;
        for connections in [
            ConnectionFlags {
                external_source: true,
                ..local
            },
            ConnectionFlags {
                has_connection: true,
                ..local
            },
            ConnectionFlags {
                external_relationship: true,
                ..local
            },
            ConnectionFlags {
                external_refresh: true,
                ..local
            },
        ] {
            assert_eq!(
                admit_refresh(
                    &def,
                    &RefreshInput {
                        connections,
                        ..input
                    }
                ),
                Err(RefreshError::ExternalConnection)
            );
        }
    }

    #[test]
    fn rejects_partial_scans_and_checks_range_against_live_dimensions() {
        let (mut def, input) = fixture();
        def.source = PivotSource::Range {
            sheet: "Orders".into(),
            start: CellAddr::new(2, 2).unwrap(),
            end: CellAddr::new(12, 4).unwrap(),
        };
        assert!(admit_refresh(&def, &input).is_ok());
        for partial in [
            RefreshInput {
                complete: false,
                ..input
            },
            RefreshInput {
                cache_rows: 9,
                ..input
            },
            RefreshInput {
                source_rows: 9,
                cache_rows: 9,
                ..input
            },
            RefreshInput {
                unique_items_per_field: &[3, 2],
                ..input
            },
        ] {
            assert_eq!(admit_refresh(&def, &partial), Err(RefreshError::Incomplete));
        }
    }

    #[test]
    fn source_caps_apply_before_filters_and_per_dictionary() {
        let (def, mut input) = fixture();
        input.source_rows = MAX_RECORDS;
        input.cache_rows = MAX_RECORDS;
        input.unique_items_per_field = &[MAX_ITEMS; 5];
        let budget = admit_refresh(&def, &input).unwrap();
        assert_eq!(budget.source_cells, MAX_CELLS);
        assert_eq!(budget.unique_cache_items, MAX_ITEMS * 5);
        input.unique_items_per_field = &[1; 6];
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::SourceCells));
        input.unique_items_per_field = &[1, MAX_ITEMS + 1, 1];
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::UniqueItems));
        input.unique_items_per_field = &[1; 3];
        input.source_rows = MAX_RECORDS + 1;
        input.cache_rows = input.source_rows;
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::SourceRows));
    }

    #[test]
    fn refuses_missing_or_impossible_item_counts() {
        let (def, mut input) = fixture();
        for counts in &[[3, 2, 0], [3, 2, 11], [usize::MAX, 2, 10]] {
            input.unique_items_per_field = counts;
            assert_eq!(admit_refresh(&def, &input), Err(RefreshError::UniqueItems));
        }
        input.unique_items_per_field = &[1; MAX_FIELDS + 1];
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::InvalidShape));
    }

    #[test]
    fn includes_unused_calculations_in_depth_budget() {
        let (mut def, mut input) = fixture();
        def.calculated_fields
            .insert("Fee".into(), "Amount*2".into());
        for depth in [0, MAX_CALCULATED_FIELD_DEPTH + 1] {
            input.calculated_field_depth = depth;
            assert_eq!(
                admit_refresh(&def, &input),
                Err(RefreshError::CalculatedFieldDepth)
            );
        }
        input.calculated_field_depth = MAX_CALCULATED_FIELD_DEPTH;
        assert!(admit_refresh(&def, &input).is_ok());
    }

    #[test]
    fn dense_budget_and_workbook_budget_are_inclusive() {
        let (def, mut input) = fixture();
        input.source_rows = 1000;
        input.cache_rows = 1000;
        input.unique_items_per_field = &[998, 499, 1];
        input.row_keys = 998;
        input.column_keys = 499;
        input.retained_cells = MAX_WORKBOOK_CELLS - MAX_CELLS - 3000;
        assert_eq!(admit_refresh(&def, &input).unwrap().output_cells, MAX_CELLS);
        input.retained_cells += 1;
        assert_eq!(
            admit_refresh(&def, &input),
            Err(RefreshError::WorkbookCells)
        );
        input.retained_cells = usize::MAX;
        assert_eq!(
            admit_refresh(&def, &input),
            Err(RefreshError::WorkbookCells)
        );
        input.retained_cells = 0;
        input.row_keys += 1;
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::OutputCells));
    }

    #[test]
    fn rejects_overflow_in_headers_measure_expansion_and_area() {
        let (mut def, mut input) = fixture();
        def.values.push(("Amount".into(), Sum));
        for (rows, columns) in [(usize::MAX, 1), (1, usize::MAX), (usize::MAX / 2, 2)] {
            input.row_keys = rows;
            input.column_keys = columns;
            assert_eq!(admit_refresh(&def, &input), Err(RefreshError::OutputCells));
        }
    }

    #[test]
    fn refuses_clipped_or_empty_output() {
        let (mut def, mut input) = fixture();
        def.anchor = CellAddr::new(CellAddr::MAX_ROW - 5, CellAddr::MAX_COLUMN - 3).unwrap();
        assert!(admit_refresh(&def, &input).is_ok());
        input.column_keys += 1;
        assert_eq!(
            admit_refresh(&def, &input),
            Err(RefreshError::WorksheetBounds)
        );
        input.row_keys = 0;
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::InvalidShape));
    }

    #[test]
    fn repeated_text_is_bounded_independently_of_cell_counts() {
        let (def, mut input) = fixture();
        input.source_text_bytes = MAX_XML_BYTES;
        input.display_text_bytes = MAX_XML_BYTES;
        assert!(admit_refresh(&def, &input).is_ok());
        input.source_text_bytes += 1;
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::TextBytes));
        input.source_text_bytes = 0;
        input.display_text_bytes += 1;
        assert_eq!(admit_refresh(&def, &input), Err(RefreshError::TextBytes));
    }
}
