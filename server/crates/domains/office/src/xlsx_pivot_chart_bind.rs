//! Check one C07 chart against the live source and its refreshed C06 pivot.
//! The caller supplies complete snapshots before visibility filtering. This
//! verifier neither recalculates the pivot nor publishes a chart.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{
    charts::{MAX_LABEL_BYTES, MAX_POINTS, MAX_SERIES},
    pivot::{MAX_FIELDS, MAX_RECORDS},
    pivot_aggregator::MAX_CELLS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub workbook_id: u64,
    pub pivot_cache_id: u64,
    pub schema_epoch: u64,
    /// Changes on data refresh even when the schema stays the same.
    pub revision: u64,
}

/// Keep the original header as well as its stable ID to detect renames
/// and replacement columns that reuse an old name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a> {
    pub id: u64,
    pub name: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct SourceRange<'a> {
    pub binding: Binding,
    /// Body rows before filtering, excluding headers and totals.
    pub rows: usize,
    pub fields: &'a [Field<'a>],
}

#[derive(Clone, Copy, Debug)]
pub struct Series<'a> {
    pub field: Field<'a>,
    /// One numeric value per projected leaf row, in display order.
    pub values: &'a [f64],
}

#[derive(Clone, Copy, Debug)]
pub struct PivotTable<'a> {
    pub binding: Binding,
    pub cache_rows: usize,
    /// Source fields used by the pivot, including axes and filters.
    pub fields: &'a [Field<'a>],
    /// Expected chart projection in column-path and measure order.
    pub series: &'a [Series<'a>],
}

#[derive(Clone, Copy, Debug)]
pub struct LinkedChart<'a> {
    pub binding: Binding,
    pub series: &'a [Series<'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingError {
    WorkbookMismatch,
    CacheMismatch,
    SchemaEpochMismatch,
    RevisionMismatch,
    RowLimit,
    CacheRowMismatch,
    InvalidFields,
    SourceCellLimit,
    OrphanedField,
    SeriesLimit,
    PointLimit,
    SeriesShapeMismatch,
    NonFiniteValue,
    StaleValues,
}

impl Binding {
    fn check(self, other: Self) -> Result<(), BindingError> {
        if self.workbook_id != other.workbook_id {
            return Err(BindingError::WorkbookMismatch);
        }
        if self.pivot_cache_id != other.pivot_cache_id {
            return Err(BindingError::CacheMismatch);
        }
        if self.schema_epoch != other.schema_epoch {
            return Err(BindingError::SchemaEpochMismatch);
        }
        if self.revision != other.revision {
            return Err(BindingError::RevisionMismatch);
        }
        Ok(())
    }
}

fn check_fields(fields: &[Field<'_>]) -> Result<(), BindingError> {
    if !(1..=MAX_FIELDS).contains(&fields.len()) {
        return Err(BindingError::InvalidFields);
    }
    for (index, field) in fields.iter().enumerate() {
        if field.name.len() > MAX_LABEL_BYTES
            || field.name.trim().is_empty()
            || fields[..index]
                .iter()
                .any(|prior| prior.id == field.id || prior.name == field.name)
        {
            return Err(BindingError::InvalidFields);
        }
    }
    Ok(())
}

/// Verify a full numeric PivotChart projection. A filtered pivot may have
/// no series. Its source and field bindings must still be current.
pub fn verify_refresh(
    source: &SourceRange<'_>,
    pivot: &PivotTable<'_>,
    chart: &LinkedChart<'_>,
) -> Result<(), BindingError> {
    source.binding.check(pivot.binding)?;
    source.binding.check(chart.binding)?;
    if source.rows > MAX_RECORDS || pivot.cache_rows > MAX_RECORDS {
        return Err(BindingError::RowLimit);
    }
    if source.rows != pivot.cache_rows {
        return Err(BindingError::CacheRowMismatch);
    }
    check_fields(source.fields)?;
    check_fields(pivot.fields)?;
    if source
        .rows
        .checked_mul(source.fields.len())
        .is_none_or(|n| n > MAX_CELLS)
    {
        return Err(BindingError::SourceCellLimit);
    }
    if pivot
        .fields
        .iter()
        .any(|field| !source.fields.contains(field))
    {
        return Err(BindingError::OrphanedField);
    }

    if pivot.series.len() > MAX_SERIES || chart.series.len() > MAX_SERIES {
        return Err(BindingError::SeriesLimit);
    }
    if pivot.series.len() != chart.series.len() {
        return Err(BindingError::SeriesShapeMismatch);
    }
    // Aggregation changes the row count. Charge the full rectangular
    // projection before inspecting any values, including repeated measures.
    let rows = pivot.series.first().map_or(0, |s| s.values.len());
    if rows
        .checked_mul(pivot.series.len())
        .is_none_or(|n| n > MAX_POINTS)
    {
        return Err(BindingError::PointLimit);
    }
    for (expected, actual) in pivot.series.iter().zip(chart.series) {
        if !pivot.fields.contains(&expected.field) || expected.field != actual.field {
            return Err(BindingError::OrphanedField);
        }
        if expected.values.len() != rows || actual.values.len() != rows {
            return Err(BindingError::SeriesShapeMismatch);
        }
        for (value, cached) in expected.values.iter().zip(actual.values) {
            if !value.is_finite() || !cached.is_finite() {
                return Err(BindingError::NonFiniteValue);
            }
            if value != cached {
                return Err(BindingError::StaleValues);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        workbook_id: 7,
        pivot_cache_id: 3,
        schema_epoch: 4,
        revision: 10,
    };
    const REGION: Field<'static> = Field {
        id: 1,
        name: "Region",
    };
    const SALES: Field<'static> = Field {
        id: 2,
        name: "Sales",
    };
    const SOURCE: SourceRange<'static> = SourceRange {
        binding: BINDING,
        rows: 5,
        fields: &[REGION, SALES],
    };
    const TOTALS: Series<'static> = Series {
        field: SALES,
        values: &[34.0, 18.5],
    };
    const PIVOT: PivotTable<'static> = PivotTable {
        binding: BINDING,
        cache_rows: SOURCE.rows,
        fields: SOURCE.fields,
        series: &[TOTALS],
    };
    const CHART: LinkedChart<'static> = LinkedChart {
        binding: BINDING,
        series: &[Series {
            field: SALES,
            values: &[34.0, 18.5],
        }],
    };

    #[test]
    fn synchronized_refresh_accepts_aggregated_rows_and_empty_selections() {
        assert_eq!(verify_refresh(&SOURCE, &PIVOT, &CHART), Ok(()));
        let pivot = PivotTable {
            series: &[],
            ..PIVOT
        };
        let chart = LinkedChart {
            series: &[],
            ..CHART
        };
        assert_eq!(verify_refresh(&SOURCE, &pivot, &chart), Ok(()));
    }

    #[test]
    fn each_link_requires_the_same_workbook_cache_schema_epoch_and_revision() {
        for (binding, error) in [
            (
                Binding {
                    workbook_id: 8,
                    ..BINDING
                },
                BindingError::WorkbookMismatch,
            ),
            (
                Binding {
                    pivot_cache_id: 9,
                    ..BINDING
                },
                BindingError::CacheMismatch,
            ),
            (
                Binding {
                    schema_epoch: 3,
                    ..BINDING
                },
                BindingError::SchemaEpochMismatch,
            ),
            (
                Binding {
                    revision: 9,
                    ..BINDING
                },
                BindingError::RevisionMismatch,
            ),
        ] {
            let pivot = PivotTable { binding, ..PIVOT };
            let chart = LinkedChart { binding, ..CHART };
            assert_eq!(verify_refresh(&SOURCE, &pivot, &CHART), Err(error));
            assert_eq!(verify_refresh(&SOURCE, &PIVOT, &chart), Err(error));
            assert_eq!(verify_refresh(&SOURCE, &pivot, &chart), Err(error));
        }
    }

    #[test]
    fn removed_source_or_pivot_field_orphans_the_chart() {
        let source = SourceRange {
            fields: &[REGION],
            ..SOURCE
        };
        let pivot = PivotTable {
            fields: &[REGION],
            ..PIVOT
        };
        let orphan = Err(BindingError::OrphanedField);
        assert_eq!(verify_refresh(&source, &PIVOT, &CHART), orphan);
        assert_eq!(verify_refresh(&SOURCE, &pivot, &CHART), orphan);
    }

    #[test]
    fn ambiguous_source_fields_cannot_establish_a_binding() {
        for extra in [
            Field {
                id: REGION.id,
                name: "City",
            },
            Field { id: 3, ..SALES },
        ] {
            let fields = [REGION, SALES, extra];
            let source = SourceRange {
                fields: &fields,
                ..SOURCE
            };
            assert_eq!(
                verify_refresh(&source, &PIVOT, &CHART),
                Err(BindingError::InvalidFields)
            );
        }
    }

    #[test]
    fn chart_cannot_follow_a_rename_or_a_reused_header_implicitly() {
        for field in [
            Field {
                name: "Revenue",
                ..SALES
            },
            Field { id: 3, ..SALES },
        ] {
            let fields = [REGION, field];
            let source = SourceRange {
                fields: &fields,
                ..SOURCE
            };
            let series = [Series { field, ..TOTALS }];
            let pivot = PivotTable {
                fields: &fields,
                series: &series,
                ..PIVOT
            };
            assert_eq!(
                verify_refresh(&source, &pivot, &CHART),
                Err(BindingError::OrphanedField)
            );
            let chart = LinkedChart {
                series: &series,
                ..CHART
            };
            assert_eq!(verify_refresh(&source, &pivot, &chart), Ok(()));
        }
    }

    #[test]
    fn non_finite_values_on_either_side_are_rejected() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let values = [34.0, value];
            let series = [Series {
                values: &values,
                ..TOTALS
            }];
            let pivot = PivotTable {
                series: &series,
                ..PIVOT
            };
            let chart = LinkedChart {
                series: &series,
                ..CHART
            };
            let invalid = Err(BindingError::NonFiniteValue);
            assert_eq!(verify_refresh(&SOURCE, &PIVOT, &chart), invalid);
            assert_eq!(verify_refresh(&SOURCE, &pivot, &CHART), invalid);
        }
    }

    #[test]
    fn matching_revision_cannot_hide_stale_or_truncated_values() {
        let stale = LinkedChart {
            series: &[Series {
                values: &[34.0, 18.0],
                ..TOTALS
            }],
            ..CHART
        };
        let short = LinkedChart {
            series: &[Series {
                values: &[34.0],
                ..TOTALS
            }],
            ..CHART
        };
        assert_eq!(
            verify_refresh(&SOURCE, &PIVOT, &stale),
            Err(BindingError::StaleValues)
        );
        assert_eq!(
            verify_refresh(&SOURCE, &PIVOT, &short),
            Err(BindingError::SeriesShapeMismatch)
        );
    }

    #[test]
    fn source_and_cache_row_counts_are_bounded_and_must_match() {
        let source = SourceRange {
            rows: MAX_RECORDS,
            ..SOURCE
        };
        let pivot = PivotTable {
            cache_rows: MAX_RECORDS,
            ..PIVOT
        };
        assert_eq!(verify_refresh(&source, &pivot, &CHART), Ok(()));
        assert_eq!(
            verify_refresh(&source, &PIVOT, &CHART),
            Err(BindingError::CacheRowMismatch)
        );
        for rows in [MAX_RECORDS + 1, usize::MAX] {
            let source = SourceRange { rows, ..SOURCE };
            let pivot = PivotTable {
                cache_rows: rows,
                ..PIVOT
            };
            assert_eq!(
                verify_refresh(&source, &pivot, &CHART),
                Err(BindingError::RowLimit)
            );
        }
    }

    #[test]
    fn series_and_combined_point_limits_are_inclusive() {
        let rows = MAX_POINTS / MAX_SERIES;
        let source = SourceRange {
            rows: MAX_RECORDS,
            ..SOURCE
        };
        let values = vec![1.0; rows + 1];
        let series = [Series {
            values: &values[..rows],
            ..TOTALS
        }; MAX_SERIES + 1];
        let pivot = PivotTable {
            cache_rows: source.rows,
            series: &series[..MAX_SERIES],
            ..PIVOT
        };
        let chart = LinkedChart {
            series: pivot.series,
            ..CHART
        };
        assert_eq!(verify_refresh(&source, &pivot, &chart), Ok(()));
        let excess = LinkedChart {
            series: &series,
            ..CHART
        };
        assert_eq!(
            verify_refresh(&source, &pivot, &excess),
            Err(BindingError::SeriesLimit)
        );
        let excess_pivot = PivotTable {
            series: &series,
            ..pivot
        };
        assert_eq!(
            verify_refresh(&source, &excess_pivot, &chart),
            Err(BindingError::SeriesLimit)
        );
        let wide = [Series {
            values: &values,
            ..TOTALS
        }; MAX_SERIES];
        let pivot = PivotTable {
            series: &wide,
            ..pivot
        };
        let chart = LinkedChart {
            series: &wide,
            ..CHART
        };
        assert_eq!(
            verify_refresh(&source, &pivot, &chart),
            Err(BindingError::PointLimit)
        );
    }
}
