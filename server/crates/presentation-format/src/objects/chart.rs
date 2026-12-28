//! Editable chart semantics for the D03 object model slice.
//!
//! Scatter series pair each Y value with their own numeric X coordinate.
//! Other series align with the shared categories. All coordinates must be
//! finite, and a refused mutation leaves the chart unchanged.
use std::fmt;

use super::{Bounds, ObjectMeta};

/// Chart family preserved by the editable slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChartKind {
    Bar,
    Column,
    Line,
    Pie,
    Area,
    Scatter,
    Doughnut,
}

/// One editable chart series.
#[derive(Debug, Clone, PartialEq)]
pub struct ChartSeries {
    pub name: String,
    /// Numeric X coordinates, required only for scatter series.
    pub x_values: Option<Vec<f64>>,
    /// Y coordinates for scatter series, or one value per category.
    pub values: Vec<f64>,
    /// Optional source reference (for example, a worksheet range) preserved
    /// verbatim as editable text.
    pub source_ref: Option<String>,
}

impl ChartSeries {
    /// A series with one value per category.
    pub fn new(name: impl Into<String>, values: Vec<f64>) -> Self {
        Self {
            name: name.into(),
            x_values: None,
            values,
            source_ref: None,
        }
    }

    /// A scatter series with X and Y coordinates paired by index.
    /// The chart checks both vectors when adding or replacing the series.
    pub fn scatter(name: impl Into<String>, x_values: Vec<f64>, y_values: Vec<f64>) -> Self {
        Self {
            x_values: Some(x_values),
            ..Self::new(name, y_values)
        }
    }

    /// Attach an optional source reference.
    pub fn with_source_ref(mut self, source_ref: impl Into<String>) -> Self {
        self.source_ref = Some(source_ref.into());
        self
    }

    fn check_length(
        &self,
        series: usize,
        kind: &ChartKind,
        category_count: usize,
    ) -> Result<(), ChartError> {
        let expected = match (kind, &self.x_values) {
            (ChartKind::Scatter, Some(xs)) => xs.len(),
            (ChartKind::Scatter, None) => return Err(ChartError::MissingXValues { series }),
            (_, Some(_)) => return Err(ChartError::UnexpectedXValues { series }),
            (_, None) => category_count,
        };
        if self.values.len() != expected {
            return Err(ChartError::SeriesLengthMismatch {
                series,
                expected,
                actual: self.values.len(),
            });
        }
        Ok(())
    }
}

/// Why a chart operation or validation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChartError {
    MissingXValues {
        series: usize,
    },
    UnexpectedXValues {
        series: usize,
    },
    SeriesLengthMismatch {
        series: usize,
        expected: usize,
        actual: usize,
    },
    InvalidValue {
        series: usize,
        value_index: usize,
    },
    SeriesIndexOutOfRange {
        index: usize,
        count: usize,
    },
}

impl fmt::Display for ChartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingXValues { series } => {
                write!(formatter, "scatter series {series} needs numeric X values")
            }
            Self::UnexpectedXValues { series } => {
                write!(formatter, "category series {series} cannot have X values")
            }
            Self::SeriesLengthMismatch {
                series,
                expected,
                actual,
            } => write!(
                formatter,
                "chart series {series} needs {expected} value(s), found {actual}"
            ),
            Self::InvalidValue {
                series,
                value_index,
            } => write!(
                formatter,
                "chart series {series} value {value_index} is not a finite number"
            ),
            Self::SeriesIndexOutOfRange { index, count } => {
                write!(
                    formatter,
                    "chart series index {index} is out of range (count {count})"
                )
            }
        }
    }
}

impl std::error::Error for ChartError {}

/// Editable chart object with chart-specific series validation.
#[derive(Debug, Clone, PartialEq)]
pub struct EditableChart {
    pub meta: ObjectMeta,
    pub bounds: Bounds,
    pub kind: ChartKind,
    pub title: String,
    /// Shared labels. Scatter series use their own X coordinates instead.
    pub categories: Vec<String>,
    pub series: Vec<ChartSeries>,
}

impl EditableChart {
    /// Create an empty chart with the given kind, title and categories.
    pub fn new(
        meta: ObjectMeta,
        bounds: Bounds,
        kind: ChartKind,
        title: impl Into<String>,
        categories: Vec<String>,
    ) -> Self {
        Self {
            meta,
            bounds,
            kind,
            title: title.into(),
            categories,
            series: Vec::new(),
        }
    }

    /// Replace the chart title.
    pub fn set_title(&mut self, title: impl Into<String>) {
        self.title = title.into();
    }

    fn check_series(&self, series_index: usize, series: &ChartSeries) -> Result<(), ChartError> {
        series.check_length(series_index, &self.kind, self.categories.len())?;
        for values in std::iter::once(&series.values).chain(&series.x_values) {
            if let Some(value_index) = values.iter().position(|value| !value.is_finite()) {
                return Err(ChartError::InvalidValue {
                    series: series_index,
                    value_index,
                });
            }
        }
        Ok(())
    }

    /// Replace the category list without constraining scatter point counts.
    pub fn set_categories(&mut self, categories: Vec<String>) -> Result<(), ChartError> {
        for (index, series) in self.series.iter().enumerate() {
            series.check_length(index, &self.kind, categories.len())?;
        }
        self.categories = categories;
        Ok(())
    }

    /// Add a validated series and return its new index.
    pub fn add_series(&mut self, series: ChartSeries) -> Result<usize, ChartError> {
        let index = self.series.len();
        self.check_series(index, &series)?;
        self.series.push(series);
        Ok(index)
    }

    /// Replace one series by index after validating its length and values.
    pub fn update_series(&mut self, index: usize, series: ChartSeries) -> Result<(), ChartError> {
        let count = self.series.len();
        if index >= count {
            return Err(ChartError::SeriesIndexOutOfRange { index, count });
        }
        self.check_series(index, &series)?;
        let slot = self
            .series
            .get_mut(index)
            .ok_or(ChartError::SeriesIndexOutOfRange { index, count })?;
        *slot = series;
        Ok(())
    }

    /// Rename one series without changing its values.
    pub fn rename_series(
        &mut self,
        index: usize,
        name: impl Into<String>,
    ) -> Result<(), ChartError> {
        let count = self.series.len();
        let slot = self
            .series
            .get_mut(index)
            .ok_or(ChartError::SeriesIndexOutOfRange { index, count })?;
        slot.name = name.into();
        Ok(())
    }

    /// Remove and return one series by index.
    pub fn remove_series(&mut self, index: usize) -> Result<ChartSeries, ChartError> {
        let count = self.series.len();
        if index >= count {
            return Err(ChartError::SeriesIndexOutOfRange { index, count });
        }
        Ok(self.series.remove(index))
    }

    /// Validate each series' coordinate lengths and finiteness.
    pub fn validate(&self) -> Result<(), ChartError> {
        for (series_index, series) in self.series.iter().enumerate() {
            self.check_series(series_index, series)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObjectId;

    fn chart(kind: ChartKind) -> EditableChart {
        EditableChart::new(
            ObjectMeta::new(ObjectId(2), "Plot"),
            Bounds::new(0, 0, 400, 300).expect("valid bounds"),
            kind,
            "Readings",
            vec!["First".into(), "Second".into()],
        )
    }

    #[test]
    fn scatter_series_keep_independent_coordinates_across_edits() -> Result<(), ChartError> {
        let mut plot = chart(ChartKind::Scatter);
        plot.add_series(ChartSeries::scatter("A", vec![1.0, 5.0], vec![10.0, 20.0]))?;
        plot.add_series(ChartSeries::scatter(
            "B",
            vec![2.0, 7.0, 11.0],
            vec![30.0, 40.0, 50.0],
        ))?;
        plot.set_categories(Vec::new())?;
        plot.validate()?;
        assert_eq!(plot.series[0].x_values, Some(vec![1.0, 5.0]));
        assert_eq!(plot.series[0].values, [10.0, 20.0]);

        plot.update_series(0, ChartSeries::scatter("A", vec![-0.5], vec![15.0]))?;
        let b = plot.remove_series(1)?;
        assert_eq!(b.x_values, Some(vec![2.0, 7.0, 11.0]));
        assert_eq!(b.values, [30.0, 40.0, 50.0]);
        plot.validate()
    }

    #[test]
    fn invalid_scatter_edits_leave_the_chart_unchanged() -> Result<(), ChartError> {
        let mut plot = chart(ChartKind::Scatter);
        plot.add_series(ChartSeries::scatter("A", vec![1.0], vec![10.0]))?;
        let before = plot.clone();
        assert_eq!(
            plot.add_series(ChartSeries::new("B", vec![30.0, 40.0])),
            Err(ChartError::MissingXValues { series: 1 })
        );
        assert_eq!(
            plot.update_series(0, ChartSeries::scatter("A", vec![1.0], vec![10.0, 20.0])),
            Err(ChartError::SeriesLengthMismatch {
                series: 0,
                expected: 1,
                actual: 2,
            })
        );
        for (x, y) in [(f64::NAN, 20.0), (5.0, f64::INFINITY)] {
            assert_eq!(
                plot.update_series(0, ChartSeries::scatter("A", vec![1.0, x], vec![10.0, y])),
                Err(ChartError::InvalidValue {
                    series: 0,
                    value_index: 1,
                })
            );
        }
        assert_eq!(plot, before);

        plot.series[0].x_values = Some(vec![f64::NEG_INFINITY]);
        assert_eq!(
            plot.validate(),
            Err(ChartError::InvalidValue {
                series: 0,
                value_index: 0,
            })
        );
        Ok(())
    }

    #[test]
    fn category_charts_reject_explicit_x_coordinates() {
        let mut plot = chart(ChartKind::Line);
        let xy = ChartSeries::scatter("A", vec![1.0, 5.0], vec![10.0, 20.0]);
        assert_eq!(
            plot.add_series(xy),
            Err(ChartError::UnexpectedXValues { series: 0 })
        );
        assert!(plot.series.is_empty());
    }
}
