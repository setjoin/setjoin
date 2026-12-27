//! Editable chart semantics for the D03 object model slice.
//!
//! Charts keep editable categories, title and named series. Series values are
//! always length-aligned with the category list and must be finite; a refused
//! mutation leaves the chart unchanged.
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
    pub values: Vec<f64>,
    /// Optional source reference (for example, a worksheet range) preserved
    /// verbatim as editable text.
    pub source_ref: Option<String>,
}

impl ChartSeries {
    /// A series with the given name and editable values.
    pub fn new(name: impl Into<String>, values: Vec<f64>) -> Self {
        Self {
            name: name.into(),
            values,
            source_ref: None,
        }
    }

    /// Attach an optional source reference.
    pub fn with_source_ref(mut self, source_ref: impl Into<String>) -> Self {
        self.source_ref = Some(source_ref.into());
        self
    }
}

/// Why a chart operation or validation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChartError {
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

/// Editable chart object with category/series length validation.
#[derive(Debug, Clone, PartialEq)]
pub struct EditableChart {
    pub meta: ObjectMeta,
    pub bounds: Bounds,
    pub kind: ChartKind,
    pub title: String,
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
        if series.values.len() != self.categories.len() {
            return Err(ChartError::SeriesLengthMismatch {
                series: series_index,
                expected: self.categories.len(),
                actual: series.values.len(),
            });
        }
        for (value_index, value) in series.values.iter().enumerate() {
            if !value.is_finite() {
                return Err(ChartError::InvalidValue {
                    series: series_index,
                    value_index,
                });
            }
        }
        Ok(())
    }

    /// Replace the category list. Refused if any existing series would become
    /// length-mismatched.
    pub fn set_categories(&mut self, categories: Vec<String>) -> Result<(), ChartError> {
        for (series_index, series) in self.series.iter().enumerate() {
            if series.values.len() != categories.len() {
                return Err(ChartError::SeriesLengthMismatch {
                    series: series_index,
                    expected: categories.len(),
                    actual: series.values.len(),
                });
            }
        }
        self.categories = categories;
        Ok(())
    }

    /// Add a series, returning its new index. Values must match the category
    /// count and be finite.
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

    /// Validate every series against the current categories and finiteness.
    pub fn validate(&self) -> Result<(), ChartError> {
        for (series_index, series) in self.series.iter().enumerate() {
            self.check_series(series_index, series)?;
        }
        Ok(())
    }
}
