//! Bounded, read-only relational reports over explicit, typed input rows.
//! Validate the entire definition before examining results. Revalidate after
//! changing the inputs. Nothing here writes worksheet cells or pivot caches.

mod admission;
mod evaluate;
mod relationships;

use std::collections::{BTreeMap, BTreeSet};

pub use crate::pivot::Item;
use crate::CellValue;
pub use admission::{open_xlsx, parse_dax, Feature, Refusal};
pub use evaluate::{Report, Values};
use relationships::{Link, Step};

pub const MAX_TABLES: usize = 32;
pub const MAX_COLUMNS: usize = 128;
pub const MAX_ROWS: usize = 100_000;
pub const MAX_CELLS: usize = 500_000;
pub const MAX_RELATIONSHIPS: usize = 64;
pub const MAX_MEASURES: usize = 256;
pub const MAX_DEPTH: usize = 32;
pub const MAX_FILTERS: usize = 32;
pub const MAX_GROUPS: usize = 4096;
pub const MAX_WORK: usize = 8_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Number,
    Text,
    Boolean,
    Date,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    pub primary_key: Option<String>,
    pub rows: Vec<Vec<Item>>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    pub table: String,
    pub column: String,
}

impl Field {
    pub fn new(table: &str, column: &str) -> Self {
        Self {
            table: table.into(),
            column: column.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cardinality {
    OneToMany,
    ManyToOne,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From the primary key to the foreign key, regardless of declaration order.
    Single,
    Both,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relationship {
    pub from: Field,
    pub to: Field,
    pub cardinality: Cardinality,
    pub active: bool,
    pub direction: Direction,
}

/// Equality predicates intersect. CALCULATE replaces predicates by exact field.
pub type Context = BTreeMap<Field, Item>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aggregate {
    Sum,
    Average,
    Count,
    CountA,
    DistinctCount,
    Min,
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Add,
    Subtract,
    Multiply,
    Divide,
}

/// One node per named measure. References allow sharing without recursive
/// input structures. RELATED projects one value per visible many-side row.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Constant(f64),
    Aggregate(Aggregate, Field),
    Related {
        from: String,
        field: Field,
        aggregate: Aggregate,
    },
    Arithmetic(Operation, String, String),
    Calculate {
        measure: String,
        overrides: Context,
    },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Definition {
    pub tables: Vec<Table>,
    pub relationships: Vec<Relationship>,
    pub measures: BTreeMap<String, Expr>,
}

/// Row and relationship indices refer to the original definition, zero-based.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    EmptyTable(String),
    NoActiveRelationships,
    NoMatches {
        relationship: usize,
    },
    Unmatched {
        relationship: usize,
        row: usize,
        key: Item,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelError {
    Limit(&'static str),
    InvalidName,
    NoColumns(String),
    DuplicateName(String),
    UnknownTable(String),
    UnknownField(Field),
    UnknownMeasure(String),
    InvalidRow { table: String, row: usize },
    TypeMismatch(Field),
    MissingPrimaryKey(Field),
    BlankPrimaryKey { field: Field, row: usize },
    DuplicatePrimaryKey { field: Field, key: Item },
    RelationshipCycle(String),
    AmbiguousPath { from: String, to: String },
    NoRelatedPath { from: String, to: String },
    MeasureCycle(String),
    NonFinite,
}

type Result<T> = std::result::Result<T, ModelError>;

struct Work(usize);

impl Work {
    fn spend(&mut self, units: usize) -> Result<()> {
        self.0 = self.0.checked_sub(units).ok_or(ModelError::Limit("work"))?;
        Ok(())
    }
}

fn bound(size: usize, max: usize, what: &'static str) -> Result<()> {
    if size > max {
        return Err(ModelError::Limit(what));
    }
    Ok(())
}

fn name(value: &str) -> Result<()> {
    if value.len() > 128 || value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(ModelError::InvalidName);
    }
    Ok(())
}

fn check_type(item: &Item, kind: Kind, field: &Field) -> Result<()> {
    match (item.value(), kind) {
        (CellValue::Empty, _)
        | (CellValue::Number(_), Kind::Number)
        | (CellValue::Boolean(_), Kind::Boolean)
        | (CellValue::Date(_), Kind::Date) => Ok(()),
        (CellValue::Text(text), Kind::Text) => bound(text.len(), 4096, "text"),
        _ => Err(ModelError::TypeMismatch(field.clone())),
    }
}

#[derive(Debug)]
pub struct Model<'a> {
    definition: &'a Definition,
    links: Vec<Link>,
    incoming: Vec<Vec<Step>>,
    diagnostics: Vec<Diagnostic>,
}

impl Definition {
    pub fn validate(&self) -> Result<Model<'_>> {
        bound(self.tables.len(), MAX_TABLES, "tables")?;
        bound(self.relationships.len(), MAX_RELATIONSHIPS, "relationships")?;
        bound(self.measures.len(), MAX_MEASURES, "measures")?;
        let mut model = Model {
            definition: self,
            links: Vec::new(),
            incoming: vec![Vec::new(); self.tables.len()],
            diagnostics: Vec::new(),
        };
        let mut names = BTreeSet::new();
        let mut cells = 0;
        let mut rows = 0;
        let mut text_bytes = 0;
        for table in &self.tables {
            name(&table.name)?;
            if !names.insert(&table.name) {
                return Err(ModelError::DuplicateName(table.name.clone()));
            }
            bound(table.columns.len(), MAX_COLUMNS, "columns")?;
            if table.columns.is_empty() {
                return Err(ModelError::NoColumns(table.name.clone()));
            }
            rows += table.rows.len();
            bound(rows, MAX_ROWS, "rows")?;
            cells += table.rows.len() * table.columns.len();
            bound(cells, MAX_CELLS, "cells")?;
            if table.rows.is_empty() {
                model
                    .diagnostics
                    .push(Diagnostic::EmptyTable(table.name.clone()));
            }
            let mut columns = BTreeSet::new();
            let mut fields = Vec::new();
            for column in &table.columns {
                name(&column.name)?;
                if !columns.insert(&column.name) {
                    return Err(ModelError::DuplicateName(column.name.clone()));
                }
                fields.push(Field::new(&table.name, &column.name));
            }
            for (index, row) in table.rows.iter().enumerate() {
                if row.len() != fields.len() {
                    return Err(ModelError::InvalidRow {
                        table: table.name.clone(),
                        row: index,
                    });
                }
                for ((item, field), column) in row.iter().zip(&fields).zip(&table.columns) {
                    check_type(item, column.kind, field)?;
                    if let CellValue::Text(text) = item.value() {
                        text_bytes += text.len();
                        bound(text_bytes, 16 * 1024 * 1024, "text bytes")?;
                    }
                }
            }
        }
        model.build_links()?;
        model.validate_measures()?;
        Ok(model)
    }
}

impl Model<'_> {
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    fn table(&self, table: &str) -> Result<usize> {
        name(table)?;
        self.definition
            .tables
            .iter()
            .position(|t| t.name == table)
            .ok_or_else(|| ModelError::UnknownTable(table.into()))
    }

    fn field(&self, field: &Field) -> Result<(usize, usize, Kind)> {
        let table = self.table(&field.table)?;
        name(&field.column)?;
        self.definition.tables[table]
            .columns
            .iter()
            .enumerate()
            .find(|(_, c)| c.name == field.column)
            .map(|(i, c)| (table, i, c.kind))
            .ok_or_else(|| ModelError::UnknownField(field.clone()))
    }
}
