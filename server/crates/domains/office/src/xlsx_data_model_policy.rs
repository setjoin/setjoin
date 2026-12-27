//! C12 Stage A validates an in-memory workbook model without evaluating measures.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use setjoin_spreadsheet::data_model::{self as engine, Direction};
pub use setjoin_spreadsheet::data_model::{
    Aggregate, Column, Expr, Field, Item, Kind, ModelError, Operation, Table, MAX_CELLS,
    MAX_COLUMNS, MAX_DEPTH, MAX_MEASURES, MAX_RELATIONSHIPS, MAX_ROWS, MAX_TABLES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cardinality {
    /// Both endpoints are primary keys. Filters travel in both directions.
    OneToOne,
    /// Filters travel from the target primary key to the source foreign key.
    ManyToOne,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relationship {
    pub from: Field,
    pub to: Field,
    pub cardinality: Cardinality,
    /// Inactive links still require valid, type-compatible keys.
    pub active: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct WorkbookDataModel {
    pub tables: Vec<Table>,
    pub relationships: Vec<Relationship>,
    /// Arithmetic and CALCULATE reference other measures by exact name.
    pub measures: BTreeMap<String, Expr>,
}

impl WorkbookDataModel {
    /// Move the input into the spreadsheet validator to avoid copying row data.
    /// Every active filter path and every measure is checked, including unused ones.
    pub fn validate(self) -> Result<(), ModelError> {
        if self.relationships.len() > MAX_RELATIONSHIPS {
            return Err(ModelError::Limit("relationships"));
        }
        // A single bidirectional link lets the engine distinguish a reverse
        // traversal of the same link from a cycle through independent links.
        let relationships = self
            .relationships
            .into_iter()
            .map(|link| engine::Relationship {
                from: link.from,
                to: link.to,
                cardinality: engine::Cardinality::ManyToOne,
                active: link.active,
                direction: match link.cardinality {
                    Cardinality::OneToOne => Direction::Both,
                    Cardinality::ManyToOne => Direction::Single,
                },
            })
            .collect();
        let definition = engine::Definition {
            tables: self.tables,
            relationships,
            measures: self.measures,
        };
        definition.validate()?;

        // The engine checks every target and proves uniqueness of all declared
        // primary keys. One-to-one also requires that proof for the source.
        for link in definition.relationships {
            if link.direction == Direction::Both {
                let source = definition.tables.iter().find(|t| t.name == link.from.table);
                if source.and_then(|t| t.primary_key.as_ref()) != Some(&link.from.column) {
                    return Err(ModelError::MissingPrimaryKey(link.from));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(name: &str, columns: &[&str]) -> Table {
        Table {
            name: name.into(),
            columns: columns
                .iter()
                .map(|&name| Column {
                    name: name.into(),
                    kind: Kind::Number,
                })
                .collect(),
            primary_key: Some("id".into()),
            rows: Vec::new(),
        }
    }

    fn link(from: &str, column: &str, to: &str) -> Relationship {
        Relationship {
            from: Field::new(from, column),
            to: Field::new(to, "id"),
            cardinality: Cardinality::ManyToOne,
            active: true,
        }
    }

    fn star() -> WorkbookDataModel {
        WorkbookDataModel {
            tables: vec![
                table("Sale", &["id", "product", "store", "amount"]),
                table("Product", &["id"]),
                table("Store", &["id"]),
            ],
            relationships: vec![
                link("Sale", "product", "Product"),
                link("Sale", "store", "Store"),
            ],
            measures: BTreeMap::from([
                (
                    "Gross".into(),
                    Expr::Aggregate(Aggregate::Sum, Field::new("Sale", "amount")),
                ),
                ("Fees".into(), Expr::Constant(3.0)),
                (
                    "Net".into(),
                    Expr::Arithmetic(Operation::Subtract, "Gross".into(), "Fees".into()),
                ),
            ]),
        }
    }

    #[test]
    fn accepts_star_with_calculated_measure() -> setjoin_spreadsheet::Result<()> {
        let number = |n| Item::new(setjoin_spreadsheet::CellValue::Number(n));
        let mut model = star();
        model.tables[0].rows = vec![
            vec![number(1.)?, number(7.)?, number(9.)?, number(20.)?],
            vec![number(2.)?, number(7.)?, number(9.)?, number(30.)?],
        ];
        model.tables[1].rows = vec![vec![number(7.)?]];
        model.tables[2].rows = vec![vec![number(9.)?]];
        assert_eq!(model.validate(), Ok(()));
        Ok(())
    }

    #[test]
    fn one_to_one_requires_two_primary_keys_even_when_inactive() {
        let mut model = star();
        model.tables.push(table("Receipt", &["id"]));
        let mut receipt = link("Sale", "id", "Receipt");
        receipt.cardinality = Cardinality::OneToOne;
        model.relationships.push(receipt);
        assert_eq!(model.clone().validate(), Ok(()));

        model.relationships[2].active = false;
        model.tables[0].primary_key = None;
        assert_eq!(
            model.validate(),
            Err(ModelError::MissingPrimaryKey(Field::new("Sale", "id")))
        );
    }

    #[test]
    fn rejects_two_active_paths_through_distinct_dimensions() {
        let mut model = star();
        model.tables.push(table("Region", &["id"]));
        model.relationships.push(link("Product", "id", "Region"));
        model.relationships.push(link("Store", "id", "Region"));
        assert_eq!(
            model.clone().validate(),
            Err(ModelError::AmbiguousPath {
                from: "Region".into(),
                to: "Sale".into(),
            })
        );
        model.relationships[3].active = false;
        assert_eq!(model.validate(), Ok(()));
    }

    #[test]
    fn rejects_active_relationship_cycle() {
        let mut model = star();
        model.relationships.push(link("Product", "id", "Sale"));
        assert!(matches!(
            model.validate(),
            Err(ModelError::RelationshipCycle(_))
        ));
    }

    #[test]
    fn rejects_cycle_in_unused_measures() {
        let mut model = star();
        for (name, dependency) in [("A", "B"), ("B", "A")] {
            model.measures.insert(
                name.into(),
                Expr::Arithmetic(Operation::Add, "Net".into(), dependency.into()),
            );
        }
        assert_eq!(model.validate(), Err(ModelError::MeasureCycle("A".into())));
    }

    #[test]
    fn checks_join_types_even_when_inactive() {
        for active in [true, false] {
            let mut model = star();
            model.relationships[0].active = active;
            model.tables[1].columns[0].kind = Kind::Text;
            assert_eq!(
                model.validate(),
                Err(ModelError::TypeMismatch(Field::new("Sale", "product")))
            );
        }
    }

    #[test]
    fn bounds_acyclic_measure_depth() {
        let mut model = WorkbookDataModel::default();
        model.measures.insert("M0".into(), Expr::Constant(1.0));
        for i in 1..=MAX_DEPTH {
            model.measures.insert(
                format!("M{i}"),
                Expr::Arithmetic(Operation::Add, format!("M{}", i - 1), "M0".into()),
            );
        }
        assert_eq!(
            model.clone().validate(),
            Err(ModelError::Limit("expression depth"))
        );
        model.measures.remove(&format!("M{MAX_DEPTH}"));
        assert_eq!(model.validate(), Ok(()));
    }

    #[test]
    fn enforces_table_column_and_graph_caps() {
        let mut inactive = link("T0", "id", "T1");
        inactive.active = false;
        let mut model = WorkbookDataModel {
            tables: (0..MAX_TABLES)
                .map(|i| table(&format!("T{i}"), &["id"]))
                .collect(),
            relationships: vec![inactive; MAX_RELATIONSHIPS],
            measures: (0..MAX_MEASURES)
                .map(|i| (format!("M{i}"), Expr::Constant(1.0)))
                .collect(),
        };
        assert_eq!(model.clone().validate(), Ok(()));

        let mut oversized = model.clone();
        oversized.tables.push(table("Extra", &["id"]));
        assert_eq!(oversized.validate(), Err(ModelError::Limit("tables")));

        let mut oversized = model.clone();
        oversized.tables[0].columns.resize(
            MAX_COLUMNS + 1,
            Column {
                name: "extra".into(),
                kind: Kind::Number,
            },
        );
        assert_eq!(oversized.validate(), Err(ModelError::Limit("columns")));

        let mut oversized = model.clone();
        oversized.relationships.push(link("T0", "id", "T1"));
        assert_eq!(
            oversized.validate(),
            Err(ModelError::Limit("relationships"))
        );

        model.measures.insert("Extra".into(), Expr::Constant(1.0));
        assert_eq!(model.validate(), Err(ModelError::Limit("measures")));
    }
}
