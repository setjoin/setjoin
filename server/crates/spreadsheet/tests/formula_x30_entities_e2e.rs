//! X30 (#1139) rich field projection, access policy and workbook persistence.

mod support;

use std::collections::BTreeMap;

use setjoin_spreadsheet::entity_fields::{
    resolve_field_value,
    EntityAccessPolicy::{Offline, OnlineEntitled, Revoked, UnentitledLtsc},
    EntityError, EntityField, EntityFieldValue as Field,
    EntitySourceKind::{self, LinkedService, SyntheticLocal},
    EntityValue,
};
use setjoin_spreadsheet::{CellValue, Result, Workbook};
use support::a1;

fn field(name: &str, value: Field) -> EntityField {
    EntityField {
        name: name.into(),
        value,
    }
}

fn quote(source: EntitySourceKind) -> EntityValue {
    let market = EntityValue::new(
        source,
        vec![
            field("City", Field::Text("Lisbon".into())),
            field("Open", Field::Bool(true)),
        ],
    )
    .expect("market");
    EntityValue::new(
        source,
        vec![
            field("Market", Field::NestedEntity(market)),
            field("Price", Field::Number(12.5)),
            field("As Of", Field::DateSerial(45_678.25)),
            field("Yield", Field::Null),
        ],
    )
    .expect("quote")
}

#[test]
fn local_fields_project_to_worksheet_scalars_offline() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("B1"), CellValue::Text("mARKET.cITY".into()))?;
    let local = quote(SyntheticLocal);
    assert_eq!(
        resolve_field_value(&local, "As Of", Offline),
        Ok(Field::DateSerial(45_678.25))
    );
    let bindings = BTreeMap::from([((0, a1("A1")), local)]);
    for (formula, expected) in [
        ("=FIELDVALUE(A1,B1)", CellValue::Text("Lisbon".into())),
        (r#"FIELDVALUE(A1,"Market.Open")"#, CellValue::Boolean(true)),
        (r#"_xlfn.fieldvalue(A1,"price")*2"#, CellValue::Number(25.0)),
        (r#"FIELDVALUE(A1,"as of")"#, CellValue::Number(45_678.25)),
    ] {
        assert_eq!(
            book.evaluate_formula_with_entities(0, formula, &bindings, Offline)?,
            expected,
            "{formula}"
        );
    }
    Ok(())
}

#[test]
fn fieldvalue_distinguishes_bad_references_paths_and_non_scalar_results() -> Result<()> {
    let mut book = Workbook::new();
    for addr in ["A1", "B1"] {
        book.set_cell_value(0, a1(addr), CellValue::Number(42.0))?;
    }
    let bindings = BTreeMap::from([((0, a1("A1")), quote(SyntheticLocal))]);
    let evaluate =
        |formula: &str| book.evaluate_formula_with_entities(0, formula, &bindings, Offline);
    assert_eq!(
        evaluate(r#"FIELDVALUE(A1,"Price")"#)?,
        CellValue::Number(12.5)
    );
    for (formula, error) in [
        (r#"FIELDVALUE(42,"Price")"#, "#FIELD!"),
        (r#"_xlfn.FIELDVALUE(B1,"Price")"#, "#FIELD!"),
        (r#"FIELDVALUE(A1,"Market.Country")"#, "#FIELD!"),
        (r#"FIELDVALUE(A1,"Market..City")"#, "#FIELD!"),
        (r#"FIELDVALUE(A1,"Price.City")"#, "#FIELD!"),
        (r#"FIELDVALUE(A1,"Market")"#, "#VALUE!"),
        (r#"FIELDVALUE(A1,"Yield")"#, "#VALUE!"),
        ("FIELDVALUE(A1)", "#VALUE!"),
        ("FIELDVALUE(A1,B1)", "#VALUE!"),
        ("FIELDVALUE(A1,1/0)", "#DIV/0!"),
    ] {
        assert_eq!(
            evaluate(formula)?,
            CellValue::Error(error.into()),
            "{formula}"
        );
    }
    Ok(())
}

#[test]
fn linked_access_is_checked_on_the_referenced_sheet_before_path_lookup() -> Result<()> {
    let mut book = Workbook::new();
    let linked = book.add_sheet("Live Quotes")?;
    let bindings = BTreeMap::from([
        ((0, a1("A1")), quote(SyntheticLocal)),
        ((linked, a1("A1")), quote(LinkedService)),
    ]);
    let evaluate =
        |formula: &str, policy| book.evaluate_formula_with_entities(0, formula, &bindings, policy);
    let city = r#"FIELDVALUE('Live Quotes'!A1,"Market.City")"#;
    let missing = r#"FIELDVALUE('Live Quotes'!A1,"Market.Country")"#;
    let null = r#"FIELDVALUE('Live Quotes'!A1,"Yield")"#;
    assert_eq!(
        evaluate(city, OnlineEntitled)?,
        CellValue::Text("Lisbon".into())
    );
    assert_eq!(
        evaluate(missing, OnlineEntitled)?,
        CellValue::Error("#FIELD!".into())
    );
    assert_eq!(
        evaluate(null, OnlineEntitled)?,
        CellValue::Error("#VALUE!".into())
    );
    for policy in [Offline, UnentitledLtsc, Revoked] {
        for formula in [city, missing, null] {
            assert_eq!(
                evaluate(formula, policy)?,
                CellValue::Error("#BLOCKED!".into()),
                "{policy:?} {formula}"
            );
        }
    }
    assert_eq!(
        evaluate(r#"FIELDVALUE(A1,"Market.City")"#, Offline)?,
        CellValue::Text("Lisbon".into())
    );
    Ok(())
}

#[test]
fn stale_snapshots_cannot_bypass_revocation_or_change_source() {
    let linked = quote(LinkedService);
    for policy in [Offline, UnentitledLtsc] {
        let cached = linked
            .resolve_cached_readonly("Market.City", policy)
            .unwrap();
        assert!(cached.stale_readonly);
        assert_eq!(cached.value, Field::Text("Lisbon".into()));
        assert_eq!(
            resolve_field_value(&linked, "Market.City", policy),
            Err(EntityError::Blocked)
        );
    }
    assert_eq!(
        linked.resolve_cached_readonly("Market.City", Revoked),
        Err(EntityError::Blocked)
    );
    let cached = linked.resolve_cached_readonly("Market", Offline).unwrap();
    let Field::NestedEntity(market) = cached.value else {
        panic!("expected a nested market snapshot");
    };
    assert_eq!(
        resolve_field_value(&market, "City", Revoked),
        Err(EntityError::Blocked)
    );
    assert_eq!(
        EntityValue::new(
            SyntheticLocal,
            vec![field("Market", Field::NestedEntity(market))]
        ),
        Err(EntityError::Field)
    );
}

#[test]
fn entitled_lookup_never_populates_recalculation_or_xlsx_caches() -> Result<()> {
    let mut book = Workbook::new();
    let formula = r#"FIELDVALUE(A1,"Market.City")"#;
    let target = a1("B1");
    book.set_formula(0, target, formula)?;
    book.set_formula(0, a1("C1"), "1+2")?;
    book.recalculate()?;
    let unbound = CellValue::Error("#FIELD!".into());
    assert_eq!(book.effective_value(0, target), Some(&unbound));

    let bindings = BTreeMap::from([((0, a1("A1")), quote(LinkedService))]);
    assert_eq!(
        book.evaluate_formula_with_entities(0, formula, &bindings, OnlineEntitled)?,
        CellValue::Text("Lisbon".into())
    );
    assert_eq!(book.effective_value(0, target), Some(&unbound));
    assert_eq!(book.evaluate_cell(0, target)?, unbound);

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    let cell = reopened.cell(0, target).expect("saved formula");
    assert_eq!(cell.formula.as_deref(), Some(formula));
    // The writer omits extended errors that require rich-data metadata.
    assert_eq!(cell.cached, None);
    assert_eq!(
        reopened.cell(0, a1("C1")).expect("ordinary formula").cached,
        Some(CellValue::Number(3.0))
    );
    reopened.recalculate()?;
    assert_eq!(reopened.effective_value(0, target), Some(&unbound));
    Ok(())
}
