//! Compare pivot admission against live records, saved SpreadsheetML and rendered cells.

mod support;

use std::collections::BTreeSet;

use setjoin_spreadsheet::{
    pivot::{
        Item, PivotDefinition, PivotSource, MAX_FIELDS, MAX_ITEMS, MAX_RECORDS, MAX_XML_BYTES,
    },
    pivot_aggregator::MAX_CELLS,
    pivot_cache_cap::{admit_cache, CacheBudget, CacheError, CacheField, CacheInput, CacheSource},
    pivot_field_budget_cap::{
        admit_pivot_fields, Error as FieldError, PivotFieldBudget, ResolvedCache, MAX_AXIS_FIELDS,
        MAX_CELL_EVALS, MAX_DATA_FIELDS,
    },
    pivot_refresh_budget::{
        admit_refresh, ConnectionFlags, RefreshBudget, RefreshError, RefreshInput,
    },
    CellAddr,
    CellValue::{self, Empty, Number, Text},
    Error, Result,
    TotalsRowFunction::{Count, Sum},
    Workbook,
};
use support::{a1, xlsx_entries};

const LOCAL: ConnectionFlags = ConnectionFlags {
    external_source: false,
    has_connection: false,
    external_relationship: false,
    external_refresh: false,
};

fn cache<'a>(rows: usize, fields: &'a [CacheField<'a>]) -> CacheInput<'a> {
    CacheInput {
        source: CacheSource::Worksheet,
        connections: LOCAL,
        complete: true,
        source_rows: rows,
        source_columns: fields.len(),
        cache_rows: rows,
        fields,
    }
}

fn refresh(rows: usize, counts: &[usize]) -> RefreshInput<'_> {
    // Every fixture places the first two fields on unfiltered axes.
    RefreshInput {
        connections: LOCAL,
        complete: true,
        source_rows: rows,
        cache_rows: rows,
        unique_items_per_field: counts,
        source_text_bytes: 0,
        display_text_bytes: 0,
        row_keys: counts[0] + 1,
        column_keys: counts[1] + 1,
        calculated_field_depth: 0,
        retained_cells: 0,
    }
}

fn orders(end: CellAddr) -> PivotSource {
    PivotSource::Range {
        sheet: "Orders".into(),
        start: a1("A1"),
        end,
    }
}

fn definition(end: CellAddr) -> PivotDefinition {
    let mut def = PivotDefinition::new("Sales", orders(end), "Report", a1("B2"));
    def.rows.push("Region".into());
    def.columns.push("Quarter".into());
    def.values.push(("Amount".into(), Sum));
    def
}

fn report() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Orders")?;
    book.add_sheet("Report")?;
    for (row, cells) in [
        ["Region", "Quarter", "Amount"].map(|s| Text(s.into())),
        [Text("1".into()), Text("Q1".into()), Number(10.0)],
        [Number(1.0), Text("Q1".into()), Number(10.0)],
        [Empty, Text("Q2".into()), Number(20.0)],
        [Text("1".into()), Text("Q2".into()), Number(20.0)],
    ]
    .into_iter()
    .enumerate()
    {
        for (col, value) in cells.into_iter().enumerate() {
            book.set_cell_value(0, CellAddr::new(row as u32 + 1, col as u32 + 1)?, value)?;
        }
    }
    let mut def = definition(a1("C5"));
    def.values.push(("Amount".into(), Count));
    book.add_pivot(def)?;
    book.refresh_pivot("Sales")?;
    Ok(book)
}

fn text_bytes(value: &CellValue) -> usize {
    match value {
        Text(s) => s.len(),
        _ => 0,
    }
}

#[test]
fn saved_pivot_charges_typed_dictionaries_serialized_items_and_sparse_display() -> Result<()> {
    let book = report()?;
    let snapshot = book.pivot("Sales").unwrap().current().unwrap();
    let rows = snapshot.records.len();
    let mut dictionaries = Vec::new();
    for col in 0..snapshot.fields.len() {
        let items = snapshot
            .records
            .iter()
            .map(|row| Item::new(row[col].clone()))
            .collect::<Result<BTreeSet<_>>>()?;
        dictionaries.push(Vec::from_iter(items));
    }
    let fields: Vec<_> = snapshot
        .fields
        .iter()
        .zip(&dictionaries)
        .map(|(name, items)| CacheField {
            name,
            shared_items: items,
        })
        .collect();
    let counts: Vec<_> = dictionaries.iter().map(Vec::len).collect();
    // The numeric and text keys with caption "1" and the blank are distinct.
    assert_eq!(counts, [3, 2, 2]);
    let budget = admit_cache(&cache(rows, &fields)).unwrap();
    assert_eq!(
        budget,
        CacheBudget {
            fields: 3,
            unique_shared_items: 7,
            source_cells: 12,
        }
    );

    let bytes = book.to_bytes()?;
    let parts = xlsx_entries(&bytes);
    let table = std::str::from_utf8(&parts["xl/pivotTables/pivotTable1.xml"]).unwrap();
    let binding = ResolvedCache {
        cache_id: 1,
        definition_xml: std::str::from_utf8(&parts["xl/pivotCache/pivotCacheDefinition1.xml"])
            .unwrap(),
        source: CacheSource::Worksheet,
        connections: LOCAL,
        complete: true,
        records_id: Some("rId1"),
        sheet: "Orders",
        range: (a1("A1"), a1("C5")),
        unique_items_per_field: &counts,
    };
    // Each serialized axis includes a default item. The guard also budgets
    // the grand total and expands the synthetic Values axis exactly once.
    assert_eq!(
        admit_pivot_fields(table, &[binding]),
        Ok(PivotFieldBudget {
            fields: budget.fields,
            row_fields: 1,
            column_fields: 1,
            page_fields: 0,
            data_fields: 2,
            cell_evals: 5 * 4 * 2,
        })
    );
    let input = RefreshInput {
        source_text_bytes: snapshot.records.iter().flatten().map(text_bytes).sum(),
        display_text_bytes: snapshot.display.values().map(text_bytes).sum(),
        ..refresh(rows, &counts)
    };
    let mut reopened = Workbook::from_bytes(&bytes)?;
    let pivot = reopened.pivot("Sales").unwrap();
    assert_eq!(
        admit_refresh(pivot.definition(), &input),
        Ok(RefreshBudget {
            source_cells: budget.source_cells,
            unique_cache_items: budget.unique_shared_items,
            output_cells: 6 * 7,
        })
    );
    assert!(pivot.stale() && pivot.current().is_none());
    reopened.refresh_pivot("Sales")?;
    let fresh = reopened.pivot("Sales").unwrap().current().unwrap();
    assert_eq!(fresh.end, a1("H7"));
    assert!(fresh.display.len() < 6 * 7);
    assert_eq!(fresh.grid, snapshot.grid);
    assert_eq!(fresh.grid[&(vec![], vec![])], [Number(60.0), Number(4.0)]);
    Ok(())
}

#[test]
fn refresh_above_record_limit_preserves_the_last_snapshot() -> Result<()> {
    let mut book = report()?;
    let before = book.pivot("Sales").unwrap().current().unwrap().clone();
    let rows = MAX_RECORDS + 1;
    let mut def = before.definition.clone();
    def.source = orders(CellAddr::new(rows as u32 + 1, 3)?);
    assert_eq!(
        admit_refresh(&def, &refresh(rows, &[3, 2, 2])),
        Err(RefreshError::SourceRows)
    );
    book.update_pivot(def)?;
    assert!(matches!(
        book.refresh_pivot("Sales"),
        Err(Error::LimitExceeded(_))
    ));
    let failed = book.pivot("Sales").unwrap();
    assert!(failed.stale() && failed.current().is_none());
    assert_eq!(failed.previous(), Some(&before));
    assert_eq!(failed.version(), before.version);
    assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));

    book.update_pivot(before.definition)?;
    book.refresh_pivot("Sales")?;
    let recovered = book.pivot("Sales").unwrap().current().unwrap();
    assert_eq!(recovered.version, before.version + 1);
    assert_eq!(recovered.grid, before.grid);
    Ok(())
}

#[test]
fn unused_calculated_field_depth_matches_live_refresh() -> Result<()> {
    let mut book = report()?;
    let mut def = definition(a1("C5"));
    let mut input = refresh(4, &[3, 2, 2]);
    // A left-associated sum of 32 terms has 31 additions above its first leaf.
    let expression = format!("Amount{}", "+1".repeat(31));
    def.calculated_fields.insert("Adjusted".into(), expression);
    input.calculated_field_depth = 32;
    assert!(admit_refresh(&def, &input).is_ok());
    book.update_pivot(def.clone())?;
    book.refresh_pivot("Sales")?;

    def.calculated_fields
        .get_mut("Adjusted")
        .unwrap()
        .push_str("+1");
    input.calculated_field_depth += 1;
    assert_eq!(
        admit_refresh(&def, &input),
        Err(RefreshError::CalculatedFieldDepth)
    );
    book.update_pivot(def)?;
    assert!(matches!(
        book.refresh_pivot("Sales"),
        Err(Error::LimitExceeded(_))
    ));
    Ok(())
}

#[test]
fn repeated_values_do_not_reduce_source_or_field_charges() -> Result<()> {
    let items = [Item::new(Number(1.0))?];
    let mut names = Vec::from(["Region", "Quarter", "Amount"].map(String::from));
    names.extend((3..=MAX_FIELDS).map(|i| format!("F{i}")));
    let fields: Vec<_> = names
        .iter()
        .map(|name| CacheField {
            name,
            shared_items: &items,
        })
        .collect();
    let counts = [1; MAX_FIELDS + 1];
    let check = |rows: usize, width: usize| {
        let def = definition(CellAddr::new(rows as u32 + 1, width as u32).unwrap());
        (
            admit_cache(&cache(rows, &fields[..width])),
            admit_refresh(&def, &refresh(rows, &counts[..width])),
        )
    };
    let width = MAX_CELLS / MAX_RECORDS;
    let (cached, refreshed) = check(MAX_RECORDS, width);
    assert_eq!(cached.unwrap().source_cells, MAX_CELLS);
    assert_eq!(refreshed.unwrap().source_cells, MAX_CELLS);
    assert_eq!(
        check(MAX_RECORDS, width + 1),
        (Err(CacheError::SourceCells), Err(RefreshError::SourceCells))
    );
    assert_eq!(
        check(MAX_RECORDS + 1, width),
        (Err(CacheError::RecordCount), Err(RefreshError::SourceRows))
    );
    let (cached, refreshed) = check(1, MAX_FIELDS);
    assert_eq!(cached.unwrap().unique_shared_items, MAX_FIELDS);
    assert_eq!(refreshed.unwrap().unique_cache_items, MAX_FIELDS);
    assert_eq!(
        check(1, MAX_FIELDS + 1),
        (Err(CacheError::FieldCount), Err(RefreshError::InvalidShape))
    );
    Ok(())
}

#[test]
fn dictionary_limit_is_per_column_and_duplicate_slots_are_invalid() -> Result<()> {
    let items = (0..=MAX_ITEMS)
        .map(|i| Item::new(Number(i as f64)))
        .collect::<Result<Vec<_>>>()?;
    let rows = items.len();
    let def = definition(CellAddr::new(rows as u32 + 1, 3)?);
    let check = |dictionary: &[Item]| {
        let fields = ["Region", "Quarter", "Amount"].map(|name| CacheField {
            name,
            shared_items: dictionary,
        });
        admit_cache(&cache(rows, &fields))
    };
    let budget = check(&items[..MAX_ITEMS]).unwrap();
    assert_eq!(budget.unique_shared_items, 3 * MAX_ITEMS);
    assert_eq!(check(&items), Err(CacheError::SharedItems));
    assert_eq!(
        admit_refresh(&def, &refresh(rows, &[1, 1, MAX_ITEMS + 1])),
        Err(RefreshError::UniqueItems)
    );
    assert_eq!(
        check(&[Item::new(Number(0.0))?, Item::new(Number(-0.0))?]),
        Err(CacheError::SharedItems)
    );
    Ok(())
}

// Measure the large Cartesian products without materializing a full worksheet.
const CACHE_XML: &str = r#"
<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" recordCount="1000">
  <cacheSource type="worksheet"><worksheetSource sheet="Orders" ref="A1:C1001"/></cacheSource>
  <cacheFields count="3">
    <cacheField name="Region"/><cacheField name="Quarter"/><cacheField name="Amount"/>
  </cacheFields>
</pivotCacheDefinition>"#;

const TABLE_XML: &str = r#"
<pivotTableDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" cacheId="7">
  <pivotFields count="3"><pivotField/><pivotField/><pivotField/></pivotFields>
  <rowFields><field x="0"/></rowFields>
  <colFields><field x="1"/></colFields>
  <dataFields><dataField fld="2"/></dataFields>
</pivotTableDefinition>"#;

fn binding(counts: &[usize]) -> ResolvedCache<'_> {
    ResolvedCache {
        cache_id: 7,
        definition_xml: CACHE_XML,
        source: CacheSource::Worksheet,
        connections: LOCAL,
        complete: true,
        records_id: None,
        sheet: "Orders",
        range: (a1("A1"), a1("C1001")),
        unique_items_per_field: counts,
    }
}

#[test]
fn field_evaluations_and_display_area_reach_their_limits_separately() {
    let def = definition(a1("C1001"));
    let check = |regions, quarters| {
        let counts = [regions, quarters, 1];
        (
            admit_pivot_fields(TABLE_XML, &[binding(&counts)]),
            admit_refresh(&def, &refresh(1000, &counts)),
        )
    };
    // Grand totals consume one path on each axis. The display also needs
    // two header rows and a label column, even for empty intersections.
    let (fields, display) = check(997, 498);
    assert_eq!(fields.unwrap().cell_evals, 998 * 499);
    assert_eq!(display.unwrap().output_cells, MAX_CELLS);
    assert_eq!(check(998, 498).1, Err(RefreshError::OutputCells));
    let (fields, display) = check(999, 499);
    assert_eq!(fields.unwrap().cell_evals, MAX_CELL_EVALS);
    assert_eq!(display, Err(RefreshError::OutputCells));
    assert_eq!(check(999, 500).0, Err(FieldError::CellEvals));
}

#[test]
fn rows_columns_and_pages_share_one_axis_limit() -> Result<()> {
    // Leave one spare page field in the source so only placement changes.
    let width = MAX_AXIS_FIELDS + 2;
    let end = CellAddr::new(1001, width as u32)?;
    let names: Vec<_> = (3..width).map(|i| format!("Page{i}")).collect();
    let extra: String = names
        .iter()
        .map(|name| format!(r#"<cacheField name="{name}"/>"#))
        .collect();
    let xml = CACHE_XML
        .replace("C1001", &end.to_string())
        .replace(r#"count="3""#, &format!(r#"count="{width}""#))
        .replace("</cacheFields>", &format!("{extra}</cacheFields>"));
    let counts = vec![1; width];
    let resolved = ResolvedCache {
        definition_xml: &xml,
        range: (a1("A1"), end),
        ..binding(&counts)
    };
    let check = |pages: usize| {
        let mut def = definition(end);
        def.pages = names[..pages].to_vec();
        let entries: String = (3..3 + pages)
            .map(|i| format!(r#"<pageField fld="{i}"/>"#))
            .collect();
        let table = TABLE_XML
            .replace(r#"count="3""#, &format!(r#"count="{width}""#))
            .replace(
                "</pivotFields>",
                &format!("{}</pivotFields>", "<pivotField/>".repeat(names.len())),
            )
            .replace(
                "<dataFields>",
                &format!("<pageFields>{entries}</pageFields><dataFields>"),
            );
        (
            admit_pivot_fields(&table, &[resolved]),
            admit_refresh(&def, &refresh(1000, &counts)),
        )
    };
    let (fields, display) = check(MAX_AXIS_FIELDS - 2);
    assert_eq!(fields.unwrap().page_fields, MAX_AXIS_FIELDS - 2);
    assert_eq!(display.unwrap().output_cells, 12);
    assert_eq!(
        check(MAX_AXIS_FIELDS - 1),
        (Err(FieldError::AxisCount), Err(RefreshError::InvalidShape))
    );
    Ok(())
}

#[test]
fn field_budget_checks_real_measures_indexes_and_cache_binding() {
    let resolved = binding(&[2, 3, 1]);
    let measure = r#"<dataField fld="2"/>"#;
    let run = |n| {
        let xml = TABLE_XML.replace(measure, &measure.repeat(n));
        admit_pivot_fields(&xml, &[resolved])
    };
    assert_eq!(
        run(MAX_DATA_FIELDS).unwrap().cell_evals,
        3 * 4 * MAX_DATA_FIELDS
    );
    assert_eq!(run(MAX_DATA_FIELDS + 1), Err(FieldError::AxisCount));
    assert_eq!(run(0), Err(FieldError::AxisCount));
    for (xml, reason) in [
        (
            TABLE_XML.replace("fld=\"2\"", "fld=\"3\""),
            FieldError::InvalidIndex,
        ),
        (
            TABLE_XML.replace("count=\"3\"", "count=\"2\""),
            FieldError::CountMismatch,
        ),
        (
            TABLE_XML.replace("cacheId=\"7\"", "cacheId=\"8\""),
            FieldError::CacheReference,
        ),
    ] {
        assert_eq!(admit_pivot_fields(&xml, &[resolved]), Err(reason));
    }
    assert_eq!(
        admit_pivot_fields(TABLE_XML, &[resolved, resolved]),
        Err(FieldError::CacheReference)
    );
}

#[test]
fn partial_scans_and_connection_flags_block_all_three_checks() -> Result<()> {
    let items = [Item::new(Number(1.0))?];
    let fields = ["Region", "Quarter", "Amount"].map(|name| CacheField {
        name,
        shared_items: &items,
    });
    let def = definition(a1("C1001"));
    let mut decoded = cache(1000, &fields);
    let mut resolved = binding(&[1; 3]);
    let mut input = refresh(1000, &[1; 3]);
    for flag in 0..4 {
        let connections = ConnectionFlags {
            external_source: flag == 0,
            has_connection: flag == 1,
            external_relationship: flag == 2,
            external_refresh: flag == 3,
        };
        decoded.connections = connections;
        resolved.connections = connections;
        input.connections = connections;
        assert_eq!(admit_cache(&decoded), Err(CacheError::UnsupportedSource));
        assert!(admit_pivot_fields(TABLE_XML, &[resolved]).is_err());
        assert_eq!(
            admit_refresh(&def, &input),
            Err(RefreshError::ExternalConnection)
        );
    }
    decoded.connections = LOCAL;
    decoded.cache_rows -= 1;
    resolved.connections = LOCAL;
    resolved.complete = false;
    input.connections = LOCAL;
    input.cache_rows -= 1;
    assert_eq!(admit_cache(&decoded), Err(CacheError::Incomplete));
    assert_eq!(
        admit_pivot_fields(TABLE_XML, &[resolved]),
        Err(FieldError::CacheReference)
    );
    assert_eq!(admit_refresh(&def, &input), Err(RefreshError::Incomplete));
    Ok(())
}

#[test]
fn refresh_checks_retained_cells_text_and_sheet_edges_inclusively() -> Result<()> {
    let mut def = definition(a1("C1001"));
    // Three row paths and two column paths give a 5 by 3 display.
    def.anchor = CellAddr::new(CellAddr::MAX_ROW - 4, CellAddr::MAX_COLUMN - 2)?;
    let input = RefreshInput {
        source_text_bytes: MAX_XML_BYTES,
        display_text_bytes: MAX_XML_BYTES,
        retained_cells: 2_000_000 - 3000 - 15,
        ..refresh(1000, &[2, 1, 1])
    };
    assert_eq!(admit_refresh(&def, &input).unwrap().output_cells, 15);
    for retained_cells in [input.retained_cells + 1, usize::MAX] {
        assert_eq!(
            admit_refresh(
                &def,
                &RefreshInput {
                    retained_cells,
                    ..input
                }
            ),
            Err(RefreshError::WorkbookCells)
        );
    }
    for over in [
        RefreshInput {
            source_text_bytes: MAX_XML_BYTES + 1,
            ..input
        },
        RefreshInput {
            display_text_bytes: MAX_XML_BYTES + 1,
            ..input
        },
    ] {
        assert_eq!(admit_refresh(&def, &over), Err(RefreshError::TextBytes));
    }
    def.anchor = CellAddr::new(CellAddr::MAX_ROW - 4, CellAddr::MAX_COLUMN - 1)?;
    assert_eq!(
        admit_refresh(&def, &input),
        Err(RefreshError::WorksheetBounds)
    );
    Ok(())
}
