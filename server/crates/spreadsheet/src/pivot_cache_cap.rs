//! Admission for one decoded internal pivot cache before expanding records.
//! Supply complete, bounded evidence from one revision. The decoder must
//! check record widths, item references and counts against the actual parts.
//! Admission neither establishes freshness nor authorizes a refresh.

#![forbid(unsafe_code)]

use crate::pivot::{Item, MAX_FIELDS, MAX_ITEMS, MAX_RECORDS, MAX_XML_BYTES};
use crate::pivot_aggregator::MAX_CELLS;
use crate::pivot_refresh_budget::ConnectionFlags;
use crate::CellValue;

const MAX_FIELD_NAME_BYTES: usize = 1024;

/// Classify the resolved source, including the underlying provider of a table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheSource {
    Worksheet,
    Table,
    External,
    Olap,
    Odbc,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct CacheField<'a> {
    pub name: &'a str,
    /// Full typed dictionary, including blanks. Keep duplicate slots visible.
    pub shared_items: &'a [Item],
}

#[derive(Clone, Copy)]
pub struct CacheInput<'a> {
    pub source: CacheSource,
    pub connections: ConnectionFlags,
    /// False for unresolved links, unknown flags, clipping or partial scans.
    pub complete: bool,
    /// Live body dimensions before filtering, excluding headers and totals.
    pub source_rows: usize,
    pub source_columns: usize,
    /// Observed record count, independent of the declared XML count.
    pub cache_rows: usize,
    /// All cache fields in order. Each source column must have a complete
    /// dictionary with one slot per distinct value observed in the body.
    pub fields: &'a [CacheField<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheBudget {
    pub fields: usize,
    pub unique_shared_items: usize,
    pub source_cells: usize,
}

/// No names, values, source identifiers or parser diagnostics escape here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheError {
    UnsupportedSource,
    Incomplete,
    FieldCount,
    FieldName,
    RecordCount,
    SourceCells,
    SharedItems,
    ItemText,
    Allocation,
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
        )
}

/// Charge every position, even if all records use the same shared item.
/// The pivot limits apply to the full source and each dictionary separately.
/// Dictionary text across all fields must fit in one pivot XML part's budget.
pub fn admit_cache(input: &CacheInput<'_>) -> Result<CacheBudget, CacheError> {
    let flags = input.connections;
    if !matches!(input.source, CacheSource::Worksheet | CacheSource::Table)
        || flags.external_source
        || flags.has_connection
        || flags.external_relationship
        || flags.external_refresh
    {
        return Err(CacheError::UnsupportedSource);
    }
    if !input.complete
        || input.source_rows != input.cache_rows
        || input.source_columns != input.fields.len()
    {
        return Err(CacheError::Incomplete);
    }
    let fields = input.fields.len();
    if !(1..=MAX_FIELDS).contains(&fields) {
        return Err(CacheError::FieldCount);
    }
    if input.cache_rows > MAX_RECORDS {
        return Err(CacheError::RecordCount);
    }
    let source_cells = input
        .cache_rows
        .checked_mul(fields)
        .filter(|&n| n <= MAX_CELLS)
        .ok_or(CacheError::SourceCells)?;

    let unique_shared_items = check_fields(input)?;
    Ok(CacheBudget {
        fields,
        unique_shared_items,
        source_cells,
    })
}

fn check_fields(input: &CacheInput<'_>) -> Result<usize, CacheError> {
    let mut names = Vec::new();
    names
        .try_reserve_exact(input.fields.len())
        .map_err(|_| CacheError::Allocation)?;
    let mut unique_shared_items = 0usize;
    let mut largest = 0;
    for field in input.fields {
        let name = field.name;
        if name.len() > MAX_FIELD_NAME_BYTES
            || name.trim().is_empty()
            || name.chars().any(unsafe_char)
            || !crate::value::is_xml_safe_text(name)
        {
            return Err(CacheError::FieldName);
        }
        // Match the live pivot's trimmed, case-insensitive header identity.
        names.push(name.trim().to_lowercase());

        let count = field.shared_items.len();
        if count > MAX_ITEMS || count > input.cache_rows || (count == 0 && input.cache_rows != 0) {
            return Err(CacheError::SharedItems);
        }
        unique_shared_items = unique_shared_items
            .checked_add(count)
            .ok_or(CacheError::SharedItems)?;
        largest = largest.max(count);
    }
    names.sort_unstable();
    names.dedup();
    if names.len() != input.fields.len() {
        return Err(CacheError::FieldName);
    }
    check_dictionaries(input.fields, largest)?;
    Ok(unique_shared_items)
}

fn check_dictionaries(fields: &[CacheField<'_>], largest: usize) -> Result<(), CacheError> {
    // Reuse one field's scratch space. Sort borrowed keys so the source
    // dictionary retains its index order and no cell payload is copied.
    let mut bytes_left = MAX_XML_BYTES;
    let mut items = Vec::new();
    items
        .try_reserve_exact(largest)
        .map_err(|_| CacheError::Allocation)?;
    for field in fields {
        items.clear();
        for item in field.shared_items {
            let value = item.value();
            if let CellValue::Text(text) | CellValue::Error(text) = value {
                bytes_left = bytes_left
                    .checked_sub(text.len())
                    .ok_or(CacheError::ItemText)?;
                let multiline = matches!(value, CellValue::Text(_));
                if text.chars().any(|c| match c {
                    '\t' | '\n' | '\r' => !multiline,
                    _ => unsafe_char(c),
                }) {
                    return Err(CacheError::ItemText);
                }
            }
            items.push(item);
        }
        items.sort_unstable();
        items.dedup();
        if items.len() != field.shared_items.len() {
            return Err(CacheError::SharedItems);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local<'a>(rows: usize, fields: &'a [CacheField<'a>]) -> CacheInput<'a> {
        CacheInput {
            source: CacheSource::Worksheet,
            connections: ConnectionFlags {
                external_source: false,
                has_connection: false,
                external_relationship: false,
                external_refresh: false,
            },
            complete: true,
            source_rows: rows,
            source_columns: fields.len(),
            cache_rows: rows,
            fields,
        }
    }

    fn field<'a>(name: &'a str, shared_items: &'a [Item]) -> CacheField<'a> {
        CacheField { name, shared_items }
    }

    fn number(value: f64) -> Item {
        Item::new(CellValue::Number(value)).unwrap()
    }

    #[test]
    fn charges_distinct_typed_items_per_field_and_every_record_position() {
        let items = [
            Item::new(CellValue::Text("1".into())).unwrap(),
            number(1.0),
            Item::new(CellValue::Empty).unwrap(),
        ];
        let fields = [field("Region", &items), field("区域", &items)];
        let mut input = local(10, &fields);
        input.source = CacheSource::Table;
        assert_eq!(
            admit_cache(&input),
            Ok(CacheBudget {
                fields: 2,
                unique_shared_items: 6,
                source_cells: 20,
            })
        );
        assert!(matches!(
            items.first().map(Item::value),
            Some(CellValue::Text(_))
        ));
    }

    #[test]
    fn rejects_nonlocal_sources_and_each_connection_flag_even_without_rows() {
        let fields = [field("Field", &[])];
        let input = local(0, &fields);
        assert!(admit_cache(&input).is_ok());
        for source in [
            CacheSource::External,
            CacheSource::Olap,
            CacheSource::Odbc,
            CacheSource::Unknown,
        ] {
            assert_eq!(
                admit_cache(&CacheInput { source, ..input }),
                Err(CacheError::UnsupportedSource)
            );
        }
        let flags = input.connections;
        for connections in [
            ConnectionFlags {
                external_source: true,
                ..flags
            },
            ConnectionFlags {
                has_connection: true,
                ..flags
            },
            ConnectionFlags {
                external_relationship: true,
                ..flags
            },
            ConnectionFlags {
                external_refresh: true,
                ..flags
            },
        ] {
            assert_eq!(
                admit_cache(&CacheInput {
                    connections,
                    ..input
                }),
                Err(CacheError::UnsupportedSource)
            );
        }
    }

    #[test]
    fn refuses_incomplete_or_inconsistent_evidence() {
        let items = [number(1.0)];
        let fields = [field("Field", &items)];
        let input = local(1, &fields);
        for partial in [
            CacheInput {
                complete: false,
                ..input
            },
            CacheInput {
                cache_rows: 0,
                ..input
            },
            CacheInput {
                source_columns: 2,
                ..input
            },
        ] {
            assert_eq!(admit_cache(&partial), Err(CacheError::Incomplete));
        }
        assert_eq!(admit_cache(&local(0, &[])), Err(CacheError::FieldCount));
        assert_eq!(
            admit_cache(&local(0, &fields)),
            Err(CacheError::SharedItems)
        );
        assert_eq!(
            admit_cache(&local(1, &[field("Empty", &[])])),
            Err(CacheError::SharedItems)
        );
    }

    #[test]
    fn checks_all_fields_even_in_a_header_only_source() {
        let names: Vec<_> = (0..=MAX_FIELDS).map(|n| format!("Field {n}")).collect();
        let mut fields: Vec<_> = names.iter().map(|name| field(name, &[])).collect();
        assert_eq!(admit_cache(&local(0, &fields)), Err(CacheError::FieldCount));
        fields.pop();
        assert_eq!(admit_cache(&local(0, &fields)).unwrap().fields, MAX_FIELDS);
    }

    #[test]
    fn cell_budget_uses_dense_shape_and_refuses_extreme_dimensions() {
        let items = [number(0.0)];
        let mut fields: Vec<_> = ["A", "B", "C", "D", "E"]
            .into_iter()
            .map(|name| field(name, &items))
            .collect();
        assert_eq!(
            admit_cache(&local(MAX_RECORDS, &fields))
                .unwrap()
                .source_cells,
            MAX_CELLS
        );
        fields.push(field("F", &items));
        assert_eq!(
            admit_cache(&local(MAX_RECORDS, &fields)),
            Err(CacheError::SourceCells)
        );
        for rows in [MAX_RECORDS + 1, usize::MAX] {
            assert_eq!(
                admit_cache(&local(rows, &fields)),
                Err(CacheError::RecordCount)
            );
        }
    }

    #[test]
    fn dictionary_limit_is_per_field_and_duplicate_slots_fail_closed() {
        let mut items: Vec<_> = (0..MAX_ITEMS).map(|n| number(n as f64)).collect();
        let fields = [field("First", &items), field("Second", &items)];
        assert_eq!(
            admit_cache(&local(MAX_ITEMS, &fields))
                .unwrap()
                .unique_shared_items,
            2 * MAX_ITEMS
        );
        items.push(number(-1.0));
        assert_eq!(
            admit_cache(&local(MAX_ITEMS + 1, &[field("Over", &items)])),
            Err(CacheError::SharedItems)
        );
        let repeated = [number(0.0), number(1.0), number(-0.0)];
        assert_eq!(
            admit_cache(&local(3, &[field("Duplicate", &repeated)])),
            Err(CacheError::SharedItems)
        );
    }

    #[test]
    fn checks_names_before_trimming_and_refuses_ambiguous_headers() {
        let limit = "é".repeat(MAX_FIELD_NAME_BYTES / 2);
        assert!(admit_cache(&local(0, &[field(&limit, &[])])).is_ok());
        for name in ["", "  ", &format!("{limit}a"), "Field\u{ffff}"] {
            assert_eq!(
                admit_cache(&local(0, &[field(name, &[])])),
                Err(CacheError::FieldName)
            );
        }
        for bad in [
            '\0', '\t', '\n', '\r', '\u{7f}', '\u{85}', '\u{061c}', '\u{200e}', '\u{200f}',
            '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            let name = format!("Private{bad}");
            assert_eq!(
                admit_cache(&local(0, &[field(&name, &[])])),
                Err(CacheError::FieldName)
            );
        }
        let fields = [field("Étage", &[]), field(" étage ", &[])];
        assert_eq!(admit_cache(&local(0, &fields)), Err(CacheError::FieldName));
    }

    #[test]
    fn tabs_and_line_breaks_are_valid_in_text_items_only() {
        for text in ["a\tb", "a\nb", "a\rb", "a\r\nb"] {
            let items = [Item::new(CellValue::Text(text.into())).unwrap()];
            assert!(admit_cache(&local(1, &[field("Field", &items)])).is_ok());
            assert_eq!(
                admit_cache(&local(1, &[field(text, &items)])),
                Err(CacheError::FieldName)
            );
        }
        for text in [
            "a\u{7f}b",
            "a\u{85}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{202e}b",
        ] {
            let items = [Item::new(CellValue::Text(text.into())).unwrap()];
            assert_eq!(
                admit_cache(&local(1, &[field("Field", &items)])),
                Err(CacheError::ItemText)
            );
        }
    }

    #[test]
    fn charges_dictionary_text_across_fields_even_when_storage_is_shared() {
        let items: Vec<_> = ('a'..='h')
            .map(|c| Item::new(CellValue::Text(c.to_string().repeat(16_384))).unwrap())
            .collect();
        let names: Vec<_> = (0..MAX_FIELDS).map(|n| format!("F{n}")).collect();
        let mut fields: Vec<_> = names.iter().map(|name| field(name, &items)).collect();
        assert_eq!(fields.len() * items.len() * 16_384, MAX_XML_BYTES);
        assert!(admit_cache(&local(9, &fields)).is_ok());
        let mut extra = items.clone();
        extra.push(Item::new(CellValue::Text("x".into())).unwrap());
        fields.last_mut().unwrap().shared_items = &extra;
        assert_eq!(admit_cache(&local(9, &fields)), Err(CacheError::ItemText));
    }

    #[test]
    fn refusal_contains_no_cell_or_header_data() {
        let items = [Item::new(CellValue::Text("private value\u{202e}".into())).unwrap()];
        let fields = [field("private header", &items)];
        let error = admit_cache(&local(1, &fields)).unwrap_err();
        assert_eq!(format!("{error:?}"), "ItemText");
    }
}
