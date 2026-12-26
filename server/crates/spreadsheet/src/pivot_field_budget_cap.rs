//! Preflight one SpreadsheetML pivot table before expanding its fields.
//!
//! The package reader supplies resolved, same-revision cache bindings. This
//! guard accepts physical worksheet columns only. It never follows links,
//! evaluates formulas, or treats a cached result as fresh. Record validation,
//! refresh and destination bounds still belong to the normal pivot reader.

#![forbid(unsafe_code)]

use roxmltree::{Document, Node, ParsingOptions};

use crate::pivot::{MAX_FIELDS, MAX_ITEMS, MAX_PIVOTS, MAX_RECORDS, MAX_XML_BYTES};
use crate::pivot_aggregator::MAX_CELLS;
use crate::pivot_cache_cap::CacheSource;
use crate::pivot_refresh_budget::ConnectionFlags;
use crate::xml::{attr_value, rel_id, start_tag_slice, MAIN_NS, OFFICE_REL_NS};
use crate::CellAddr;

/// Row, column and page dimensions share this limit.
pub const MAX_AXIS_FIELDS: usize = 16;
pub const MAX_DATA_FIELDS: usize = 32;
pub const MAX_CELL_EVALS: usize = MAX_CELLS;
pub const MAX_XML_DEPTH: usize = 32;
const MAX_NODES: u32 = 131_072;
const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];
const STATE: &str = "urn:setjoin:spreadsheet:pivot:1";

/// One workbook cache entry. The ID comes from workbook.xml, never a part
/// filename. Only mark complete after resolving both the workbook and table
/// links to the same cache, checking all relationships and measuring the
/// entire unfiltered worksheet source. Do not derive these bounds from XML
/// count attributes. No Debug implementation exposes the source.
#[derive(Clone, Copy)]
pub struct ResolvedCache<'a> {
    pub cache_id: u32,
    pub definition_xml: &'a str,
    pub source: CacheSource,
    pub connections: ConnectionFlags,
    pub complete: bool,
    /// Local records relationship, if the cache stores records.
    pub records_id: Option<&'a str>,
    pub sheet: &'a str,
    /// Inclusive range, including the header.
    pub range: (CellAddr, CellAddr),
    /// One cardinality per physical column, including the blank bucket.
    pub unique_items_per_field: &'a [usize],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PivotFieldBudget {
    pub fields: usize,
    pub row_fields: usize,
    pub column_fields: usize,
    pub page_fields: usize,
    pub data_fields: usize,
    pub cell_evals: usize,
}

/// Only fixed categories cross the boundary, including for XML errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    XmlLimit,
    InvalidXml,
    Unsupported,
    CacheReference,
    UnsafeSource,
    InvalidName,
    FieldCount,
    AxisCount,
    InvalidIndex,
    CountMismatch,
    CellEvals,
}

type Result<T> = std::result::Result<T, Error>;

/// Charge every Cartesian intersection across all pages and measures, plus
/// row and column prefixes (subtotals and grand totals). Hidden items count.
pub fn admit_pivot_fields(
    table_xml: &str,
    caches: &[ResolvedCache<'_>],
) -> Result<PivotFieldBudget> {
    if !(1..=MAX_PIVOTS).contains(&caches.len()) {
        return Err(Error::CacheReference);
    }
    let table_doc = parse(table_xml)?;
    let table = table_doc.root_element();
    if !table.has_tag_name((MAIN_NS, "pivotTableDefinition")) {
        return Err(Error::InvalidXml);
    }
    let id = number(table, "cacheId").map_err(|_| Error::CacheReference)?;
    let mut matches = caches.iter().filter(|c| c.cache_id == id);
    let cache = matches.next().ok_or(Error::CacheReference)?;
    if matches.next().is_some() || !cache.complete {
        return Err(Error::CacheReference);
    }
    let flags = cache.connections;
    if cache.source != CacheSource::Worksheet
        || flags.external_source
        || flags.has_connection
        || flags.external_relationship
        || flags.external_refresh
    {
        return Err(Error::UnsafeSource);
    }

    let mut fields = [Field::default(); MAX_FIELDS];
    let fields = fields
        .get_mut(..cache.unique_items_per_field.len())
        .filter(|s| !s.is_empty())
        .ok_or(Error::FieldCount)?;
    check_cache(cache, fields)?;
    check_table(table, fields)
}

// roxmltree 0.21 only recognizes a literal space after "<?xml". Validate
// the declaration separately so every XML 1.0 S separator works.
fn declaration(pi: &str) -> Result<()> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::InvalidXml)?;
    for key in ["version", "encoding", "standalone"] {
        let trimmed = rest.trim_start_matches(XML_S);
        if key != "version" && !trimmed.starts_with(key) {
            continue;
        }
        if trimmed.len() == rest.len() {
            return Err(Error::InvalidXml);
        }
        let quoted = trimmed
            .strip_prefix(key)
            .and_then(|s| s.trim_start_matches(XML_S).strip_prefix('='))
            .ok_or(Error::InvalidXml)?
            .trim_start_matches(XML_S);
        let quote = quoted
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (value, tail) = quoted
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(Error::InvalidXml)?;
        match key {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("UTF-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidXml),
        }
        rest = tail;
    }
    if !rest.trim_start_matches(XML_S).is_empty() {
        return Err(Error::InvalidXml);
    }
    Ok(())
}

fn forbidden_text(c: char) -> bool {
    !XML_S.contains(&c) && unsafe_character(c)
}

// Reject invalid scalars before roxmltree can replace them with U+FFFD.
// Comments and CDATA are literal and never pass through this scanner.
fn check_char_refs(mut value: &str, attribute: bool) -> Result<()> {
    while let Some((_, after)) = value.split_once("&#") {
        let (number, tail) = after.split_once(';').ok_or(Error::InvalidXml)?;
        let scalar = match number.strip_prefix('x') {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => number.parse::<u32>(),
        };
        let c = scalar
            .ok()
            .and_then(char::from_u32)
            .ok_or(Error::InvalidXml)?;
        if forbidden_text(c) || (attribute && c.is_control()) {
            return Err(Error::InvalidXml);
        }
        value = tail;
    }
    Ok(())
}

// Namespace declarations are absent from attributes(). Scan quoted values
// so embedded '=' and '>' cannot hide a second declaration.
fn check_header(mut header: &str) -> Result<()> {
    let mut default_ns = false;
    while let Some((key, after)) = header.split_once('=') {
        let name = key
            .split_ascii_whitespace()
            .next_back()
            .ok_or(Error::InvalidXml)?;
        let mut chars = after.trim_start_matches(XML_S).chars();
        let quote = chars
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(Error::InvalidXml)?;
        let (raw, tail) = chars.as_str().split_once(quote).ok_or(Error::InvalidXml)?;
        if name == "xmlns" {
            if default_ns {
                return Err(Error::InvalidXml);
            }
            default_ns = true;
        }
        if name.starts_with("xmlns:") && (name == "xmlns:xmlns" || raw.is_empty()) {
            return Err(Error::InvalidXml);
        }
        let namespace = name == "xmlns" || name.starts_with("xmlns:");
        if namespace && raw.contains(['\t', '\r', '\n']) {
            return Err(Error::InvalidXml);
        }
        // Only shared strings may contain escaped tabs or line breaks.
        // shape() knows the element and applies that restriction after decoding.
        check_char_refs(raw, namespace)?;
        header = tail;
    }
    Ok(())
}

// Bound recursive descent and the parser's initial delimiter-based allocations.
fn preflight(xml: &str) -> Result<&str> {
    if xml.len() > MAX_XML_BYTES
        || xml.matches('<').count() > MAX_NODES as usize
        || xml.matches('=').count() > 262_144
        || xml.matches("xmlns").count() > 128
    {
        return Err(Error::XmlLimit);
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if xml.chars().any(forbidden_text) {
        return Err(Error::InvalidXml);
    }
    let mut content = xml;
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some((before, tag)) = rest.split_once('<') {
        check_char_refs(before, false)?;
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidXml)?.1;
        } else if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            rest = cdata.split_once("]]>").ok_or(Error::InvalidXml)?.1;
        } else if let Some(instruction) = tag.strip_prefix('?') {
            let (pi, tail) = instruction.split_once("?>").ok_or(Error::InvalidXml)?;
            if rest.len() != xml.len() || !before.is_empty() {
                return Err(Error::InvalidXml);
            }
            declaration(pi)?;
            content = tail;
            rest = tail;
        } else {
            if tag.starts_with('!') {
                return Err(Error::InvalidXml);
            }
            let header = start_tag_slice(rest, before.len()).ok_or(Error::InvalidXml)?;
            if header.len() > 16_384 || header.matches('=').count() > 128 {
                return Err(Error::XmlLimit);
            }
            check_header(header)?;
            if header.starts_with("</") {
                depth = depth.checked_sub(1).ok_or(Error::InvalidXml)?;
            } else if depth >= MAX_XML_DEPTH {
                return Err(Error::XmlLimit);
            } else if !header.ends_with("/>") {
                depth = depth.checked_add(1).ok_or(Error::XmlLimit)?;
            }
            rest = rest
                .strip_prefix(before)
                .and_then(|s| s.strip_prefix(header))
                .ok_or(Error::InvalidXml)?;
        }
    }
    if depth != 0 {
        return Err(Error::InvalidXml);
    }
    Ok(content)
}

fn parse(xml: &str) -> Result<Document<'_>> {
    let doc = Document::parse_with_options(
        preflight(xml)?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
            entity_resolver: None,
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    for node in doc.descendants() {
        if node.is_element() && node.ancestors().filter(Node::is_element).count() > MAX_XML_DEPTH {
            return Err(Error::XmlLimit);
        }
        if node.is_pi()
            || (node.is_text()
                && !node
                    .text()
                    .unwrap_or_default()
                    .trim_matches(XML_S)
                    .is_empty())
        {
            return Err(Error::Unsupported);
        }
    }
    Ok(doc)
}

fn unsafe_character(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{fffe}' | '\u{ffff}' | '\u{e0000}'..='\u{e007f}')
}

fn check_name(name: &str) -> Result<()> {
    // This profile does not decode SpreadsheetML _xHHHH_ escapes. Refuse
    // ambiguous identifiers before a later decoder can introduce controls
    // or external-reference delimiters.
    if name.len() > 1024
        || name.trim().is_empty()
        || name.chars().any(unsafe_character)
        || name.as_bytes().windows(7).any(|w| {
            matches!(w, [b'_', b'x' | b'X', digits @ .., b'_'] if digits.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn children<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

fn optional<'a, 'i>(node: Node<'a, 'i>, tag: &str) -> Result<Option<Node<'a, 'i>>> {
    let mut found = children(node).filter(|n| n.has_tag_name((MAIN_NS, tag)));
    let first = found.next();
    if found.next().is_some() {
        return Err(Error::CountMismatch);
    }
    Ok(first)
}

fn one<'a, 'i>(node: Node<'a, 'i>, tag: &str) -> Result<Node<'a, 'i>> {
    optional(node, tag)?.ok_or(Error::CountMismatch)
}

fn number(node: Node<'_, '_>, key: &str) -> Result<u32> {
    attr_value(node, key)
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse().ok())
        .ok_or(Error::InvalidIndex)
}

fn index(node: Node<'_, '_>, key: &str) -> Result<usize> {
    usize::try_from(number(node, key)?).map_err(|_| Error::InvalidIndex)
}

fn check_count(node: Node<'_, '_>, key: &str, actual: usize) -> Result<()> {
    if node.has_attribute(key) && index(node, key)? != actual {
        return Err(Error::CountMismatch);
    }
    Ok(())
}

// Restrict both attributes and children. In particular a namespaced lookalike
// or an unexpected connection attribute cannot be skipped by a local lookup.
fn shape(node: Node<'_, '_>, attrs: &[&str], tags: &[&str]) -> Result<()> {
    for attr in node.attributes() {
        if node.has_tag_name((MAIN_NS, "pivotCacheDefinition"))
            && attr.namespace() == Some(OFFICE_REL_NS)
            && attr.name() == "id"
        {
            continue;
        }
        if attr.namespace().is_some() || !attrs.contains(&attr.name()) {
            return Err(Error::Unsupported);
        }
        let multiline = attr.name() == "v" && node.has_tag_name((MAIN_NS, "s"));
        // XML normalizes literal tabs and newlines before returning the value.
        let raw = node
            .document()
            .input_text()
            .get(attr.range_value())
            .ok_or(Error::InvalidXml)?;
        if raw.contains(['\t', '\r', '\n'])
            || attr.value().chars().any(|c| match c {
                '\t' | '\r' | '\n' => !multiline,
                _ => unsafe_character(c),
            })
        {
            return Err(Error::InvalidName);
        }
        if matches!(
            attr.name(),
            "name" | "caption" | "dataCaption" | "field" | "cap"
        ) {
            check_name(attr.value())?;
        }
    }
    if children(node).any(|n| {
        n.tag_name().namespace() != node.tag_name().namespace()
            || !tags.contains(&n.tag_name().name())
    }) {
        return Err(Error::Unsupported);
    }
    Ok(())
}

fn list(node: Node<'_, '_>, tags: &[&str], cap: usize, error: Error) -> Result<usize> {
    shape(node, &["count"], tags)?;
    let count = children(node).count();
    if count > cap {
        return Err(error);
    }
    check_count(node, "count", count)?;
    Ok(count)
}

#[derive(Clone, Copy, Default)]
struct Field {
    cardinality: usize,
    shared_items: usize,
    items: usize,
    axis: Option<&'static str>,
    measure: bool,
}

fn local_range(node: Node<'_, '_>) -> Result<(CellAddr, CellAddr)> {
    let reference = attr_value(node, "ref").ok_or(Error::UnsafeSource)?;
    if reference.len() > 21 || reference.chars().any(char::is_whitespace) {
        return Err(Error::UnsafeSource);
    }
    crate::table::parse_a1_range(reference, "pivot").map_err(|_| Error::UnsafeSource)
}

fn check_cache(cache: &ResolvedCache<'_>, fields: &mut [Field]) -> Result<()> {
    let doc = parse(cache.definition_xml)?;
    let root = doc.root_element();
    if !root.has_tag_name((MAIN_NS, "pivotCacheDefinition"))
        || rel_id(root) != cache.records_id
        || cache.records_id.is_some_and(|id| {
            id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
    {
        return Err(Error::CacheReference);
    }
    shape(
        root,
        &[
            "recordCount",
            "refreshOnLoad",
            "invalid",
            "saveData",
            "createdVersion",
            "refreshedVersion",
            "minRefreshableVersion",
            "enableRefresh",
            "missingItemsLimit",
        ],
        &["cacheSource", "cacheFields"],
    )?;
    let source = one(root, "cacheSource")?;
    shape(source, &["type"], &["worksheetSource"])?;
    let ws = one(source, "worksheetSource")?;
    shape(ws, &["sheet", "ref"], &[])?;
    let sheet = attr_value(ws, "sheet").ok_or(Error::UnsafeSource)?;
    check_name(sheet)?;
    if attr_value(source, "type") != Some("worksheet")
        || crate::validate_sheet_name(sheet).is_err()
        || sheet.contains(['|', '!'])
        || sheet.trim_start().starts_with('=')
        || cache.sheet.len() > 124
        || !crate::formula::sheet_names_equal(sheet, cache.sheet)
        || local_range(ws)? != cache.range
    {
        return Err(Error::UnsafeSource);
    }
    let (start, end) = cache.range;
    let rows = end
        .row()
        .checked_sub(start.row())
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n <= MAX_RECORDS)
        .ok_or(Error::UnsafeSource)?;
    let width = end
        .column()
        .checked_sub(start.column())
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok());
    if width != Some(fields.len()) || rows.checked_mul(fields.len()).is_none_or(|n| n > MAX_CELLS) {
        return Err(Error::UnsafeSource);
    }
    check_count(root, "recordCount", rows)?;
    let columns = one(root, "cacheFields")?;
    if list(columns, &["cacheField"], MAX_FIELDS, Error::FieldCount)? != fields.len() {
        return Err(Error::FieldCount);
    }
    for ((column, field), &unique) in children(columns)
        .zip(fields)
        .zip(cache.unique_items_per_field)
    {
        shape(
            column,
            &["name", "caption", "numFmtId", "databaseField"],
            &["sharedItems"],
        )?;
        if !column.has_attribute("name")
            || !matches!(
                attr_value(column, "databaseField"),
                None | Some("1" | "true")
            )
        {
            return Err(Error::Unsupported);
        }
        if unique > MAX_ITEMS || unique > rows || (rows != 0 && unique == 0) {
            return Err(Error::CountMismatch);
        }
        field.cardinality = unique.max(1);
        if let Some(shared) = optional(column, "sharedItems")? {
            shape(
                shared,
                &[
                    "count",
                    "containsNumber",
                    "containsBlank",
                    "containsString",
                    "containsDate",
                    "containsNonDate",
                    "containsMixedTypes",
                    "containsSemiMixedTypes",
                    "containsInteger",
                    "minValue",
                    "maxValue",
                    "minDate",
                    "maxDate",
                    "longText",
                ],
                &["s", "b", "n", "m", "d", "e"],
            )?;
            let count = children(shared).count();
            check_count(shared, "count", count)?;
            if count > MAX_ITEMS || count > rows {
                return Err(Error::CountMismatch);
            }
            for item in children(shared) {
                shape(item, &["v"], &[])?;
            }
            // Stale dictionaries may be larger than the live domain.
            field.shared_items = count;
            field.cardinality = field.cardinality.max(count);
        }
    }
    Ok(())
}

fn table_shape(table: Node<'_, '_>) -> Result<()> {
    shape(
        table,
        &[
            "cacheId",
            "name",
            "dataCaption",
            "rowGrandTotals",
            "colGrandTotals",
            "dataOnRows",
            "dataPosition",
            "createdVersion",
            "updatedVersion",
            "minRefreshableVersion",
            "useAutoFormatting",
            "compact",
            "compactData",
            "outline",
            "outlineData",
            "gridDropZones",
        ],
        &[
            "location",
            "pivotFields",
            "rowFields",
            "colFields",
            "pageFields",
            "dataFields",
            "rowItems",
            "colItems",
            "pivotTableStyleInfo",
            "extLst",
        ],
    )?;
    if let Some(location) = optional(table, "location")? {
        local_range(location)?;
        shape(
            location,
            &[
                "ref",
                "firstHeaderRow",
                "firstDataRow",
                "firstDataCol",
                "rowPageCount",
                "colPageCount",
            ],
            &[],
        )?;
    }
    if let Some(style) = optional(table, "pivotTableStyleInfo")? {
        shape(
            style,
            &[
                "name",
                "showRowHeaders",
                "showColHeaders",
                "showRowStripes",
                "showColStripes",
                "showLastColumn",
            ],
            &[],
        )?;
    }
    if let Some(ext) = optional(table, "extLst")? {
        check_state(ext)?;
    }
    Ok(())
}

fn check_table(table: Node<'_, '_>, fields: &mut [Field]) -> Result<PivotFieldBudget> {
    table_shape(table)?;
    let pivots = one(table, "pivotFields")?;
    if list(pivots, &["pivotField"], MAX_FIELDS, Error::FieldCount)? != fields.len() {
        return Err(Error::FieldCount);
    }

    let data = one(table, "dataFields")?;
    let data_fields = list(data, &["dataField"], MAX_DATA_FIELDS, Error::AxisCount)?;
    if data_fields == 0 {
        return Err(Error::AxisCount);
    }
    for measure in children(data) {
        shape(measure, &["name", "fld", "subtotal", "numFmtId"], &[])?;
        // Different measures may summarize the same field. Charge each one.
        indexed(fields, measure, "fld")?.measure = true;
    }
    for (pivot, field) in children(pivots).zip(fields.iter_mut()) {
        shape(
            pivot,
            &[
                "name",
                "axis",
                "dataField",
                "showAll",
                "multipleItemSelectionAllowed",
                "defaultSubtotal",
                "compact",
                "outline",
                "sortType",
                "numFmtId",
            ],
            &["items"],
        )?;
        if let Some(items) = optional(pivot, "items")? {
            field.items = list(items, &["item"], MAX_ITEMS + 16, Error::FieldCount)?;
            for item in children(items) {
                shape(item, &["x", "t", "h", "n", "s", "sd"], &[])?;
                if item.has_attribute("x") {
                    if index(item, "x")? >= field.shared_items {
                        return Err(Error::InvalidIndex);
                    }
                } else if !item.has_attribute("t") {
                    return Err(Error::InvalidIndex);
                }
            }
            field.cardinality = field.cardinality.max(field.items);
        }
    }
    let rows = axis(table, fields, "rowFields", "axisRow")?;
    let cols = axis(table, fields, "colFields", "axisCol")?;
    let pages = axis(table, fields, "pageFields", "axisPage")?;
    if rows
        .count
        .checked_add(cols.count)
        .and_then(|n| n.checked_add(pages.count))
        .is_none_or(|n| n > MAX_AXIS_FIELDS)
        || (rows.values && cols.values)
    {
        return Err(Error::AxisCount);
    }
    for (pivot, field) in children(pivots).zip(fields.iter()) {
        if attr_value(pivot, "axis")
            .is_some_and(|a| Some(a) != field.axis && !(a == "axisValues" && field.measure))
            || match attr_value(pivot, "dataField") {
                None => false,
                Some("1" | "true") => !field.measure,
                Some("0" | "false") => field.measure,
                _ => true,
            }
        {
            return Err(Error::InvalidIndex);
        }
    }

    // -2 is the synthetic Values axis. Serialized row/col item lists may
    // already include its multiplier. Never multiply by the measures twice.
    let on_rows = match attr_value(table, "dataOnRows") {
        Some("1" | "true") if !cols.values => true,
        Some("0" | "false") if !rows.values => false,
        None => rows.values,
        _ => return Err(Error::InvalidIndex),
    };
    let height = product(rows.paths, if on_rows { data_fields } else { 1 })?
        .max(axis_items(table, "rowItems")?);
    let width = product(cols.paths, if on_rows { 1 } else { data_fields })?
        .max(axis_items(table, "colItems")?);
    let cell_evals = product(product(height, width)?, pages.paths)?;
    Ok(PivotFieldBudget {
        fields: fields.len(),
        row_fields: rows.count,
        column_fields: cols.count,
        page_fields: pages.count,
        data_fields,
        cell_evals,
    })
}

fn indexed<'a>(fields: &'a mut [Field], node: Node<'_, '_>, key: &str) -> Result<&'a mut Field> {
    fields.get_mut(index(node, key)?).ok_or(Error::InvalidIndex)
}

fn product(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b)
        .filter(|&n| n <= MAX_CELL_EVALS)
        .ok_or(Error::CellEvals)
}

struct Axis {
    count: usize,
    paths: usize,
    values: bool,
}

fn axis(table: Node<'_, '_>, fields: &mut [Field], tag: &str, name: &'static str) -> Result<Axis> {
    let mut axis = Axis {
        count: 0,
        paths: 1,
        values: false,
    };
    let Some(container) = optional(table, tag)? else {
        return Ok(axis);
    };
    let page = tag == "pageFields";
    let (child, key) = if page {
        ("pageField", "fld")
    } else {
        ("field", "x")
    };
    list(container, &[child], MAX_AXIS_FIELDS, Error::AxisCount)?;
    let mut prefix = 1;
    for node in children(container) {
        if page {
            shape(node, &["fld", "item", "hier", "name", "cap"], &[])?;
            if !matches!(attr_value(node, "hier"), None | Some("-1")) {
                return Err(Error::Unsupported);
            }
        } else {
            shape(node, &["x"], &[])?;
            if attr_value(node, "x") == Some("-2") {
                if axis.values {
                    return Err(Error::InvalidIndex);
                }
                axis.values = true;
                continue;
            }
        }
        let field = indexed(fields, node, key)?;
        if field.axis.replace(name).is_some()
            || (page && node.has_attribute("item") && index(node, "item")? >= field.items)
        {
            return Err(Error::InvalidIndex);
        }
        axis.count = axis.count.checked_add(1).ok_or(Error::AxisCount)?;
        prefix = product(prefix, field.cardinality)?;
        axis.paths = if page {
            prefix
        } else {
            axis.paths
                .checked_add(prefix)
                .filter(|&n| n <= MAX_CELL_EVALS)
                .ok_or(Error::CellEvals)?
        };
    }
    Ok(axis)
}

fn axis_items(table: Node<'_, '_>, tag: &str) -> Result<usize> {
    let Some(items) = optional(table, tag)? else {
        return Ok(0);
    };
    let count = list(items, &["i"], MAX_CELL_EVALS, Error::CellEvals)?;
    for item in children(items) {
        shape(item, &["i", "t", "r"], &["x"])?;
        for x in children(item) {
            shape(x, &["v"], &[])?;
        }
    }
    Ok(count)
}

// Only the local C06 selection extension is inert for this profile.
fn check_state(list: Node<'_, '_>) -> Result<()> {
    shape(list, &[], &["ext"])?;
    let ext = one(list, "ext")?;
    let mut payload = children(ext);
    let state = payload.next().ok_or(Error::Unsupported)?;
    if ext.attributes().len() != 1
        || attr_value(ext, "uri") != Some(STATE)
        || payload.next().is_some()
        || !state.has_tag_name((STATE, "state"))
    {
        return Err(Error::Unsupported);
    }
    shape(state, &["version", "fingerprint"], &["filter", "slicer"])?;
    for selection in children(state) {
        shape(
            selection,
            &["field", "mode"],
            &["s", "n", "b", "e", "m", "serial"],
        )?;
        for item in children(selection) {
            shape(item, &["v"], &[])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: &str = r#"<rowFields count="1"><field x="0"/></rowFields>"#;
    const LAYOUT: &str = r#"<rowFields><field x="0"/></rowFields>
        <colFields><field x="1"/><field x="-2"/></colFields>
        <pageFields><pageField fld="2" hier="-1"/></pageFields>"#;

    fn table(width: usize, layout: &str, measures: usize) -> String {
        let fields = "<pivotField/>".repeat(width);
        let data = r#"<dataField fld="0" name="Private field"/>"#.repeat(measures);
        format!(
            r#"<pivotTableDefinition xmlns="{MAIN_NS}" name="Private table" cacheId="1">
            <pivotFields count="{width}">{fields}</pivotFields>{layout}
            <dataFields count="{measures}">{data}</dataFields></pivotTableDefinition>"#
        )
    }

    fn definition(width: usize, rows: u32) -> String {
        let end = CellAddr::new(rows + 1, width as u32).unwrap();
        let fields: String = (0..width)
            .map(|i| format!(r#"<cacheField name="Header{i}"/>"#))
            .collect();
        format!(
            r#"<pivotCacheDefinition xmlns="{MAIN_NS}" xmlns:r="{OFFICE_REL_NS}" r:id="rId1" recordCount="{rows}">
            <cacheSource type="worksheet"><worksheetSource sheet="Private sheet" ref="A1:{end}"/></cacheSource>
            <cacheFields count="{width}">{fields}</cacheFields></pivotCacheDefinition>"#
        )
    }

    fn binding<'a>(xml: &'a str, rows: u32, counts: &'a [usize]) -> ResolvedCache<'a> {
        ResolvedCache {
            cache_id: 1,
            definition_xml: xml,
            complete: true,
            source: CacheSource::Worksheet,
            connections: ConnectionFlags {
                external_source: false,
                has_connection: false,
                external_relationship: false,
                external_refresh: false,
            },
            records_id: Some("rId1"),
            sheet: "Private sheet",
            range: (
                CellAddr::new(1, 1).unwrap(),
                CellAddr::new(rows + 1, counts.len() as u32).unwrap(),
            ),
            unique_items_per_field: counts,
        }
    }

    #[test]
    fn admits_the_crates_range_pivot_with_local_records() -> crate::Result<()> {
        use crate::pivot::{package, PivotDefinition, PivotSource};
        use crate::{CellValue, TotalsRowFunction, Workbook};
        let mut book = Workbook::with_sheet_name("Private sheet")?;
        book.add_sheet("Report")?;
        for (address, value) in [("A1", "Region"), ("B1", "Amount"), ("A2", "East")] {
            book.set_cell_value(
                0,
                CellAddr::from_a1(address)?,
                CellValue::Text(value.into()),
            )?;
        }
        book.set_cell_value(0, CellAddr::from_a1("B2")?, CellValue::Number(42.0))?;
        let source = PivotSource::Range {
            sheet: "Private sheet".into(),
            start: CellAddr::from_a1("A1")?,
            end: CellAddr::from_a1("B2")?,
        };
        let mut def = PivotDefinition::new("Totals", source, "Report", CellAddr::from_a1("A1")?);
        def.rows.push("Region".into());
        def.values.push(("Amount".into(), TotalsRowFunction::Sum));
        book.add_pivot(def)?;
        book.refresh_pivot("Totals")?;
        let mut parts = Vec::new();
        package::write(&book, &mut parts)?;
        let part = |path: &str| {
            let (_, bytes) = parts.iter().find(|(name, _)| name == path).unwrap();
            std::str::from_utf8(bytes).unwrap()
        };
        let cache = binding(part("xl/pivotCache/pivotCacheDefinition1.xml"), 1, &[1, 1]);
        let report = admit_pivot_fields(part("xl/pivotTables/pivotTable1.xml"), &[cache]).unwrap();
        assert_eq!(
            (report.fields, report.row_fields, report.data_fields),
            (2, 1, 1)
        );
        Ok(())
    }

    #[test]
    fn charges_prefixes_pages_repeat_measures_and_serialized_axes() {
        let cache = definition(3, 20);
        let input = binding(&cache, 20, &[2, 3, 5]);
        let xml = table(3, LAYOUT, 2);
        assert_eq!(
            admit_pivot_fields(&xml, &[input]),
            Ok(PivotFieldBudget {
                fields: 3,
                row_fields: 1,
                column_fields: 1,
                page_fields: 1,
                data_fields: 2,
                cell_evals: 3 * 4 * 5 * 2
            })
        );
        let layout = r#"<rowFields><field x="0"/><field x="1"/></rowFields>"#;
        assert_eq!(
            admit_pivot_fields(&table(3, layout, 1), &[input])
                .unwrap()
                .cell_evals,
            1 + 2 + 6
        );
        let expanded = format!("{LAYOUT}<rowItems>{}</rowItems>", "<i/>".repeat(10));
        assert_eq!(
            admit_pivot_fields(&table(3, &expanded, 2), &[input])
                .unwrap()
                .cell_evals,
            400
        );
    }

    #[test]
    fn exact_cartesian_limit_and_overflow() {
        let cache = definition(3, 1000);
        let xml = table(3, LAYOUT, 2);
        let run = |counts: &[usize]| admit_pivot_fields(&xml, &[binding(&cache, 1000, counts)]);
        assert_eq!(run(&[99, 49, 50]).unwrap().cell_evals, MAX_CELL_EVALS);
        assert_eq!(run(&[99, 49, 51]), Err(Error::CellEvals));
        assert_eq!(run(&[1000, 1000, 1000]), Err(Error::CellEvals));
        assert_eq!(product(usize::MAX, 2), Err(Error::CellEvals));
        assert_eq!(run(&[usize::MAX, 1, 1]), Err(Error::CountMismatch));
    }

    #[test]
    fn counts_real_fields_and_caps_each_axis_and_their_sum() {
        let cache = definition(MAX_FIELDS, 1);
        let input = binding(&cache, 1, &[1; MAX_FIELDS]);
        let run = |layout: &str, n| admit_pivot_fields(&table(MAX_FIELDS, layout, n), &[input]);
        assert!(run("", MAX_DATA_FIELDS).is_ok());
        assert_eq!(run("", MAX_DATA_FIELDS + 1), Err(Error::AxisCount));
        assert_eq!(run("", 0), Err(Error::AxisCount));
        assert_eq!(
            admit_pivot_fields(&table(MAX_FIELDS + 1, "", 1), &[input]),
            Err(Error::FieldCount)
        );
        for (tag, item) in [
            ("rowFields", "field x"),
            ("colFields", "field x"),
            ("pageFields", "pageField fld"),
        ] {
            let axis = |n| {
                let entries: String = (0..n).map(|i| format!(r#"<{item}="{i}"/>"#)).collect();
                format!("<{tag}>{entries}</{tag}>")
            };
            assert!(run(&axis(MAX_AXIS_FIELDS), 1).is_ok());
            assert_eq!(run(&axis(MAX_AXIS_FIELDS + 1), 1), Err(Error::AxisCount));
        }
        let row: String = (0..MAX_AXIS_FIELDS)
            .map(|i| format!(r#"<field x="{i}"/>"#))
            .collect();
        let layout = format!(
            r#"<rowFields>{row}</rowFields><pageFields><pageField fld="16"/></pageFields>"#
        );
        assert_eq!(run(&layout, 1), Err(Error::AxisCount));
    }

    #[test]
    fn rejects_ambiguous_indexes_foreign_elements_and_forged_counts() {
        let cache = definition(3, 5);
        let input = binding(&cache, 5, &[1, 2, 3]);
        let xml = table(3, ROW, 1);
        for bad in [
            xml.replace(ROW, &ROW.repeat(2)),
            xml.replace("count=\"3\"", "count=\"1\""),
            xml.replace("count=\"1\"", "count=\"0\""),
            xml.replace("fld=\"0\"", "fld=\"4294967296\""),
            xml.replace("x=\"0\"", "x=\"3\""),
            xml.replace("<pivotField/>", "<pivotField xmlns='urn:wrong'/>"),
            xml.replace("<pivotField/>", "<pivotField axis='axisPage'/>"),
            table(
                3,
                r#"<rowFields><field x="-2"/><field x="-2"/></rowFields>"#,
                2,
            ),
            table(
                3,
                r#"<rowFields><field x="1"/></rowFields><pageFields><pageField fld="1"/></pageFields>"#,
                1,
            ),
            table(3, r#"<pageFields><pageField fld="-2"/></pageFields>"#, 1),
        ] {
            assert!(admit_pivot_fields(&bad, &[input]).is_err());
        }
    }

    #[test]
    fn cache_links_must_resolve_uniquely_and_completely() {
        let xml = table(1, ROW, 1);
        let cache = definition(1, 2);
        let input = binding(&cache, 2, &[2]);
        let other = ResolvedCache {
            cache_id: 2,
            ..input
        };
        assert!(admit_pivot_fields(&xml, &[other, input]).is_ok());
        for set in [&[][..], &[other], &[input, input], &[input; MAX_PIVOTS + 1]] {
            assert_eq!(admit_pivot_fields(&xml, set), Err(Error::CacheReference));
        }
        for bad in [
            ResolvedCache {
                complete: false,
                ..input
            },
            ResolvedCache {
                records_id: None,
                ..input
            },
            ResolvedCache {
                sheet: "Elsewhere",
                ..input
            },
            binding(&cache, 3, &[2]),
        ] {
            assert!(admit_pivot_fields(&xml, &[bad]).is_err());
        }
        for source in [
            CacheSource::Table,
            CacheSource::Unknown,
            CacheSource::Olap,
            CacheSource::Odbc,
            CacheSource::External,
        ] {
            assert_eq!(
                admit_pivot_fields(&xml, &[ResolvedCache { source, ..input }]),
                Err(Error::UnsafeSource)
            );
        }
        for i in 0..4 {
            let connections = ConnectionFlags {
                external_source: i == 0,
                has_connection: i == 1,
                external_relationship: i == 2,
                external_refresh: i == 3,
            };
            assert_eq!(
                admit_pivot_fields(
                    &xml,
                    &[ResolvedCache {
                        connections,
                        ..input
                    }]
                ),
                Err(Error::UnsafeSource)
            );
        }
    }

    #[test]
    fn rejects_external_providers_disguised_as_local_and_redacts_names() {
        let xml = table(1, ROW, 1);
        let cache = definition(1, 2);
        for bad in [
            cache.replace("type=\"worksheet\"", "type='external'"),
            cache.replace("type=", "connectionId='0' type="),
            cache.replace("<worksheetSource", "<worksheetSource r:id='rId1'"),
            cache.replace("<cacheSource", "<cacheSource olap='1'"),
            cache.replace("<cacheFields", "<ddeLink/><cacheFields"),
            cache.replace("A1:A3", "[External]Data!A1:A3"),
            cache.replace("A1:A3", "A3:A1"),
            cache.replace("A1:A3", "A1:XFE3"),
            cache.replace("A1:A3", "A1:A1048577"),
            cache.replace("Header0", "Header0&#x202e;"),
            cache.replace("Header0", "Header0_x200B_"),
            cache.replace("Header0", "Header0\t"),
            cache.replace("Header0", "Header0<"),
        ] {
            let err = admit_pivot_fields(&xml, &[binding(&bad, 2, &[1])]).unwrap_err();
            let message = format!("{err:?}");
            assert!(!message.contains("Private") && !message.contains("Header0"));
        }
        for sheet in [
            r"\\host\share",
            "https://example.invalid",
            "[Book]Tab",
            "app|topic!item",
            "app|topic",
            "Private\u{e0001}",
        ] {
            let bad = cache.replace("Private sheet", sheet);
            let input = ResolvedCache {
                sheet,
                ..binding(&bad, 2, &[1])
            };
            assert!(admit_pivot_fields(&xml, &[input]).is_err());
        }
    }

    #[test]
    fn dictionary_and_item_counts_are_independent_of_live_cardinality() {
        let cache = definition(1, 4).replace(
            r#""Header0"/>"#,
            r#""Header0"><sharedItems count="2"><s v="A&#10;B"/><m/></sharedItems></cacheField>"#,
        );
        let xml = table(1, ROW, 1);
        let run =
            |cache: &str, counts: &[usize]| admit_pivot_fields(&xml, &[binding(cache, 4, counts)]);
        assert_eq!(run(&cache, &[1]).unwrap().cell_evals, 3);
        assert_eq!(run(&cache, &[4]).unwrap().cell_evals, 5);
        assert!(run(&cache.replace("count=\"2\"", "count=\"0\""), &[2]).is_err());
        let bad = xml.replace(
            "<pivotField/>",
            "<pivotField><items count='1'><item x='2'/></items></pivotField>",
        );
        assert_eq!(
            admit_pivot_fields(&bad, &[binding(&cache, 4, &[4])]),
            Err(Error::InvalidIndex)
        );
    }

    #[test]
    fn shared_strings_allow_only_escaped_xml_whitespace() {
        let cache = definition(1, 1).replace(
            r#""Header0"/>"#,
            r#""Header0"><sharedItems><s v="A&#10;B"/></sharedItems></cacheField>"#,
        );
        let xml = table(1, ROW, 1);
        let run = |value: &str| {
            let cache = cache.replace("&#10;", value);
            admit_pivot_fields(&xml, &[binding(&cache, 1, &[1])])
        };
        for value in ["&#9;", "&#10;", "&#xD;"] {
            assert!(run(value).is_ok());
        }
        for value in [
            "\t",
            "\r",
            "\n",
            "&#x202e;",
            "&#x7f;",
            "&#x200b;",
            "&#xe0001;",
            "&#xd800;",
            "&#x110000;",
            "&#55296;",
            "&#1114112;",
            "&#0;",
            "&#xffff;",
        ] {
            assert!(run(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn preflight_checks_namespace_declarations_comments_and_boms() {
        assert!(parse("\u{feff}<x xmlns:z='urn:x=a>b'><!-- &#xd800; --></x>").is_ok());
        for bad in [
            "<x xmlns='a' xmlns='b'/>",
            "<x xmlns:xmlns='urn:x'/>",
            "<x xmlns:z=''/>",
            "<x xmlns:z='urn:\tx'/>",
            "<x xmlns:z='urn:\rx'/>",
            "<x xmlns:z='urn:\nx'/>",
            "<x xmlns:z='urn:&#9;x'/>",
            "<x xmlns:z='urn:&#x202e;'/>",
            "<x xmlns:z='urn:&#x7f;'/>",
            "<x><!-- \u{202e} --></x>",
            "<?xml version='1.0'?> \u{feff}<x/>",
            "\u{feff}\u{feff}<x/>",
        ] {
            assert_eq!(preflight(bad), Err(Error::InvalidXml), "{bad:?}");
        }
    }

    #[test]
    fn xml_lexical_boundaries_and_depth() {
        for separator in XML_S {
            let xml = format!("<?xml{separator}version='1.0' encoding='UTF-8' standalone='yes'?><x a='>'><!-- <x> --><![CDATA[ ]]></x>");
            assert!(parse(&xml).is_ok());
        }
        for bad in [
            "<?><x/>",
            "<x><!--></x>",
            "<x><![CDATA[></x>",
            "<!DOCTYPE x><x/>",
            "<?xml version='1.1'?><x/>",
            "<x><?other data?></x>",
        ] {
            assert!(parse(bad).is_err());
        }
        let deep = |n| format!("{}{}", "<x><!-- </x> -->".repeat(n), "</x>".repeat(n));
        assert!(parse(&deep(MAX_XML_DEPTH)).is_ok());
        assert!(matches!(
            parse(&deep(MAX_XML_DEPTH + 1)),
            Err(Error::XmlLimit)
        ));
        assert_eq!(
            preflight(&" ".repeat(MAX_XML_BYTES + 1)),
            Err(Error::XmlLimit)
        );
    }
}
