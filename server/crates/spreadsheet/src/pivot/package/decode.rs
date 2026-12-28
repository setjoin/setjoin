use super::*;

fn children<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

fn optional<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Result<Option<Node<'a, 'i>>> {
    let mut nodes = children(node).filter(|n| n.has_tag_name((MAIN_NS, name)));
    let first = nodes.next();
    if nodes.next().is_some() {
        return Err(invalid("duplicate element"));
    }
    Ok(first)
}
fn one<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Result<Node<'a, 'i>> {
    optional(node, name)?.ok_or_else(|| invalid("missing element"))
}

fn only(node: Node<'_, '_>, allowed: &[&str]) -> Result<()> {
    if children(node).any(|n| {
        n.tag_name().namespace() != Some(MAIN_NS) || !allowed.contains(&n.tag_name().name())
    }) {
        return Err(Error::Unsupported(format!(
            "unrecognized content in pivot {}",
            node.tag_name().name()
        )));
    }
    Ok(())
}

fn count(node: Node<'_, '_>, name: &str, len: usize) -> Result<()> {
    if node.has_attribute(name) && index(node, name)? != len {
        return Err(invalid("inconsistent count"));
    }
    Ok(())
}

fn list<'a, 'i>(node: Node<'a, 'i>, tag: &str, limit: usize) -> Result<Vec<Node<'a, 'i>>> {
    only(node, &[tag])?;
    let result: Vec<_> = children(node).take(limit + 1).collect();
    bound(result.len(), limit, "list")?;
    count(node, "count", result.len())?;
    Ok(result)
}

fn parts(node: Node<'_, '_>, name: &str, owned: &[&str]) -> Result<Parts> {
    let xml = node.document().input_text();
    let start = start_tag_slice(xml, node.range().start).ok_or_else(|| invalid("start tag"))?;
    if !node.has_tag_name((MAIN_NS, name)) || !start.starts_with(&format!("<{name}")) {
        return Err(invalid("unexpected root"));
    }
    let mut out = Parts {
        start: start
            .strip_suffix("/>")
            .map(|s| format!("{s}>"))
            .unwrap_or_else(|| start.into()),
        ..Default::default()
    };
    for n in children(node) {
        if owned.contains(&n.tag_name().name()) && n.tag_name().namespace() != Some(MAIN_NS) {
            return Err(invalid("incorrect pivot element namespace"));
        }
        if n.has_tag_name((MAIN_NS, "extLst")) {
            if !out.extension_start.is_empty() {
                return Err(invalid("duplicate extension list"));
            }
            let tag =
                start_tag_slice(xml, n.range().start).ok_or_else(|| invalid("extension list"))?;
            if !tag.starts_with("<extLst") {
                return Err(Error::Unsupported("prefixed pivot extension list".into()));
            }
            out.extension_start = tag
                .strip_suffix("/>")
                .map(|s| format!("{s}>"))
                .unwrap_or_else(|| tag.to_owned());
            for ext in children(n) {
                if name == "pivotTableDefinition" && ext.attribute("uri") == Some(STATE) {
                    continue;
                }
                out.extensions.push_str(&xml[ext.range()]);
            }
        } else if n.tag_name().namespace() != Some(MAIN_NS) || !owned.contains(&n.tag_name().name())
        {
            if matches!(
                n.tag_name().name(),
                "filters"
                    | "calculatedMembers"
                    | "hierarchies"
                    | "cacheHierarchies"
                    | "dimensions"
                    | "measureGroups"
            ) {
                return Err(Error::Unsupported("unsupported pivot semantics".into()));
            }
            out.extra.push_str(&xml[n.range()]);
        }
    }
    Ok(out)
}

fn float(n: Node<'_, '_>, name: &str) -> Result<f64> {
    attr(n, name)?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| invalid("invalid number"))
}
fn flag(n: Node<'_, '_>, name: &str) -> Result<bool> {
    match n.attribute(name).unwrap_or("0") {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(invalid("invalid boolean")),
    }
}
/// Native cache dates have no time zone. These serials are used for item
/// identity only. Refresh always reads the exact source cell.
fn iso_date(text: &str, alternate: bool) -> Result<CellValue> {
    if !text.is_ascii()
        || text.len() != 19
        || ![4, 7, 10, 13, 16]
            .into_iter()
            .zip(b"--T::")
            .all(|(i, b)| text.as_bytes()[i] == *b)
    {
        return Err(invalid("cache date"));
    }
    let part = |s: &str| s.parse::<u32>().map_err(|_| invalid("cache date"));
    let d = ExcelDate::from_ymd_hms(
        part(&text[..4])? as i32,
        part(&text[5..7])?,
        part(&text[8..10])?,
        part(&text[11..13])?,
        part(&text[14..16])?,
        part(&text[17..])?,
    )?;
    Ok(CellValue::Date(ExcelDate::from_serial(
        d.serial() - if alternate { 1462. } else { 0. },
    )?))
}

fn scalar(n: Node<'_, '_>, alternate: bool) -> Result<CellValue> {
    only(n, &[])?;
    let value = match n.tag_name().name() {
        "m" if !n.has_attribute("v") => CellValue::Empty,
        "d" if n.tag_name().namespace() == Some(MAIN_NS) => iso_date(attr(n, "v")?, alternate)?,
        "s" => CellValue::Text(attr(n, "v")?.into()),
        "e" => CellValue::Error(attr(n, "v")?.into()),
        "b" if n.has_attribute("v") => CellValue::Boolean(flag(n, "v")?),
        "n" => CellValue::Number(float(n, "v")?),
        "serial" if n.tag_name().namespace() == Some(STATE) => {
            CellValue::Date(ExcelDate::from_serial(float(n, "v")?)?)
        }
        _ => return Err(Error::Unsupported("unsupported pivot cache scalar".into())),
    };
    value.validate()?;
    Ok(value)
}

fn state(table: Node<'_, '_>, def: &mut PivotDefinition) -> Result<(u64, Option<u64>)> {
    let mut stamp = (0, None);
    let Some(list) = optional(table, "extLst")? else {
        return Ok(stamp);
    };
    for ext in children(list).filter(|n| n.attribute("uri") == Some(STATE)) {
        let state = children(ext)
            .next()
            .ok_or_else(|| invalid("missing state"))?;
        if stamp.1.is_some() || !state.has_tag_name((STATE, "state")) || children(ext).count() != 1
        {
            return Err(invalid("invalid state"));
        }
        stamp = (
            attr(state, "version")?
                .parse()
                .map_err(|_| invalid("version"))?,
            Some(
                attr(state, "fingerprint")?
                    .parse()
                    .map_err(|_| invalid("fingerprint"))?,
            ),
        );
        for n in children(state) {
            let name = attr(n, "field")?.to_string();
            label(&name)?;
            if n.tag_name().namespace() != Some(STATE) {
                return Err(invalid("state namespace"));
            }
            if n.tag_name().name() == "group" {
                only(n, &[])?;
                let g = match attr(n, "kind")? {
                    "year" => Grouping::Year,
                    "quarter" => Grouping::Quarter,
                    "month" => Grouping::Month,
                    "day" => Grouping::Day,
                    "hour" => Grouping::Hour,
                    "numeric" => Grouping::Numeric {
                        origin: float(n, "origin")?,
                        width: float(n, "width")?,
                    },
                    _ => return Err(invalid("unsupported group")),
                };
                if def.groups.insert(name, g).is_some() {
                    return Err(invalid("duplicate grouping"));
                }
            } else {
                let map = match n.tag_name().name() {
                    "filter" => &mut def.filters,
                    "slicer" => &mut def.slicers,
                    _ => return Err(invalid("state element")),
                };
                let mut set = BTreeSet::new();
                for item in children(n) {
                    if item.tag_name().namespace() != Some(STATE)
                        || !set.insert(Item::new(scalar(item, false)?)?)
                    {
                        return Err(invalid("selection item"));
                    }
                    bound(set.len(), MAX_ITEMS, "selection")?;
                }
                let selection = match attr(n, "mode")? {
                    "include" => Selection::Include(set),
                    "exclude" => Selection::Exclude(set),
                    _ => return Err(invalid("selection mode")),
                };
                if map.insert(name, selection).is_some() {
                    return Err(invalid("duplicate selection"));
                }
            }
        }
    }
    Ok(stamp)
}

struct Field {
    name: String,
    format_key: String,
    shared: Vec<CellValue>,
}

fn field_format(node: Node<'_, '_>, caption_attr: &str) -> Result<PivotFieldFormat> {
    let caption = node.attribute(caption_attr);
    if let Some(text) = caption {
        validate_caption(text)?;
    }
    let num_fmt_id = node
        .attribute("numFmtId")
        .map(|s| {
            if s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("invalid number format ID"));
            }
            s.parse::<u16>()
                .map_err(|_| invalid("invalid number format ID"))
        })
        .transpose()?;
    Ok(PivotFieldFormat {
        caption: caption.map(str::to_owned),
        num_fmt_id,
    })
}

fn dictionary(node: Node<'_, '_>, limit: usize, alternate: bool) -> Result<Vec<CellValue>> {
    only(node, &["s", "n", "m", "b", "e", "d"])?;
    let mut items = vec![];
    for v in children(node) {
        items.push(scalar(v, alternate)?);
        bound(items.len(), limit, "dictionary")?;
    }
    count(node, "count", items.len())?;
    Ok(items)
}

fn fields(
    cache: Node<'_, '_>,
    def: &mut PivotDefinition,
    alternate: bool,
    managed: bool,
) -> Result<(Vec<Field>, usize)> {
    let nodes = list(one(cache, "cacheFields")?, "cacheField", MAX_FIELDS)?;
    let mut fields: Vec<Field> = vec![];
    let mut unique = BTreeSet::new();
    let mut physical = 0;
    let mut parents = BTreeMap::new();
    for (i, n) in nodes.iter().copied().enumerate() {
        only(n, &["sharedItems", "fieldGroup"])?;
        let mut name = attr(n, "name")?.to_owned();
        label(&name)?;
        if !unique.insert(name.to_lowercase()) {
            return Err(invalid("duplicate cache field"));
        }
        let mut format = field_format(n, "caption")?;
        let mut format_key = name.clone();
        let mut shared = optional(n, "sharedItems")?
            .map(|s| dictionary(s, MAX_ITEMS, alternate))
            .transpose()?
            .unwrap_or_default();
        let group = optional(n, "fieldGroup")?;
        if let Some(formula) = n.attribute("formula") {
            if group.is_some() || formula.is_empty() {
                return Err(invalid("calculated field"));
            }
            def.calculated_fields
                .insert(name.clone(), formula.to_owned());
        } else if n.has_attribute("databaseField") && !flag(n, "databaseField")? {
            let g = group.ok_or_else(|| invalid("unlinked group"))?;
            only(g, &["groupItems", "discretePr"])?;
            let base = index(g, "base")?;
            if parents.remove(&base) != Some(i) {
                return Err(invalid("group parent"));
            }
            let source = fields.get(base).ok_or_else(|| invalid("group base"))?;
            name = source.name.clone();
            format_key = format!("{name} (group)");
            if !def.groups.contains_key(&name) {
                return Err(Error::Unsupported("missing pivot bucket rule".into()));
            }
            shared = dictionary(one(g, "groupItems")?, MAX_BUCKETS, alternate)?;
            let map = list(one(g, "discretePr")?, "x", MAX_ITEMS)?;
            if map.len() != source.shared.len() {
                return Err(invalid("group length"));
            }
            for x in map {
                only(x, &[])?;
                if index(x, "v")? >= shared.len() {
                    return Err(invalid("group index"));
                }
            }
        } else {
            if i != physical {
                return Err(invalid("non-contiguous source fields"));
            }
            physical += 1;
            // The writer supplies 14 for date dictionaries without an override.
            // Subsecond serials in the same dictionary are encoded as numbers.
            if managed
                && format.num_fmt_id == Some(14)
                && !shared.is_empty()
                && (shared.iter().any(|v| matches!(v, CellValue::Date(_)))
                    || shared.iter().all(CellValue::is_empty))
                && shared.iter().all(|v| {
                    matches!(
                        v,
                        CellValue::Date(_) | CellValue::Number(_) | CellValue::Empty
                    )
                })
            {
                format.num_fmt_id = None;
            }
            if let Some(g) = group {
                only(g, &[])?;
                parents.insert(i, index(g, "par")?);
            }
        }
        if format != PivotFieldFormat::default()
            && def
                .cache_fields
                .insert(format_key.clone(), format)
                .is_some()
        {
            return Err(invalid("duplicate cache field format"));
        }
        fields.push(Field {
            name,
            format_key,
            shared,
        });
    }
    if physical == 0
        || !parents.is_empty()
        || fields.len() != physical + def.groups.len() + def.calculated_fields.len()
    {
        return Err(invalid("field group linkage"));
    }
    Ok((fields, physical))
}

fn validate_records(
    cache: Node<'_, '_>,
    records: Node<'_, '_>,
    fields: &[Field],
    alternate: bool,
) -> Result<()> {
    let mut rows = 0;
    for row in children(records).filter(|n| n.has_tag_name((MAIN_NS, "r"))) {
        rows += 1;
        bound(rows, MAX_RECORDS, "records")?;
        bound(rows * fields.len(), MAX_CELLS, "cells")?;
        if children(row).count() != fields.len() {
            return Err(invalid("record width"));
        }
        for (n, field) in children(row).zip(fields) {
            if n.has_tag_name((MAIN_NS, "x")) {
                only(n, &[])?;
                if index(n, "v")? >= field.shared.len() {
                    return Err(invalid("record index"));
                }
            } else if n.tag_name().namespace() == Some(MAIN_NS) {
                scalar(n, alternate)?;
            } else {
                return Err(invalid("record namespace"));
            }
        }
    }
    count(records, "count", rows)?;
    count(cache, "recordCount", rows)
}

fn calculated_items(cache: Node<'_, '_>, fields: &[Field]) -> Result<Vec<CalculatedItem>> {
    let Some(items) = optional(cache, "calculatedItems")? else {
        return Ok(vec![]);
    };
    let mut result = vec![];
    for item in list(items, "calculatedItem", 32)? {
        only(item, &["pivotArea"])?;
        let i = index(item, "field")?;
        let field = fields
            .get(i)
            .ok_or_else(|| invalid("calculated item field"))?;
        let area = one(item, "pivotArea")?;
        only(area, &["references"])?;
        let refs = one(area, "references")?;
        only(refs, &["reference"])?;
        count(refs, "count", 1)?;
        let reference = one(refs, "reference")?;
        only(reference, &["x"])?;
        count(reference, "count", 1)?;
        let x = one(reference, "x")?;
        only(x, &[])?;
        if !flag(area, "cacheIndex")? || index(reference, "field")? != i {
            return Err(invalid("calculated item linkage"));
        }
        let Some(CellValue::Text(name)) = field.shared.get(index(x, "v")?) else {
            return Err(invalid("item reference"));
        };
        result.push(CalculatedItem {
            field: field.name.clone(),
            name: name.clone(),
            formula: attr(item, "formula")?.into(),
        });
    }
    Ok(result)
}

fn layout(
    table: Node<'_, '_>,
    fields: &[Field],
    def: &mut PivotDefinition,
    managed: bool,
) -> Result<()> {
    for tag in ["rowItems", "colItems"] {
        if let Some(axis) = optional(table, tag)? {
            for i in list(axis, "i", MAX_CELLS)? {
                only(i, &["x"])?;
                for x in children(i) {
                    only(x, &[])?;
                    if x.has_attribute("v") {
                        index(x, "v")?;
                    }
                }
            }
        }
    }
    let field = |i: usize| {
        fields
            .get(i)
            .map(|f| f.name.clone())
            .ok_or_else(|| invalid("field index"))
    };
    let nodes = list(one(table, "pivotFields")?, "pivotField", MAX_FIELDS)?;
    if nodes.len() != fields.len() {
        return Err(invalid("pivot field count"));
    }
    for (node, f) in nodes.iter().zip(fields) {
        only(*node, &["items"])?;
        let format = field_format(*node, "name")?;
        if format != PivotFieldFormat::default()
            && def
                .pivot_fields
                .insert(f.format_key.clone(), format)
                .is_some()
        {
            return Err(invalid("duplicate pivot field format"));
        }
        if let Some(items) = optional(*node, "items")? {
            let mut hidden = BTreeSet::new();
            let mut seen = BTreeSet::new();
            for item in list(items, "item", MAX_ITEMS + 16)? {
                only(item, &[])?;
                if item.has_attribute("x") {
                    let id = index(item, "x")?;
                    let value = f
                        .shared
                        .get(id)
                        .ok_or_else(|| invalid("pivot item index"))?;
                    if !seen.insert(id) {
                        return Err(invalid("duplicate pivot item"));
                    }
                    let is_hidden = flag(item, "h")?;
                    let key = Item::new(value.clone())?;
                    if managed {
                        if def.allows(&f.name, &key) == is_hidden {
                            // A serial with subsecond precision is encoded as an exact
                            // number when the ISO cache representation would round it.
                            let CellValue::Number(n) = value else {
                                return Err(invalid("filter state mismatch"));
                            };
                            let serial = Item::new(CellValue::Date(ExcelDate::from_serial(*n)?))?;
                            if def.allows(&f.name, &serial) == is_hidden {
                                return Err(invalid("numeric filter state mismatch"));
                            }
                        }
                    } else if is_hidden {
                        hidden.insert(key);
                    }
                } else if !item.has_attribute("t") {
                    return Err(invalid("missing item index"));
                }
            }
            if !managed && !hidden.is_empty() {
                def.filters
                    .insert(f.name.clone(), Selection::Exclude(hidden));
            }
        }
    }
    for (tag, dest) in [
        ("rowFields", &mut def.rows),
        ("colFields", &mut def.columns),
    ] {
        if let Some(axis) = optional(table, tag)? {
            for n in list(axis, "field", MAX_FIELDS)? {
                only(n, &[])?;
                if attr(n, "x")? != "-2" {
                    dest.push(field(index(n, "x")?)?);
                }
            }
        }
    }
    if let Some(pages) = optional(table, "pageFields")? {
        for n in list(pages, "pageField", MAX_FIELDS)? {
            only(n, &[])?;
            let id = index(n, "fld")?;
            let name = field(id)?;
            if n.has_attribute("item") {
                let items = one(nodes[id], "items")?;
                let item = children(items)
                    .nth(index(n, "item")?)
                    .ok_or_else(|| invalid("page item"))?;
                let selected = fields[id]
                    .shared
                    .get(index(item, "x")?)
                    .ok_or_else(|| invalid("page selection"))?;
                def.filters.insert(
                    name.clone(),
                    Selection::Include([Item::new(selected.clone())?].into()),
                );
            }
            def.pages.push(name);
        }
    }
    for n in list(one(table, "dataFields")?, "dataField", 32)? {
        only(n, &[])?;
        if n.attribute("showDataAs").unwrap_or("normal") != "normal" {
            return Err(Error::Unsupported("pivot showDataAs".into()));
        }
        let f = TotalsRowFunction::from_xml(n.attribute("subtotal").unwrap_or("sum"))?;
        let i = def.values.len();
        def.values.push((field(index(n, "fld")?)?, f));
        let mut format = field_format(n, "name")?;
        if format
            .caption
            .as_ref()
            .is_some_and(|text| text == &def.data_caption(i))
        {
            format.caption = None;
        }
        if format != PivotFieldFormat::default() {
            def.data_fields.insert(i, format);
        }
    }
    Ok(())
}

pub(super) fn parse(
    sheet: String,
    alternate: bool,
    t: Node<'_, '_>,
    c: Node<'_, '_>,
    r: Node<'_, '_>,
) -> Result<PivotTable> {
    let preserved = Preserved {
        table: parts(
            t,
            "pivotTableDefinition",
            &[
                "location",
                "pivotFields",
                "rowFields",
                "colFields",
                "pageFields",
                "dataFields",
                "rowItems",
                "colItems",
            ],
        )?,
        cache: parts(c, CACHE, &["cacheSource", "cacheFields", "calculatedItems"])?,
        records: parts(r, RECORDS, &["r"])?,
    };
    if c.lookup_prefix(OFFICE_REL_NS) != Some("r") {
        return Err(Error::Unsupported("cache relationship prefix".into()));
    }
    let src = one(c, "cacheSource")?;
    if attr(src, "type")? != "worksheet" {
        return Err(Error::Unsupported("external pivot source".into()));
    }
    only(src, &["worksheetSource"])?;
    let ws = one(src, "worksheetSource")?;
    only(ws, &[])?;
    if crate::xml::has_relationship_attr(ws) {
        return Err(Error::Unsupported("external worksheet source".into()));
    }
    let source = match (ws.attribute("name"), ws.attribute("ref")) {
        (Some(name), None) => PivotSource::Table(name.into()),
        (None, Some(range)) => {
            let (start, end) = crate::table::parse_a1_range(range, "pivot")?;
            PivotSource::Range {
                sheet: attr(ws, "sheet")?.into(),
                start,
                end,
            }
        }
        _ => return Err(invalid("worksheet source")),
    };
    let location = one(t, "location")?;
    only(location, &[])?;
    let (anchor, end) = crate::table::parse_a1_range(attr(location, "ref")?, "pivot location")?;
    let name = attr(t, "name")?;
    label(name)?;
    let mut definition = PivotDefinition::new(name, source, sheet, anchor);
    let (version, fingerprint) = state(t, &mut definition)?;
    let (fields, width) = fields(c, &mut definition, alternate, fingerprint.is_some())?;
    let physical = &fields[..width];
    validate_records(c, r, physical, alternate)?;
    definition.calculated_items = calculated_items(c, physical)?;
    layout(t, &fields, &mut definition, fingerprint.is_some())?;
    Ok(PivotTable {
        definition,
        headers: physical.iter().map(|f| f.name.clone()).collect(),
        version,
        fingerprint,
        snapshot: None,
        imported_end: Some(end),
        imported_display: BTreeMap::new(),
        stale: true,
        last_error: None,
        preserved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_attributes_reject_malformed_or_oversized_values() -> Result<()> {
        for id in ["", "-1", "+1", " 2", "2.0", "65536", "000000", "4294967296"] {
            let xml = format!(r#"<dataField numFmtId="{id}"/>"#);
            let doc = parse_xml(&xml, "pivot")?;
            assert!(field_format(doc.root_element(), "name").is_err());
        }
        for text in [
            " ",
            "bad&#10;line",
            "A&#x202e;B",
            "_x000D_",
            &"a".repeat(1025),
        ] {
            let xml = format!(r#"<pivotField name="{text}"/>"#);
            let doc = parse_xml(&xml, "pivot")?;
            assert!(field_format(doc.root_element(), "name").is_err());
        }
        let doc = parse_xml(r#"<cacheField caption="A &amp; B" numFmtId="0"/>"#, "pivot")?;
        let format = field_format(doc.root_element(), "caption")?;
        assert_eq!(format.caption.as_deref(), Some("A & B"));
        assert_eq!(format.num_fmt_id, Some(0));
        Ok(())
    }
}
