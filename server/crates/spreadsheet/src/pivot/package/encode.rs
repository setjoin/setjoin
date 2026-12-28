use super::*;

fn scalar(value: &CellValue, extension: bool) -> String {
    let (kind, v) = match value {
        CellValue::Empty => return "<m/>".into(),
        CellValue::Boolean(b) => ("b", u8::from(*b).to_string()),
        CellValue::Text(s) => ("s", escape_attr(s)),
        CellValue::Error(s) => ("e", escape_attr(s)),
        CellValue::Date(d) => (
            if extension { "serial" } else { "n" },
            d.serial().to_string(),
        ),
        CellValue::Number(n) => ("n", n.to_string()),
    };
    format!(r#"<{kind} v="{v}"/>"#)
}

fn date_text(book: &Workbook, value: &CellValue) -> Option<String> {
    let CellValue::Date(day) = value else {
        return None;
    };
    let offset = if book.date_1904() { 1462. } else { 0. };
    let (y, m, d, h, min, s) = ExcelDate::from_serial(day.serial() + offset)
        .ok()?
        .to_ymd_hms()?;
    // Keep the exact serial for subsecond and fictitious dates.
    (ExcelDate::from_ymd_hms(y, m, d, h, min, s).ok()?.serial() - offset == day.serial())
        .then(|| format!(r#"<d v="{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}"/>"#))
}

fn extension(def: &PivotDefinition, s: &PivotSnapshot) -> Result<String> {
    let mut out = format!(
        r#"<ext uri="{STATE}"><state xmlns="{STATE}" version="{}" fingerprint="{}">"#,
        s.version, s.fingerprint
    );
    for (name, g) in &def.groups {
        let field = escape_attr(name);
        let kind = match g {
            Grouping::Year => "year",
            Grouping::Quarter => "quarter",
            Grouping::Month => "month",
            Grouping::Day => "day",
            Grouping::Hour => "hour",
            Grouping::Numeric { origin, width } => {
                out.push_str(&format!(
                    r#"<group field="{field}" kind="numeric" origin="{origin}" width="{width}"/>"#
                ));
                continue;
            }
        };
        out.push_str(&format!(r#"<group field="{field}" kind="{kind}"/>"#));
    }
    for (tag, map) in [("filter", &def.filters), ("slicer", &def.slicers)] {
        for (name, selection) in map {
            let (mode, set) = match selection {
                Selection::Include(set) => ("include", set),
                Selection::Exclude(set) => ("exclude", set),
            };
            out.push_str(&format!(
                r#"<{tag} field="{}" mode="{mode}">"#,
                escape_attr(name)
            ));
            for item in set {
                out.push_str(&scalar(item.value(), true));
                bound(out.len(), MAX_XML_BYTES, "selections XML")?;
            }
            out.push_str(&format!("</{tag}>"));
        }
    }
    out.push_str("</state></ext>");
    Ok(out)
}

fn axis(
    out: &mut String,
    tag: &str,
    fields: &[String],
    indexes: &BTreeMap<String, usize>,
    multiple: bool,
) {
    if fields.is_empty() && !multiple {
        return;
    }
    out.push_str(&format!(
        r#"<{tag} count="{}">"#,
        fields.len() + usize::from(multiple)
    ));
    for name in fields {
        let i = indexes[name];
        if tag == "pageFields" {
            out.push_str(&format!(r#"<pageField fld="{i}" hier="-1"/>"#));
        } else {
            out.push_str(&format!(r#"<field x="{i}"/>"#));
        }
    }
    if multiple {
        out.push_str(r#"<field x="-2"/>"#);
    }
    out.push_str(&format!("</{tag}>"));
}

fn axis_items(
    out: &mut String,
    tag: &str,
    fields: &[String],
    positions: &BTreeMap<&String, BTreeMap<Item, usize>>,
    s: &PivotSnapshot,
    measures: usize,
) -> Result<()> {
    let keys = display::axes(&s.grid, tag == "rowItems");
    out.push_str(&format!(r#"<{tag} count="{}">"#, keys.len() * measures));
    for key in keys {
        let ty = if key.is_empty() && !fields.is_empty() {
            r#" t="grand""#
        } else if key.len() < fields.len() {
            r#" t="default""#
        } else {
            ""
        };
        for j in 0..measures {
            out.push_str(&format!(r#"<i{ty} i="{j}">"#));
            for (field, value) in fields.iter().zip(key) {
                let dict = positions
                    .get(field)
                    .ok_or_else(|| invalid("axis dictionary"))?;
                let x = match dict.get(value) {
                    None if value.value().is_empty() => {
                        dict.get(&Item::raw(CellValue::Text(String::new())))
                    }
                    v => v,
                }
                .ok_or_else(|| invalid("axis position"))?;
                out.push_str(&format!(r#"<x v="{x}"/>"#));
            }
            if key.is_empty() || measures > 1 {
                out.push_str(&format!(r#"<x v="{j}"/>"#));
            }
            out.push_str("</i>");
            bound(out.len(), MAX_XML_BYTES, "axis XML")?;
        }
    }
    out.push_str(&format!("</{tag}>"));
    Ok(())
}

fn format_attrs(format: Option<&PivotFieldFormat>, caption_attr: &str) -> String {
    let mut attrs = String::new();
    if let Some(format) = format {
        if let Some(caption) = &format.caption {
            attrs.push_str(&format!(r#" {caption_attr}="{}""#, escape_attr(caption)));
        }
        if let Some(id) = format.num_fmt_id {
            attrs.push_str(&format!(r#" numFmtId="{id}""#));
        }
    }
    attrs
}

fn pivot_field(
    out: &mut String,
    def: &PivotDefinition,
    name: &String,
    format_key: &str,
    items: Option<&BTreeMap<Item, usize>>,
    data: bool,
) {
    let axis = if def.rows.contains(name) {
        "axisRow"
    } else if def.columns.contains(name) {
        "axisCol"
    } else {
        "axisPage"
    };
    let mut flag = format_attrs(def.pivot_fields.get(format_key), "name");
    if data {
        flag.push_str(r#" dataField="1""#);
    }
    if let Some(items) = items {
        out.push_str(&format!(r#"<pivotField axis="{axis}" showAll="0" multipleItemSelectionAllowed="1"{flag}><items count="{}">"#,items.len()+1));
        for (item, id) in items {
            let blank = Item::raw(CellValue::Empty);
            let key = if matches!(item.value(),CellValue::Text(t) if t.is_empty()) {
                &blank
            } else {
                item
            };
            let hidden = if def.allows(name, key) {
                ""
            } else {
                r#" h="1""#
            };
            let calculated = if def.calculated_items.iter().any(|c| {
                &c.field == name && matches!(item.value(),CellValue::Text(t) if t==&c.name)
            }) {
                r#" f="1""#
            } else {
                ""
            };
            out.push_str(&format!(r#"<item x="{id}"{hidden}{calculated}/>"#));
        }
        out.push_str(r#"<item t="default"/></items></pivotField>"#);
    } else {
        out.push_str(&format!(r#"<pivotField{flag}/>"#));
    }
}

pub(super) fn build(
    book: &Workbook,
    p: &PivotTable,
    s: &PivotSnapshot,
    id: usize,
) -> Result<[(&'static str, String); 3]> {
    let d = &p.definition;
    let mut table = p.preserved.table.open(
        "pivotTableDefinition",
        &[
            ("name", d.name.clone()),
            ("cacheId", id.to_string()),
            ("dataCaption", "Values".into()),
            ("rowGrandTotals", "1".into()),
            ("colGrandTotals", "1".into()),
        ],
    );
    let count = s.records.len().to_string();
    let mut cache = p.preserved.cache.open(
        CACHE,
        &[
            ("r:id", "rId1".into()),
            ("recordCount", count.clone()),
            ("refreshOnLoad", "1".into()),
            ("invalid", "0".into()),
            ("saveData", "1".into()),
        ],
    );
    let mut records = p.preserved.records.open(RECORDS, &[("count", count)]);
    let source = match &d.source {
        PivotSource::Range { sheet, start, end } => {
            format!(r#"sheet="{}" ref="{start}:{end}""#, escape_attr(sheet))
        }
        PivotSource::Table(name) => format!(r#"name="{}""#, escape_attr(name)),
        PivotSource::Deleted => return Err(invalid("deleted source")),
    };
    let n = s.fields.len() + d.calculated_fields.len() + d.groups.len();
    cache.push_str(&format!(r#"<cacheSource type="worksheet"><worksheetSource {source}/></cacheSource><cacheFields count="{n}">"#));
    table.push_str(&format!(r#"<location ref="{}:{}" firstHeaderRow="1" firstDataRow="{}" firstDataCol="{}"/><pivotFields count="{n}">"#,d.anchor,s.end,d.columns.len()+1,d.rows.len().max(1)));
    let mut sets = vec![BTreeSet::new(); s.fields.len()];
    for row in &s.records {
        for (set, value) in sets.iter_mut().zip(row) {
            set.insert(Item::raw(value.clone()));
        }
    }
    let mut indexes = BTreeMap::new();
    let mut dictionaries = vec![];
    let mut groups = vec![];
    let mut positions = BTreeMap::new();
    for (i, (name, mut set)) in s.fields.iter().zip(sets).enumerate() {
        indexes.insert(name.clone(), i);
        for calc in d.calculated_items.iter().filter(|c| &c.field == name) {
            set.insert(Item::new(CellValue::Text(calc.name.clone()))?);
        }
        bound(set.len(), MAX_ITEMS, "cache items")?;
        let dates = !set.is_empty()
            && set
                .iter()
                .all(|v| matches!(v.value(), CellValue::Date(_) | CellValue::Empty));
        let field = d.cache_fields.get(name);
        let mut format = format_attrs(field, "caption");
        if dates && field.and_then(|f| f.num_fmt_id).is_none() {
            format.push_str(r#" numFmtId="14""#);
        }
        let has_dates = set.iter().any(|v| date_text(book, v.value()).is_some());
        let numbers = set.iter().any(|v| {
            matches!(v.value(), CellValue::Number(_) | CellValue::Date(_))
                && date_text(book, v.value()).is_none()
        });
        let strings = set.iter().any(|v| matches!(v.value(), CellValue::Text(_)));
        let blanks = set.contains(&Item::raw(CellValue::Empty));
        cache.push_str(&format!(r#"<cacheField name="{}"{format}><sharedItems count="{}" containsNumber="{}" containsBlank="{}" containsString="{}" containsDate="{}" containsNonDate="{}">"#,escape_attr(name),set.len(),u8::from(numbers),u8::from(blanks),u8::from(strings),u8::from(has_dates),u8::from(!dates||numbers)));
        let mut dict = BTreeMap::new();
        for (j, item) in set.into_iter().enumerate() {
            cache.push_str(
                &date_text(book, item.value()).unwrap_or_else(|| scalar(item.value(), false)),
            );
            bound(cache.len(), MAX_XML_BYTES, "cache XML")?;
            dict.insert(item, j);
        }
        cache.push_str("</sharedItems>");
        if let Some(g) = d.groups.get(name) {
            let parent = s.fields.len() + d.calculated_fields.len() + groups.len();
            cache.push_str(&format!(r#"<fieldGroup par="{parent}"/>"#));
            groups.push((i, name, g, parent));
        }
        cache.push_str("</cacheField>");
        let placed = !d.groups.contains_key(name) && s.items.contains_key(name);
        pivot_field(
            &mut table,
            d,
            name,
            name,
            placed.then_some(&dict),
            d.values.iter().any(|(v, _)| v == name),
        );
        if placed {
            positions.insert(name, dict.clone());
        }
        dictionaries.push(dict);
    }
    for (name, formula) in &d.calculated_fields {
        indexes.insert(name.clone(), indexes.len());
        let attrs = format_attrs(d.cache_fields.get(name), "caption");
        cache.push_str(&format!(
            r#"<cacheField name="{}"{attrs} databaseField="0" formula="{}"/>"#,
            escape_attr(name),
            escape_attr(formula)
        ));
        pivot_field(&mut table, d, name, name, None, true);
    }
    // Native discrete groups map indices in the source dictionary to bucket
    // indices. The extension keeps the rule needed when new rows arrive.
    let values = indexes.clone();
    for (i, name, g, parent) in groups {
        indexes.insert(name.clone(), parent);
        let buckets: BTreeMap<_, _> = s.items[name]
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, v)| (v, i))
            .collect();
        let group_name = format!("{name} (group)");
        let attrs = format_attrs(d.cache_fields.get(&group_name), "caption");
        cache.push_str(&format!(r#"<cacheField name="{}"{attrs} databaseField="0"><fieldGroup base="{i}"><discretePr count="{}">"#,escape_attr(&group_name),dictionaries[i].len()));
        for item in dictionaries[i].keys() {
            let grouped = aggregate::group(book, item.value(), Some(g))?;
            let bucket = buckets
                .get(&grouped)
                .ok_or_else(|| invalid("missing group"))?;
            cache.push_str(&format!(r#"<x v="{bucket}"/>"#));
        }
        cache.push_str(&format!(
            r#"</discretePr><groupItems count="{}">"#,
            buckets.len()
        ));
        for item in buckets.keys() {
            cache.push_str(&scalar(item.value(), false));
        }
        cache.push_str("</groupItems></fieldGroup></cacheField>");
        pivot_field(&mut table, d, name, &group_name, Some(&buckets), false);
        positions.insert(name, buckets);
    }
    cache.push_str("</cacheFields>");
    if !d.calculated_items.is_empty() {
        cache.push_str(&format!(
            r#"<calculatedItems count="{}">"#,
            d.calculated_items.len()
        ));
        for item in &d.calculated_items {
            let i = values[&item.field];
            let j = dictionaries[i]
                .get(&Item::new(CellValue::Text(item.name.clone()))?)
                .ok_or_else(|| invalid("calculated item index"))?;
            cache.push_str(&format!(r#"<calculatedItem field="{i}" formula="{}"><pivotArea cacheIndex="1"><references count="1"><reference field="{i}" count="1"><x v="{j}"/></reference></references></pivotArea></calculatedItem>"#,escape_attr(&item.formula)));
        }
        cache.push_str("</calculatedItems>");
    }
    p.preserved.cache.close(&mut cache, CACHE, "");
    for row in &s.records {
        records.push_str("<r>");
        for (v, dict) in row.iter().zip(&dictionaries) {
            let x = dict
                .get(&Item::raw(v.clone()))
                .ok_or_else(|| invalid("record dictionary"))?;
            records.push_str(&format!(r#"<x v="{x}"/>"#));
        }
        records.push_str("</r>");
        bound(records.len(), MAX_XML_BYTES, "records XML")?;
    }
    p.preserved.records.close(&mut records, RECORDS, "");
    table.push_str("</pivotFields>");
    axis(&mut table, "rowFields", &d.rows, &indexes, false);
    axis_items(&mut table, "rowItems", &d.rows, &positions, s, 1)?;
    axis(
        &mut table,
        "colFields",
        &d.columns,
        &indexes,
        d.values.len() > 1,
    );
    axis_items(
        &mut table,
        "colItems",
        &d.columns,
        &positions,
        s,
        d.values.len(),
    )?;
    axis(&mut table, "pageFields", &d.pages, &indexes, false);
    table.push_str(&format!(r#"<dataFields count="{}">"#, d.values.len()));
    for (i, (name, f)) in d.values.iter().enumerate() {
        let caption = d.data_caption(i);
        validate_caption(&caption)?;
        let number = d
            .data_fields
            .get(&i)
            .and_then(|field| field.num_fmt_id)
            .map(|id| format!(r#" numFmtId="{id}""#))
            .unwrap_or_default();
        table.push_str(&format!(
            r#"<dataField name="{}" fld="{}" subtotal="{}"{number}/>"#,
            escape_attr(&caption),
            values[name],
            f.as_xml()
        ));
    }
    table.push_str("</dataFields>");
    p.preserved
        .table
        .close(&mut table, "pivotTableDefinition", &extension(d, s)?);
    Ok([(TABLE, table), (CACHE, cache), (RECORDS, records)])
}
