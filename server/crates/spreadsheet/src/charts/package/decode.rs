use super::*;

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Result<Node<'a, 'i>> {
    elements(node)
        .find(|n| n.tag_name().name() == name)
        .ok_or_else(|| invalid("missing element"))
}

fn val<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    attr(child(node, name)?, "val")
}

pub(super) fn frame<'a>(
    node: Node<'a, '_>,
    sheet: &str,
) -> Result<(usize, &'a str, ChartDefinition)> {
    let from = child(node, "from")?;
    let coordinate = |name| {
        leaf_text(child(from, name)?, "drawing")?
            .parse::<u32>()
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| invalid("drawing coordinate"))
    };
    let anchor = CellAddr::new(coordinate("row")?, coordinate("col")?)?;
    let frame = child(node, "graphicFrame")?;
    let props = child(child(frame, "nvGraphicFramePr")?, "cNvPr")?;
    let id = attr(props, "id")?
        .parse::<u32>()
        .map_err(|_| invalid("drawing id"))?;
    let name = attr(props, "name")?;
    label(name)?;
    let data = child(child(frame, "graphic")?, "graphicData")?;
    let rid =
        rel_id(child(data, "chart")?).ok_or_else(|| invalid("missing graphic relationship"))?;
    Ok((
        id as usize,
        rid,
        ChartDefinition::new(name, sheet, anchor, ChartSource::Ranges(vec![])),
    ))
}

fn cache(node: Node<'_, '_>) -> bool {
    node.has_tag_name((C, "strCache")) || node.has_tag_name((C, "numCache"))
}

// Compare the decoded model's canonical XML tree, including namespaces,
// attributes, ordering and cardinalities. Recursion follows the shallow
// generated tree only. Refuse anything we would silently discard on save.
fn same(actual: Node<'_, '_>, expected: Node<'_, '_>) -> bool {
    if actual.tag_name() != expected.tag_name()
        || actual.attributes().len() != expected.attributes().len()
        || !expected.attributes().all(|a| {
            actual.attributes().any(|b| {
                a.name() == b.name() && a.namespace() == b.namespace() && a.value() == b.value()
            })
        })
    {
        return false;
    }
    if expected.first_element_child().is_none() {
        return actual.first_element_child().is_none()
            && leaf_text(actual, "chart").ok() == leaf_text(expected, "chart").ok();
    }
    let mut nodes = elements(actual);
    for child in elements(expected) {
        if cache(child) {
            if let Some(n) = nodes.next() {
                if n.tag_name() != child.tag_name() {
                    return false;
                }
            }
        } else if !nodes.next().is_some_and(|n| same(n, child)) {
            return false;
        }
    }
    nodes.next().is_none()
        && !actual
            .children()
            .any(|n| n.is_text() && n.text().is_some_and(|s| !s.trim().is_empty()))
}

pub(super) fn check(node: Node<'_, '_>, xml: &str) -> Result<()> {
    let expected = parse_xml(xml, "generated chart")?;
    if !same(node, expected.root_element()) {
        return Err(Error::Unsupported(
            "unsupported chart or drawing structure".into(),
        ));
    }
    Ok(())
}

fn check_caches(root: Node<'_, '_>) -> Result<()> {
    let mut total = 0;
    for n in root.descendants().filter(|n| cache(*n)) {
        let size = val(n, "ptCount")?
            .parse::<usize>()
            .map_err(|_| invalid("cache count"))?;
        bound(size, MAX_POINTS, "cache count")?;
        total += size;
        bound(total, 2 * MAX_POINTS + MAX_SERIES, "cache positions")?;
        let mut indices = BTreeSet::new();
        for child_node in elements(n) {
            if child_node.has_tag_name((C, "pt")) {
                let idx = attr(child_node, "idx")?
                    .parse::<usize>()
                    .map_err(|_| invalid("cache index"))?;
                if idx >= size || !indices.insert(idx) {
                    return Err(invalid("cache index"));
                }
                let v = child(child_node, "v")?;
                if !v.has_tag_name((C, "v")) || elements(child_node).count() != 1 {
                    return Err(invalid("cache point"));
                }
                label(&leaf_text(v, "chart cache")?)?;
            } else if !(child_node.has_tag_name((C, "formatCode"))
                || child_node.has_tag_name((C, "ptCount")))
                || child_node.first_element_child().is_some()
            {
                return Err(invalid("cache content"));
            }
        }
    }
    Ok(())
}

// Pivot series are derived, never authoritative. Check their references
// against the report sheet even though the next refresh rebuilds them.
fn pivot_ranges(formula: &str, sheet: &str) -> Result<Vec<ChartRange>> {
    let mut rest = formula
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(formula);
    let prefix = format!("{}!", quote_sheet_name(sheet));
    let mut ranges = vec![];
    loop {
        let tail = rest
            .strip_prefix(&prefix)
            .ok_or_else(|| invalid("wrong pivot sheet"))?;
        let len = prefix.len() + tail.find(',').unwrap_or(tail.len());
        let range = ChartRange::parse(&rest[..len])?;
        if range.start.column() != range.end.column()
            || ranges.last().is_some_and(|r: &ChartRange| {
                r.end.row() >= range.start.row() || r.end.column() != range.start.column()
            })
        {
            return Err(invalid("invalid pivot runs"));
        }
        ranges.push(range);
        if len == rest.len() {
            break;
        }
        rest = &rest[len + 1..];
    }
    if (ranges.len() > 1) != formula.starts_with('(') {
        return Err(invalid("invalid union"));
    }
    Ok(ranges)
}

pub(super) fn chart(
    root: Node<'_, '_>,
    meta: &WorkbookMeta,
    def: &mut ChartDefinition,
) -> Result<()> {
    check_caches(root)?;
    let chart = child(root, "chart")?;
    let plot = child(chart, "plotArea")?;
    if let Some(bar) = elements(plot).find(|n| n.has_tag_name((C, "barChart"))) {
        // Category axes alone cannot preserve columns. Saving such a definition
        // would silently replace the chart with a line chart.
        if val(bar, "barDir")? == "col" && val(bar, "grouping")? == "clustered" {
            return Err(Error::Unsupported("clustered column chart".into()));
        }
    }
    let (kind, x, y) = if let Ok(scatter) = child(plot, "scatterChart") {
        def.x_axis = AxisType::Value;
        (scatter, "xVal", "yVal")
    } else {
        if child(plot, "dateAx").is_ok() {
            def.x_axis = AxisType::Date;
        }
        (child(plot, "lineChart")?, "cat", "val")
    };
    let labels = child(kind, "dLbls")?;
    def.labels = DataLabels {
        series: val(labels, "showSerName")? == "1",
        category: val(labels, "showCatName")? == "1",
        value: val(labels, "showVal")? == "1",
    };
    def.legend = if let Ok(legend) = child(chart, "legend") {
        match val(legend, "legendPos")? {
            "l" => Legend::Left,
            "t" => Legend::Top,
            "r" => Legend::Right,
            "b" => Legend::Bottom,
            _ => return Err(invalid("legend position")),
        }
    } else {
        Legend::Hidden
    };
    def.plot_visible_only = val(chart, "plotVisOnly")? == "1";
    def.empty_cells = match val(chart, "dispBlanksAs")? {
        "gap" => EmptyCells::Gap,
        "zero" => EmptyCells::Zero,
        "span" => EmptyCells::Connect,
        _ => return Err(invalid("blank policy")),
    };
    let mut report = None;
    if let Ok(source) = child(root, "pivotSource") {
        let target = leaf_text(child(source, "name")?, "pivot source")?;
        bound(target.len(), 1536, "pivot target")?;
        let (sheet, pos) = parse_qualifier_after_colon(&target, 0)?;
        let name = &target[pos..];
        let pivot = meta
            .pivots
            .iter()
            .find(|p| sheet_names_equal(name, &p.definition().name))
            .ok_or_else(|| invalid("unknown PivotChart target"))?;
        let d = pivot.definition();
        if sheet.as_ref() != Some(&d.sheet) {
            return Err(invalid("wrong pivot qualifier"));
        }
        let end = pivot
            .imported_end()
            .ok_or_else(|| invalid("missing pivot location"))?;
        report = Some((d, end));
        def.source = ChartSource::Pivot(name.into());
    }
    let mut series = vec![];
    let mut total = 0;
    for ser in elements(kind).filter(|n| n.has_tag_name((C, "ser"))) {
        bound(series.len() + 1, MAX_SERIES, "series")?;
        let tx = child(ser, "tx")?;
        let name = if let Ok(v) = child(tx, "v") {
            leaf_text(v, "series name")?
        } else {
            String::new()
        };
        label(&name)?;
        let formula = |node, ty| {
            let f = leaf_text(child(child(node, ty)?, "f")?, "chart reference")?;
            bound(f.len(), 8192, "formula bytes")?;
            Ok::<_, Error>(f)
        };
        let category_formula = formula(
            child(ser, x)?,
            if def.x_axis == AxisType::Category {
                "strRef"
            } else {
                "numRef"
            },
        )?;
        let value_formula = formula(child(ser, y)?, "numRef")?;
        let count = if let Some((d, end)) = report {
            let a = pivot_ranges(&category_formula, &d.sheet)?;
            let b = pivot_ranges(&value_formula, &d.sheet)?;
            let first_value = d.anchor.column() as usize + d.rows.len().max(1);
            let header = d.anchor.row() as usize + d.columns.len();
            if a.len() != b.len()
                || a.iter().zip(&b).any(|(a, b)| {
                    a.start.row() != b.start.row()
                        || a.end.row() != b.end.row()
                        || a.start.row() as usize <= header
                        || a.end.row() > end.row()
                        || a.start.column() as usize + 1 != first_value
                        || (b.start.column() as usize) < first_value
                        || b.end.column() > end.column()
                })
            {
                return Err(invalid("unaligned pivot references"));
            }
            a.iter()
                .try_fold(0, |n, r| Ok::<_, Error>(n + r.count()?))?
        } else {
            let title = if child(tx, "strRef").is_ok() {
                SeriesName::Cell(ChartRange::parse(&formula(tx, "strRef")?)?)
            } else {
                SeriesName::Literal(name.clone())
            };
            let values = ChartRange::parse(&value_formula)?;
            let categories = ChartRange::parse(&category_formula)?;
            let count = values.count()?;
            if let ChartSource::Ranges(ranges) = &mut def.source {
                ranges.push(ChartSeries {
                    name: title,
                    categories,
                    values,
                });
            }
            count
        };
        total += count;
        bound(total, MAX_POINTS, "series points")?;
        series.push(SeriesSnapshot {
            name,
            category_formula,
            value_formula,
            count,
            points: vec![],
        });
    }
    check(root, &encode::chart(meta, def, &series)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clustered_column_chart_requires_preserving_the_original() -> Result<()> {
        let xml = format!(
            r#"<c:chartSpace xmlns:c="{C}"><c:chart><c:plotArea>
              <c:barChart><c:barDir val="col"/><c:grouping val="clustered"/>
                <c:ser><c:idx val="0"/><c:order val="0"/>
                  <c:tx><c:strRef><c:f>Sheet1!$B$1</c:f></c:strRef></c:tx>
                  <c:cat><c:strRef><c:f>Sheet1!$A$2:$A$4</c:f></c:strRef></c:cat>
                  <c:val><c:numRef><c:f>Sheet1!$B$2:$B$4</c:f></c:numRef></c:val>
                </c:ser>
                <c:axId val="1"/><c:axId val="2"/>
              </c:barChart>
              <c:catAx><c:axId val="1"/><c:scaling/><c:axPos val="b"/><c:crossAx val="2"/></c:catAx>
              <c:valAx><c:axId val="2"/><c:scaling/><c:axPos val="l"/><c:crossAx val="1"/></c:valAx>
            </c:plotArea></c:chart></c:chartSpace>"#
        );
        let doc = parse_xml(&xml, "chart")?;
        let mut def = ChartDefinition::new(
            "Chart 1",
            "Sheet1",
            CellAddr::new(1, 4)?,
            ChartSource::Ranges(vec![]),
        );
        let err = chart(doc.root_element(), &WorkbookMeta::default(), &mut def).unwrap_err();
        assert!(err.is_unsupported());
        Ok(())
    }
}
