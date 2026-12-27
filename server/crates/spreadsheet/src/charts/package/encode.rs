use super::*;

pub(super) fn drawing(frames: &str) -> String {
    format!(
        r#"<xdr:wsDr xmlns:xdr="{XDR}" xmlns:a="{A}" xmlns:c="{C}" xmlns:r="{OFFICE_REL_NS}">{frames}</xdr:wsDr>"#
    )
}

pub(super) fn frame(def: &ChartDefinition, id: usize, rid: &str) -> String {
    let row = def.anchor.row() - 1;
    let col = def.anchor.column() - 1;
    let name = escape_attr(&def.name);
    let rid = escape_attr(rid);
    format!(
        r#"<xdr:oneCellAnchor><xdr:from><xdr:col>{col}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>{row}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from>
<xdr:ext cx="5486400" cy="3200400"/><xdr:graphicFrame macro=""><xdr:nvGraphicFramePr><xdr:cNvPr id="{id}" name="{name}"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr>
<xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm><a:graphic><a:graphicData uri="{C}"><c:chart r:id="{rid}"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:oneCellAnchor>"#
    )
}

fn reference(out: &mut String, s: &SeriesSnapshot, category: bool, axis: AxisType) -> Result<()> {
    let text = category && axis == AxisType::Category;
    let ty = if text { "str" } else { "num" };
    let formula = escape_text(if category {
        &s.category_formula
    } else {
        &s.value_formula
    });
    out.push_str(&format!("<c:{ty}Ref><c:f>{formula}</c:f><c:{ty}Cache>"));
    if !text {
        let code = if category && axis == AxisType::Date {
            "yyyy-mm-dd"
        } else {
            "General"
        };
        out.push_str(&format!("<c:formatCode>{code}</c:formatCode>"));
    }
    out.push_str(&format!(r#"<c:ptCount val="{}"/>"#, s.count));
    for p in &s.points {
        let value = if text {
            escape_text(&p.category)
        } else if category {
            let Some(x) = p.x else {
                continue;
            };
            x.to_string()
        } else {
            match &p.value {
                PlotValue::Number(n) => n.to_string(),
                PlotValue::Error(e) => escape_text(e),
                PlotValue::Gap | PlotValue::Connect => continue,
            }
        };
        out.push_str(&format!(
            r#"<c:pt idx="{}"><c:v>{value}</c:v></c:pt>"#,
            p.index
        ));
        bound(out.len(), MAX_XML_BYTES, "chart XML")?;
    }
    out.push_str(&format!("</c:{ty}Cache></c:{ty}Ref>"));
    Ok(())
}

pub(super) fn chart(
    meta: &WorkbookMeta,
    def: &ChartDefinition,
    series: &[SeriesSnapshot],
) -> Result<String> {
    let mut out = format!(
        r#"<c:chartSpace xmlns:c="{C}"><c:date1904 val="{}"/>"#,
        u8::from(meta.date_1904)
    );
    if let ChartSource::Pivot(name) = &def.source {
        let pivot = meta
            .pivots
            .iter()
            .find(|p| sheet_names_equal(&p.definition().name, name))
            .ok_or_else(|| invalid("missing pivot"))?;
        let target = escape_text(&format!(
            "{}!{name}",
            quote_sheet_name(&pivot.definition().sheet)
        ));
        out.push_str(&format!(
            r#"<c:pivotSource><c:name>{target}</c:name><c:fmtId val="0"/></c:pivotSource>"#
        ));
    }
    out.push_str("<c:chart><c:plotArea>");
    let (kind, x, y) = if def.x_axis == AxisType::Value {
        out.push_str(r#"<c:scatterChart><c:scatterStyle val="lineMarker"/>"#);
        ("scatterChart", "xVal", "yVal")
    } else {
        out.push_str(r#"<c:lineChart><c:grouping val="standard"/>"#);
        ("lineChart", "cat", "val")
    };
    for (i, s) in series.iter().enumerate() {
        out.push_str(&format!(
            r#"<c:ser><c:idx val="{i}"/><c:order val="{i}"/><c:tx>"#
        ));
        let name = escape_text(&s.name);
        let source = match &def.source {
            ChartSource::Ranges(ranges) => ranges.get(i).map(|s| &s.name),
            ChartSource::Pivot(_) => None,
        };
        if let Some(SeriesName::Cell(r)) = source {
            let formula = escape_text(&r.formula());
            out.push_str(&format!(r#"<c:strRef><c:f>{formula}</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>{name}</c:v></c:pt></c:strCache></c:strRef>"#));
        } else {
            out.push_str(&format!("<c:v>{name}</c:v>"));
        }
        out.push_str(&format!("</c:tx><c:{x}>"));
        reference(&mut out, s, true, def.x_axis)?;
        out.push_str(&format!("</c:{x}><c:{y}>"));
        reference(&mut out, s, false, def.x_axis)?;
        out.push_str(&format!("</c:{y}></c:ser>"));
        bound(out.len(), MAX_XML_BYTES, "chart XML")?;
    }
    let flags = def.labels;
    out.push_str(&format!(r#"<c:dLbls><c:showVal val="{}"/><c:showCatName val="{}"/><c:showSerName val="{}"/></c:dLbls><c:axId val="1"/><c:axId val="2"/></c:{kind}>"#,
        u8::from(flags.value),u8::from(flags.category),u8::from(flags.series)));
    let axis = match def.x_axis {
        AxisType::Category => "catAx",
        AxisType::Date => "dateAx",
        AxisType::Value => "valAx",
    };
    for (tag, id, position, cross) in [(axis, 1, "b", 2), ("valAx", 2, "l", 1)] {
        out.push_str(&format!(r#"<c:{tag}><c:axId val="{id}"/><c:scaling><c:orientation val="minMax"/></c:scaling><c:axPos val="{position}"/>"#));
        if tag == "dateAx" {
            out.push_str(r#"<c:numFmt formatCode="yyyy-mm-dd" sourceLinked="0"/>"#);
        }
        out.push_str(&format!(r#"<c:crossAx val="{cross}"/></c:{tag}>"#));
    }
    out.push_str("</c:plotArea>");
    let pos = match def.legend {
        Legend::Hidden => None,
        Legend::Right => Some("r"),
        Legend::Left => Some("l"),
        Legend::Top => Some("t"),
        Legend::Bottom => Some("b"),
    };
    if let Some(pos) = pos {
        out.push_str(&format!(
            r#"<c:legend><c:legendPos val="{pos}"/></c:legend>"#
        ));
    }
    let blanks = match def.empty_cells {
        EmptyCells::Gap => "gap",
        EmptyCells::Zero => "zero",
        EmptyCells::Connect => "span",
    };
    out.push_str(&format!(
        r#"<c:plotVisOnly val="{}"/><c:dispBlanksAs val="{blanks}"/></c:chart></c:chartSpace>"#,
        u8::from(def.plot_visible_only)
    ));
    Ok(out)
}
