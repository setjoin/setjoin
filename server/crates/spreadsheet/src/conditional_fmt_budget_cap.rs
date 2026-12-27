//! Preflight one complete SpreadsheetML worksheet before importing its
//! conditional formatting. Counts include every rule sharing an sqref,
//! repeated rectangles, blanks and rules following stopIfTrue.
//!
//! Supports C05 predicates and two- or three-stop ARGB color scales. This
//! checks declared work only. It neither evaluates cells nor grants support
//! for round-tripping color scales through the workbook model.
//! The input must fit 16 MiB, 500,000 XML nodes and 64 element levels.
//! Unresolved names, structured references and spill targets require workbook
//! bindings and are outside this static profile.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use roxmltree::{Document, Node, ParsingOptions};

use crate::conditional_format::{MAX_CF_RULES_PER_SHEET, MAX_RANGE_CELLS};
use crate::formula_audit::classify_formula;
use crate::formula_security_guard::{scan_formula, Risk};
use crate::model::MAX_FORMULA_CHARS;
use crate::print_area_cap::parse_print_area;
use crate::validation::{MAX_SQREF_RANGES_PER_RULE, MAX_SQREF_RANGES_PER_SHEET};
use crate::xml::{start_tag_slice, MAIN_NS};
use crate::{CfOperator, Error, LimitProfile, RecalcError, Result, MAX_TEXT_UNITS};

const MAX_XML_DEPTH: usize = 64;
const MAX_XML_NODES: u32 = 500_000;
const MAX_FORMULA_BYTES: usize = 4 * MAX_FORMULA_CHARS + 1;
const MAX_COLOR_SCALES: usize = 256;

/// Inclusive worksheet limits. Each may be tightened down to one.
/// The engine's independent sheet-wide rectangle ceiling always applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConditionalFmtBudgetCap {
    pub max_rules: usize,
    pub max_ranges_per_rule: usize,
    /// Sum of all inclusive rectangle areas in one sqref.
    pub max_sqref_cells: usize,
    /// Sum of sqref areas over all rules.
    pub max_formatted_cells: usize,
    pub max_color_scales: usize,
    /// Total threshold/color pairs across the sheet.
    pub max_color_stops: usize,
}

impl Default for ConditionalFmtBudgetCap {
    fn default() -> Self {
        Self {
            max_rules: MAX_CF_RULES_PER_SHEET,
            max_ranges_per_rule: MAX_SQREF_RANGES_PER_RULE,
            max_sqref_cells: MAX_RANGE_CELLS,
            max_formatted_cells: MAX_RANGE_CELLS,
            max_color_scales: MAX_COLOR_SCALES,
            max_color_stops: 3 * MAX_COLOR_SCALES,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConditionalFmtUsage {
    pub rules: usize,
    pub ranges: usize,
    pub formatted_cells: usize,
    pub color_scales: usize,
    pub color_stops: usize,
}

fn invalid() -> Error {
    Error::Invalid("invalid conditional formatting markup".into())
}

fn limit(field: &'static str) -> Error {
    Error::LimitExceeded(format!("conditional formatting {field}"))
}

fn blocked() -> Error {
    Error::Unsupported("unsafe or unsupported conditional formatting formula".into())
}

fn charge(total: usize, amount: usize, cap: usize, field: &'static str) -> Result<usize> {
    total
        .checked_add(amount)
        .filter(|&n| n <= cap)
        .ok_or_else(|| limit(field))
}

impl ConditionalFmtBudgetCap {
    /// Pass the original, uncompressed worksheet XML. Usage is returned only
    /// after all groups have passed, including any after the last sheet row.
    pub fn check_sheet(self, xml: &str) -> Result<ConditionalFmtUsage> {
        let hard = Self::default();
        for (value, ceiling) in [
            (self.max_rules, hard.max_rules),
            (self.max_ranges_per_rule, hard.max_ranges_per_rule),
            (self.max_sqref_cells, hard.max_sqref_cells),
            (self.max_formatted_cells, hard.max_formatted_cells),
            (self.max_color_scales, hard.max_color_scales),
            (self.max_color_stops, hard.max_color_stops),
        ] {
            if !(1..=ceiling).contains(&value) {
                return Err(Error::Invalid("conditional formatting limits".into()));
            }
        }

        preflight(xml)?;
        // roxmltree recognizes the declaration only with a literal space.
        // Normalize just the first separator for the other XML 1.0 S forms.
        let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
        let mut normalized = String::new();
        let xml = if let Some(tail) = xml
            .strip_prefix("<?xml")
            .and_then(|s| s.strip_prefix(['\t', '\r', '\n']))
        {
            normalized
                .try_reserve_exact(xml.len())
                .map_err(|_| limit("XML bytes"))?;
            normalized.push_str("<?xml ");
            normalized.push_str(tail);
            &normalized
        } else {
            xml
        };
        let options = ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
            entity_resolver: None,
        };
        let doc = Document::parse_with_options(xml, options).map_err(|err| match err {
            roxmltree::Error::NodesLimitReached
            | roxmltree::Error::AttributesLimitReached
            | roxmltree::Error::NamespacesLimitReached => limit("XML structure"),
            _ => invalid(),
        })?;
        let root = doc.root_element();
        if !root.has_tag_name((MAIN_NS, "worksheet")) {
            return Err(invalid());
        }
        let mut usage = ConditionalFmtUsage::default();
        let mut priorities = HashSet::new();
        priorities
            .try_reserve(self.max_rules)
            .map_err(|_| limit("priorities"))?;
        for node in doc.descendants() {
            if node.is_pi() {
                return Err(invalid());
            }
            if !node.is_element() {
                continue;
            }
            if node
                .ancestors()
                .filter(Node::is_element)
                .nth(MAX_XML_DEPTH)
                .is_some()
            {
                return Err(limit("XML depth"));
            }
            // Reject hidden or extension rules instead of silently skipping
            // groups in alternate namespaces or compatibility wrappers.
            match node.tag_name().name() {
                "conditionalFormatting" => {
                    if node.parent_element() != Some(root) {
                        return Err(invalid());
                    }
                    self.check_group(node, &mut priorities, &mut usage)?;
                }
                "cfRule"
                    if !node
                        .parent_element()
                        .is_some_and(|p| p.has_tag_name((MAIN_NS, "conditionalFormatting"))) =>
                {
                    return Err(invalid())
                }
                _ => {}
            }
        }
        Ok(usage)
    }

    fn check_group(
        self,
        group: Node<'_, '_>,
        priorities: &mut HashSet<u32>,
        usage: &mut ConditionalFmtUsage,
    ) -> Result<()> {
        check_container(group, "conditionalFormatting", &["sqref"])?;
        let sqref = group.attribute("sqref").ok_or_else(invalid)?;
        let mut ranges = 0;
        let mut cells = 0;
        for token in sqref
            .split([' ', '\t', '\r', '\n'])
            .filter(|s| !s.is_empty())
        {
            ranges = charge(ranges, 1, self.max_ranges_per_rule, "ranges per rule")?;
            // This parser requires ordered, local A1 endpoints and accepts
            // absolute anchors. It never normalizes reversed rectangles.
            let range = parse_print_area(token).map_err(|_| invalid())?;
            let area = range
                .row_count()
                .checked_mul(range.column_count())
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| limit("sqref cells"))?;
            cells = charge(cells, area, self.max_sqref_cells, "sqref cells")?;
        }
        if ranges == 0 {
            return Err(invalid());
        }
        let before = usage.rules;
        for rule in group.children().filter(Node::is_element) {
            usage.rules = charge(usage.rules, 1, self.max_rules, "rules")?;
            usage.ranges = charge(
                usage.ranges,
                ranges,
                MAX_SQREF_RANGES_PER_SHEET,
                "sheet ranges",
            )?;
            usage.formatted_cells = charge(
                usage.formatted_cells,
                cells,
                self.max_formatted_cells,
                "formatted cells",
            )?;
            let priority = check_rule_attributes(rule)?;
            if !priorities.insert(priority) {
                return Err(Error::Conflict(
                    "duplicate conditional formatting priority".into(),
                ));
            }
            if rule.attribute("type") == Some("colorScale") {
                usage.color_scales =
                    charge(usage.color_scales, 1, self.max_color_scales, "color scales")?;
                let mut children = rule.children().filter(Node::is_element);
                let scale = children.next().ok_or_else(invalid)?;
                if children.next().is_some()
                    || rule.has_attribute("operator")
                    || rule.has_attribute("text")
                {
                    return Err(invalid());
                }
                usage.color_stops = charge(
                    usage.color_stops,
                    check_scale(scale)?,
                    self.max_color_stops,
                    "color stops",
                )?;
            } else {
                check_predicate(rule)?;
            }
        }
        if usage.rules == before {
            return Err(invalid());
        }
        Ok(())
    }
}

fn check_container(node: Node<'_, '_>, name: &str, allowed: &[&str]) -> Result<()> {
    if !node.has_tag_name((MAIN_NS, name))
        || node
            .attributes()
            .any(|a| a.namespace().is_some() || !allowed.contains(&a.name()))
        || node.children().filter(Node::is_text).any(|child| {
            child
                .text()
                .is_some_and(|text| !text.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')))
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn check_rule_attributes(rule: Node<'_, '_>) -> Result<u32> {
    check_container(
        rule,
        "cfRule",
        &[
            "type",
            "priority",
            "dxfId",
            "stopIfTrue",
            "operator",
            "text",
        ],
    )?;
    if rule
        .attribute("dxfId")
        .is_some_and(|s| s.parse::<u32>().is_err())
        || !matches!(
            rule.attribute("stopIfTrue"),
            None | Some("0" | "1" | "true" | "false")
        )
    {
        return Err(invalid());
    }
    rule.attribute("priority")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n > 0 && i32::try_from(n).is_ok())
        .ok_or_else(invalid)
}

fn check_predicate(rule: Node<'_, '_>) -> Result<()> {
    let kind = rule.attribute("type").ok_or_else(invalid)?;
    let operator = rule.attribute("operator");
    let text = rule.attribute("text");
    let required = match kind {
        "expression" if operator.is_none() && text.is_none() => 1,
        "cellIs" if text.is_none() => {
            let op = operator.filter(|s| s.len() <= 32).ok_or_else(invalid)?;
            match CfOperator::from_xml(op).map_err(|_| invalid())? {
                CfOperator::Between | CfOperator::NotBetween => 2,
                _ => 1,
            }
        }
        "containsText" | "notContainsText" | "beginsWith" | "endsWith" => {
            let text = text.ok_or_else(invalid)?;
            if text.len() > 3 * MAX_TEXT_UNITS || text.encode_utf16().nth(MAX_TEXT_UNITS).is_some()
            {
                return Err(limit("text length"));
            }
            if text.is_empty()
                || text.chars().any(unsafe_char)
                || operator.is_some_and(|op| {
                    op != kind && (kind, op) != ("notContainsText", "notContains")
                })
            {
                return Err(invalid());
            }
            0 // Excel can include a generated formula alongside the text.
        }
        _ => {
            return Err(Error::Unsupported(
                "conditional formatting predicate".into(),
            ))
        }
    };
    let mut count = 0usize;
    for node in rule.children().filter(Node::is_element) {
        if count >= required.max(1)
            || !node.has_tag_name((MAIN_NS, "formula"))
            || node.attributes().len() != 0
        {
            return Err(invalid());
        }
        count = count.checked_add(1).ok_or_else(invalid)?;
        let mut text = String::new();
        for child in node.children() {
            if child.is_element() {
                return Err(invalid());
            }
            if child.is_text() {
                let piece = child.text().ok_or_else(invalid)?;
                charge(text.len(), piece.len(), MAX_FORMULA_BYTES, "formula bytes")?;
                text.try_reserve(piece.len())
                    .map_err(|_| limit("formula bytes"))?;
                text.push_str(piece);
            }
        }
        check_formula(&text)?;
    }
    if count < required {
        return Err(invalid());
    }
    Ok(())
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{e0000}'..='\u{e007f}')
}

fn check_formula(text: &str) -> Result<()> {
    if text.len() > MAX_FORMULA_BYTES
        || text
            .strip_prefix('=')
            .unwrap_or(text)
            .chars()
            .nth(MAX_FORMULA_CHARS)
            .is_some()
    {
        return Err(limit("formula length"));
    }
    // Run the profile before the security scanner. A depth or argument
    // refusal must survive even when the scanner would report syntax.
    LimitProfile::EXCEL_LTSC_2024
        .check_formula(text)
        .map_err(|err| match err {
            RecalcError::LimitExceeded { .. } => limit("formula complexity"),
            _ => blocked(),
        })?;
    if text
        .chars()
        .any(|c| unsafe_char(c) && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err(blocked());
    }
    scan_formula(text).map_err(|risk| match risk {
        Risk::LimitExceeded => limit("formula complexity"),
        _ => blocked(),
    })?;
    // The general scanner admits literal HTTPS hyperlinks. This preflight
    // has no external targets or workbook bindings for indirect dependencies.
    if text.contains("://") || classify_formula(text).map_err(|_| blocked())?.unresolved {
        return Err(blocked());
    }
    Ok(())
}

fn check_scale(scale: Node<'_, '_>) -> Result<usize> {
    check_container(scale, "colorScale", &[])?;
    let mut thresholds = 0;
    let mut colors = 0;
    let mut previous = None;
    let mut saw_max = false;
    for node in scale.children().filter(Node::is_element) {
        if node.children().any(|child| child.is_element()) {
            return Err(invalid());
        }
        if node.has_tag_name((MAIN_NS, "cfvo")) {
            check_container(node, "cfvo", &["type", "val"])?;
            if colors != 0 || saw_max {
                return Err(invalid());
            }
            thresholds = charge(thresholds, 1, 3, "scale thresholds")?;
            let kind = node.attribute("type").ok_or_else(invalid)?;
            let value = node.attribute("val");
            match kind {
                "min" | "max" => {
                    if (kind == "min" && thresholds != 1) || !matches!(value, None | Some("0")) {
                        return Err(invalid());
                    }
                    saw_max = kind == "max";
                }
                "formula" => check_formula(value.ok_or_else(invalid)?)?,
                "num" | "percent" | "percentile" => {
                    let n = value
                        .filter(|v| v.len() <= 64)
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|n| n.is_finite())
                        .ok_or_else(invalid)?;
                    if (kind != "num" && !(0.0..=100.0).contains(&n))
                        || previous.is_some_and(|(k, v)| k == kind && v >= n)
                    {
                        return Err(invalid());
                    }
                    previous = Some((kind, n));
                }
                _ => return Err(invalid()),
            }
        } else {
            check_container(node, "color", &["rgb"])?;
            colors = charge(colors, 1, 3, "scale colors")?;
            let argb = node.attribute("rgb").ok_or_else(invalid)?;
            if colors > thresholds
                || argb.len() != 8
                || !argb.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid());
            }
        }
    }
    if thresholds < 2 || thresholds != colors {
        return Err(invalid());
    }
    Ok(colors)
}

// roxmltree estimates storage from raw delimiters and descends recursively.
// Bound both before parsing, including for malformed documents.
fn preflight(xml: &str) -> Result<()> {
    if xml.len() > 16 * 1024 * 1024
        || xml.matches('<').count() > MAX_XML_NODES as usize
        || xml.matches('=').count() > 500_000
        || xml.matches("xmlns").count() > 256
    {
        return Err(limit("XML size"));
    }
    let mut rest = xml;
    let mut depth = 0usize;
    while let Some(start) = rest.find('<') {
        let tag = rest
            .get(start..)
            .and_then(|s| s.strip_prefix('<'))
            .ok_or_else(invalid)?;
        let delimited = if let Some(body) = tag.strip_prefix("!--") {
            Some((body, "-->"))
        } else if let Some(body) = tag.strip_prefix("![CDATA[") {
            Some((body, "]]>"))
        } else {
            tag.strip_prefix('?').map(|body| (body, "?>"))
        };
        if let Some((body, end)) = delimited {
            rest = body.split_once(end).ok_or_else(invalid)?.1;
            continue;
        }
        if tag.starts_with('!') {
            return Err(invalid());
        }
        let header = start_tag_slice(rest, start).ok_or_else(invalid)?;
        // Attribute values can themselves be formulas full of '=' signs.
        // Bound attribute count by counting only unquoted separators.
        if header.len() > 128 * 1024 || too_many_attributes(header) {
            return Err(limit("XML tag"));
        }
        rest = rest
            .get(start..)
            .and_then(|s| s.strip_prefix(header))
            .ok_or_else(invalid)?;
        if header.starts_with("</") {
            depth = depth.checked_sub(1).ok_or_else(invalid)?;
        } else if depth >= MAX_XML_DEPTH {
            return Err(limit("XML depth"));
        } else if !header.ends_with("/>") {
            depth = depth.checked_add(1).ok_or_else(|| limit("XML depth"))?;
        }
    }
    if depth != 0 {
        return Err(invalid());
    }
    Ok(())
}

fn too_many_attributes(header: &str) -> bool {
    let mut quote = None;
    header
        .bytes()
        .filter(|&byte| {
            match quote {
                Some(end) if byte == end => quote = None,
                None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
                None if byte == b'=' => return true,
                _ => {}
            }
            false
        })
        .nth(256)
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::escape_attr;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn sheet(contents: &str) -> String {
        format!(r#"<worksheet xmlns="{MAIN_NS}"><sheetData/>{contents}</worksheet>"#)
    }

    fn group(sqref: &str, rules: &str) -> String {
        format!(r#"<conditionalFormatting sqref="{sqref}">{rules}</conditionalFormatting>"#)
    }

    fn expression(priority: usize, body: &str) -> String {
        format!(
            r#"<cfRule priority="{priority}" type="expression" stopIfTrue="1"><formula>{body}</formula></cfRule>"#
        )
    }

    fn scale(priority: usize, extra: &str) -> String {
        let middle = if extra.is_empty() {
            ""
        } else {
            r#"<color rgb="ffA0B1c2"/>"#
        };
        format!(
            r#"<cfRule priority="{priority}" type="colorScale"><colorScale>
            <cfvo type="min"/>{extra}<cfvo type="max"/>
            <color rgb="FF000000"/>{middle}<color rgb="00FFFFFF"/>
        </colorScale></cfRule>"#
        )
    }

    fn check(rule: &str) -> Result<ConditionalFmtUsage> {
        ConditionalFmtBudgetCap::default().check_sheet(&sheet(&group("A1", rule)))
    }

    fn limited(result: Result<ConditionalFmtUsage>) {
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
    }

    #[test]
    fn empty_sheet_still_requires_valid_policy_and_scope() -> Result<()> {
        let cap = ConditionalFmtBudgetCap::default();
        assert_eq!(cap.check_sheet(&sheet(""))?, ConditionalFmtUsage::default());
        for n in [0, usize::MAX] {
            for bad in [
                ConditionalFmtBudgetCap {
                    max_rules: n,
                    ..cap
                },
                ConditionalFmtBudgetCap {
                    max_ranges_per_rule: n,
                    ..cap
                },
                ConditionalFmtBudgetCap {
                    max_sqref_cells: n,
                    ..cap
                },
                ConditionalFmtBudgetCap {
                    max_formatted_cells: n,
                    ..cap
                },
                ConditionalFmtBudgetCap {
                    max_color_scales: n,
                    ..cap
                },
                ConditionalFmtBudgetCap {
                    max_color_stops: n,
                    ..cap
                },
            ] {
                assert!(matches!(
                    bad.check_sheet(&sheet("")),
                    Err(Error::Invalid(_))
                ));
            }
        }
        for xml in [
            "",
            "<worksheet/>",
            &format!(r#"<workbook xmlns="{MAIN_NS}"/>"#),
        ] {
            assert!(cap.check_sheet(xml).is_err());
        }
        Ok(())
    }

    #[test]
    fn shared_and_repeated_rectangles_charge_every_rule() -> Result<()> {
        let first = group("$A$1:B2 B2 B2", &(expression(1, "1") + &scale(2, "")));
        let last = group("XFD1048576", &expression(3, "='Other Data'!A1&gt;0"));
        let xml = sheet(&(first + &last));
        let cap = ConditionalFmtBudgetCap {
            max_rules: 3,
            max_ranges_per_rule: 3,
            max_sqref_cells: 6,
            max_formatted_cells: 13,
            max_color_scales: 1,
            max_color_stops: 2,
        };
        let usage = ConditionalFmtUsage {
            rules: 3,
            ranges: 7,
            formatted_cells: 13,
            color_scales: 1,
            color_stops: 2,
        };
        assert_eq!(cap.check_sheet(&xml)?, usage);
        for tight in [
            ConditionalFmtBudgetCap {
                max_rules: 2,
                ..cap
            },
            ConditionalFmtBudgetCap {
                max_ranges_per_rule: 2,
                ..cap
            },
            ConditionalFmtBudgetCap {
                max_sqref_cells: 5,
                ..cap
            },
            ConditionalFmtBudgetCap {
                max_formatted_cells: 12,
                ..cap
            },
            ConditionalFmtBudgetCap {
                max_color_stops: 1,
                ..cap
            },
        ] {
            limited(tight.check_sheet(&xml));
        }
        assert_eq!(cap.check_sheet(&xml)?, usage);
        Ok(())
    }

    #[test]
    fn sqref_and_sheet_limits_apply_without_expansion() -> Result<()> {
        let cap = ConditionalFmtBudgetCap::default();
        let rule = expression(1, "TRUE");
        let run = |s| cap.check_sheet(&sheet(&group(s, &rule)));
        for bad in [
            "",
            " ",
            "A0",
            "XFE1",
            "A1048577",
            "B1:A1",
            "A2:A1",
            "A1:",
            "A:B",
            "A1:B2:C3",
            "A1,B2",
            "A1&#160;B2",
            "Other!A1",
            "[1]Data!A1",
        ] {
            assert!(matches!(run(bad), Err(Error::Invalid(_))));
        }
        assert_eq!(run("A1:A1000000")?.formatted_cells, MAX_RANGE_CELLS);
        limited(run("A1:XFD1048576"));
        limited(run("A1:A1000000 B1"));
        limited(run(&"A1 ".repeat(MAX_SQREF_RANGES_PER_RULE + 1)));
        let ranges = "A1 ".repeat(MAX_SQREF_RANGES_PER_RULE);
        let rules: String = (1..=MAX_SQREF_RANGES_PER_SHEET / MAX_SQREF_RANGES_PER_RULE)
            .map(|i| expression(i, "TRUE"))
            .collect();
        assert_eq!(
            cap.check_sheet(&sheet(&group(&ranges, &rules)))?.ranges,
            MAX_SQREF_RANGES_PER_SHEET
        );
        limited(cap.check_sheet(&sheet(&group(&ranges, &(rules + &expression(99, "TRUE"))))));
        Ok(())
    }

    #[test]
    fn scale_budgets_and_exact_threshold_color_pairs() -> Result<()> {
        let three = scale(2, r#"<cfvo type="percentile" val="50"/>"#);
        let xml = sheet(&(group("A1", &scale(1, "")) + &group("A1:B1", &three)));
        let cap = ConditionalFmtBudgetCap {
            max_color_scales: 2,
            max_color_stops: 5,
            ..Default::default()
        };
        assert_eq!(cap.check_sheet(&xml)?.color_stops, 5);
        limited(
            ConditionalFmtBudgetCap {
                max_color_scales: 1,
                ..cap
            }
            .check_sheet(&xml),
        );
        limited(
            ConditionalFmtBudgetCap {
                max_color_stops: 4,
                ..cap
            }
            .check_sheet(&xml),
        );
        for bad in [
            "",
            "FFFFFF",
            "#FF12345",
            "+1234567",
            "FF0011223",
            "FFaabbcc ",
            "FF00zz99",
            "ＦＦ123456",
        ] {
            assert!(check(&three.replace("ffA0B1c2", bad)).is_err());
        }
        for bad in [
            three.replace(r#"<color rgb="ffA0B1c2"/>"#, ""),
            three.replace(r#"rgb="00FFFFFF""#, r#"theme="1""#),
            three.replace(r#"val="50""#, r#"val="101""#),
            three.replace("percentile", "min"),
            three.replace("percentile", "unknown"),
            scale(1, r#"<cfvo type="num" val="NaN"/>"#),
            scale(1, r#"<cfvo type="num" val="1e999"/>"#),
            scale(1, r#"<cfvo type="num" val="1"/><cfvo type="num" val="2"/>"#),
            scale(1, "").replace(r#"<cfvo type="min"/>"#, ""),
        ] {
            assert!(check(&bad).is_err());
        }
        Ok(())
    }

    fn formula_positions(text: &str) -> [String; 4] {
        let xml = escape_attr(text);
        [
            expression(1, &xml),
            format!(
                r#"<cfRule type="cellIs" operator="between" priority="1"><formula>1</formula><formula>{xml}</formula></cfRule>"#
            ),
            format!(
                r#"<cfRule type="containsText" text="x" priority="1"><formula>{xml}</formula></cfRule>"#
            ),
            scale(1, &format!(r#"<cfvo type="formula" val="{xml}"/>"#)),
        ]
    }

    #[test]
    fn ltsc_limits_survive_all_operand_paths() -> Result<()> {
        for rule in formula_positions("=SUM(A1:B2)") {
            check(&rule)?;
        }
        for rule in formula_positions(&format!(r#"=A1="{}""#, "=".repeat(300))) {
            check(&rule)?;
        }
        check(&expression(1, &format!("SUM({}1)", "1,".repeat(254))))?;
        check(&expression(
            1,
            &format!("=\"{}\"", "é".repeat(MAX_FORMULA_CHARS - 2)),
        ))?;
        for text in [
            format!("SUM({}1)", "1,".repeat(255)),
            format!("{}1{}", "SUM(".repeat(65), ")".repeat(65)),
            format!("=\"{}\"", "é".repeat(MAX_FORMULA_CHARS - 1)),
            "1+".repeat(500),
        ] {
            for rule in formula_positions(&text) {
                limited(check(&rule));
            }
        }
        Ok(())
    }

    #[test]
    fn blocked_operands_are_redacted_even_in_unused_branches() -> Result<()> {
        check(&expression(1, r#"=A1="DDE()|[book]""#))?;
        check(&expression(1, "=\"a\tb\r\nc\""))?;
        for formula in [
            "[private.xlsx]Sheet!A1",
            "'[private.xlsx]Other'!A1",
            r#"="\\private\share""#,
            r#"="//private/share""#,
            "private|'topic'!item",
            r#"IF(FALSE,_xlfn.DdE("private","t","i"),1)"#,
            r#"HYPERLINK("https://private.example")"#,
            r#"INDIRECT("[private.xlsx]Sheet!A1")"#,
            "'private\u{e0061}'!A1",
            "'private\u{034f}'!A1",
            "SUM(private,",
        ] {
            for rule in formula_positions(formula) {
                assert_eq!(check(&rule), Err(blocked()));
            }
        }
        for rule in [
            expression(1, "D<!-- ignored -->D<![CDATA[E]]>(1,2,3)"),
            expression(1, "private&#124;'topic'!item"),
            scale(1, r#"<cfvo type="num" val="private"/>"#),
            scale(1, "").replace("FF000000", "private!"),
        ] {
            let err = check(&rule).unwrap_err();
            assert!(!format!("{err} {err:?}").contains("private"));
        }
        Ok(())
    }

    #[test]
    fn text_operators_must_match_the_rule_type() -> Result<()> {
        for kind in ["containsText", "notContainsText", "beginsWith", "endsWith"] {
            let rule = |op: &str| {
                check(&format!(
                    r#"<cfRule type="{kind}" operator="{op}" text="x" priority="1"/>"#
                ))
            };
            assert_eq!(rule(kind)?.rules, 1);
            if kind == "notContainsText" {
                assert_eq!(rule("notContains")?.rules, 1);
                assert!(matches!(rule("containsText"), Err(Error::Invalid(_))));
            } else {
                assert!(matches!(rule("notContains"), Err(Error::Invalid(_))));
            }
            assert!(matches!(rule("notContainsX"), Err(Error::Invalid(_))));
        }
        Ok(())
    }

    #[test]
    fn misplaced_or_ambiguous_markup_fails_closed() {
        let cap = ConditionalFmtBudgetCap::default();
        let rule = expression(1, "1");
        let valid = group("A1", &rule);
        for bad in [
            rule.clone(),
            format!("<extLst>{valid}</extLst>"),
            valid.replace("sqref=", r#"xmlns="other" sqref="#),
            valid.replace("<cfRule ", r#"<cfRule xmlns="other" "#),
            valid.replace("<formula>", r#"<formula xmlns="other">"#),
            group("A1", "<!--empty-->"),
            group("A1", &expression(0, "1")),
            group("A1", &expression(1, "<hidden/>")),
            group("A1", &rule.replace("expression", "dataBar")),
            group(
                "A1",
                &rule.replace("expression", r#"cellIs" operator="between"#),
            ),
            valid.repeat(2),
        ] {
            assert!(cap.check_sheet(&sheet(&bad)).is_err());
        }
    }

    #[test]
    fn xml_declarations_and_actual_element_depth() -> Result<()> {
        let cap = ConditionalFmtBudgetCap::default();
        let nested = |n| {
            sheet(&format!(
                "{}<!--</x>--><![CDATA[</x>]]><x attr='>'/>{}",
                "<x>".repeat(n),
                "</x>".repeat(n)
            ))
        };
        for sep in [" ", "\t", "\n", "\r\n"] {
            cap.check_sheet(&format!(
                "<?xml{sep}version='1.0'?>{}",
                nested(MAX_XML_DEPTH - 2)
            ))?;
        }
        limited(cap.check_sheet(&nested(MAX_XML_DEPTH - 1)));
        for bad in [
            "<!DOCTYPE worksheet>",
            "<?p ?>",
            "<!-->",
            "<![CDATA[>",
            "<?>",
        ] {
            assert!(cap.check_sheet(&format!("{bad}{}", sheet(""))).is_err());
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256, max_shrink_iters: 1024, failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0000_0052_0C05), ..ProptestConfig::default()
        })]

        #[test]
        fn rectangle_cost_matches_counting_rows_and_columns(
            rows in 1usize..=128, copies in 1usize..=16, rules in 1usize..=8,
        ) {
            let ranges = format!("B3:D{} ", rows + 2).repeat(copies);
            let body: String = (1..=rules).map(|i| expression(i, "TRUE")).collect();
            let xml = sheet(&group(&ranges, &body));
            let usage = ConditionalFmtBudgetCap::default().check_sheet(&xml)?;
            prop_assert_eq!(usage.formatted_cells, rows * 3 * copies * rules);
        }
    }
}
