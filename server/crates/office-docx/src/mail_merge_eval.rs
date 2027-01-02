//! Bounded Word field codes over validated mail-merge snapshots.
//!
//! Parse decoded instructions with [Field::parse], or collect fields in document
//! order with [parse_ooxml]. [evaluate] returns XML text for each result slot.
//! Cached results and record values are never interpreted as field instructions.
//! This module neither rewrites a package nor evaluates spreadsheet formulas.

#![forbid(unsafe_code)]

use crate::model::push_escaped_attr;
use crate::package::{parse_xml, DOCUMENT_PART, WML_NS};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// The outermost instruction counts as level one.
pub const MAX_DEPTH: usize = 8;
/// UTF-8 bytes per instruction including all nested instructions.
pub const MAX_FIELD_BYTES: usize = 4096;
/// Total instructions, including nested fields in both branches.
pub const MAX_FIELDS: usize = 1024;
/// UTF-8 bytes per input value or intermediate argument.
pub const MAX_VALUE_BYTES: usize = 32 * 1024;
/// Aggregate UTF-8 bytes after XML escaping.
pub const MAX_OUTPUT_BYTES: usize = 512 * 1024;

/// Exact column names and display values, as in a RecipientPreview snapshot.
pub type Record = BTreeMap<String, String>;

/// Failures never include input text or partially evaluated results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidXml,
    InvalidInstruction,
    UnknownField,
    MissingColumn,
    NoRecord,
    UnsafeText,
    DepthExceeded,
    TooManyFields,
    FieldTooLong,
    ValueTooLong,
    OutputTooLong,
}

type Result<T> = std::result::Result<T, Error>;

/// A parsed, depth-checked AST. Private nodes keep the bounds valid on reuse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Field {
    root: Expr,
    count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Expr {
    Text(String),
    MergeField(String),
    Next,
    If {
        left: Vec<Expr>,
        op: Comparison,
        right: Vec<Expr>,
        yes: Vec<Expr>,
        no: Vec<Expr>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Comparison {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Field {
    /// Parse one decoded Word instruction, optionally enclosed in braces.
    /// Nested instructions use braces, including inside quoted arguments.
    /// For example, IF { MERGEFIELD Qty } >= 2 "Dear { MERGEFIELD Name }" "".
    pub fn parse(code: &str) -> Result<Self> {
        if code.len() > MAX_FIELD_BYTES {
            return Err(Error::FieldTooLong);
        }
        check_text(code)?;
        let mut parser = Parser {
            rest: code.trim(),
            count: 0,
        };
        let wrapped = parser.take("{");
        let root = parser.instruction(1, true)?;
        if (wrapped && !parser.take("}")) || !parser.rest.trim().is_empty() {
            return Err(Error::InvalidInstruction);
        }
        Ok(Self {
            root,
            count: parser.count,
        })
    }
}

struct Parser<'a> {
    rest: &'a str,
    count: usize,
}

impl<'a> Parser<'a> {
    fn take(&mut self, prefix: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn word(&mut self) -> Result<&'a str> {
        let end = self
            .rest
            .find(|c: char| c.is_whitespace() || "{}\"=<>".contains(c))
            .unwrap_or(self.rest.len());
        let (word, rest) = self
            .rest
            .split_at_checked(end)
            .ok_or(Error::InvalidInstruction)?;
        if word.is_empty() || word.starts_with('\\') {
            return Err(Error::InvalidInstruction);
        }
        self.rest = rest;
        Ok(word)
    }

    fn space(&mut self) -> Result<()> {
        let rest = self.rest.trim_start();
        if rest.len() == self.rest.len() {
            return Err(Error::InvalidInstruction);
        }
        self.rest = rest;
        Ok(())
    }

    fn instruction(&mut self, depth: usize, allow_next: bool) -> Result<Expr> {
        if depth > MAX_DEPTH {
            return Err(Error::DepthExceeded);
        }
        self.count = self.count.checked_add(1).ok_or(Error::TooManyFields)?;
        self.rest = self.rest.trim_start();
        let expr = match self.word()?.to_ascii_uppercase().as_str() {
            "MERGEFIELD" => {
                self.space()?;
                let name = if self.take("\"") {
                    let (name, rest) =
                        self.rest.split_once('"').ok_or(Error::InvalidInstruction)?;
                    self.rest = rest;
                    name
                } else {
                    self.word()?
                };
                if name.trim().is_empty() || name.contains(['{', '}', '\\']) {
                    return Err(Error::InvalidInstruction);
                }
                Expr::MergeField(name.to_owned())
            }
            "NEXT" if allow_next => Expr::Next,
            "NEXT" => return Err(Error::InvalidInstruction),
            "IF" => {
                self.space()?;
                let left = self.argument(depth, false)?;
                self.rest = self.rest.trim_start();
                let op = [
                    ("<>", Comparison::Ne),
                    ("<=", Comparison::Le),
                    (">=", Comparison::Ge),
                    ("=", Comparison::Eq),
                    ("<", Comparison::Lt),
                    (">", Comparison::Gt),
                ]
                .into_iter()
                .find_map(|(token, op)| self.take(token).then_some(op))
                .ok_or(Error::InvalidInstruction)?;
                self.rest = self.rest.trim_start();
                let right = self.argument(depth, false)?;
                self.space()?;
                let yes = self.argument(depth, allow_next)?;
                self.space()?;
                let no = self.argument(depth, allow_next)?;
                Expr::If {
                    left,
                    op,
                    right,
                    yes,
                    no,
                }
            }
            _ => return Err(Error::UnknownField),
        };
        self.rest = self.rest.trim_start();
        // Word commonly adds this formatting-only switch.
        if self.take("\\*") {
            self.space()?;
            if !self.word()?.eq_ignore_ascii_case("MERGEFORMAT") {
                return Err(Error::InvalidInstruction);
            }
            self.rest = self.rest.trim_start();
        }
        Ok(expr)
    }

    fn argument(&mut self, depth: usize, allow_next: bool) -> Result<Vec<Expr>> {
        let quoted = self.take("\"");
        let mut parts = Vec::new();
        loop {
            if quoted && self.take("\"") {
                return Ok(parts);
            }
            if self.take("{") {
                let child = depth.checked_add(1).ok_or(Error::DepthExceeded)?;
                parts.push(self.instruction(child, allow_next)?);
                if !self.take("}") {
                    return Err(Error::InvalidInstruction);
                }
            } else if quoted {
                let end = self
                    .rest
                    .find(['"', '{', '}'])
                    .ok_or(Error::InvalidInstruction)?;
                let (text, rest) = self
                    .rest
                    .split_at_checked(end)
                    .ok_or(Error::InvalidInstruction)?;
                if text.is_empty() {
                    return Err(Error::InvalidInstruction);
                }
                parts.push(Expr::Text(text.to_owned()));
                self.rest = rest;
            } else {
                parts.push(Expr::Text(self.word()?.to_owned()));
            }
            if !quoted {
                return Ok(parts);
            }
        }
    }
}

fn charge_fields(total: &mut usize, field: &Field) -> Result<()> {
    *total = total
        .checked_add(field.count)
        .filter(|&n| n <= MAX_FIELDS)
        .ok_or(Error::TooManyFields)?;
    Ok(())
}

fn append(out: &mut String, text: &str, limit: usize, error: Error) -> Result<()> {
    if out.len().checked_add(text.len()).is_none_or(|n| n > limit) {
        return Err(error);
    }
    out.push_str(text);
    Ok(())
}

// Discarded markers cannot close, separate or reopen a live field. A whole
// discarded field has no effect, even inside a live field's cached result.
fn check_discarded_markers(subtree: roxmltree::Node<'_, '_>) -> Result<()> {
    let mut depth = 0usize;
    for marker in subtree
        .descendants()
        .filter(|n| n.has_tag_name((WML_NS, "fldChar")))
    {
        match marker.attribute((WML_NS, "fldCharType")) {
            Some("begin") => depth += 1,
            Some("end") => depth = depth.checked_sub(1).ok_or(Error::InvalidInstruction)?,
            Some("separate") if depth > 0 => {}
            _ => return Err(Error::InvalidInstruction),
        }
    }
    if depth != 0 {
        return Err(Error::InvalidInstruction);
    }
    Ok(())
}

/// Collect simple fields and complex fields with an optional result separator.
/// Skip tracked deletions and keep moves only at their accepted destination.
/// Only actual field markers introduce nesting in complex instructions.
/// Reject fields inside cached results so those cannot advance the record.
pub fn parse_ooxml(xml: &str) -> Result<Vec<Field>> {
    if xml.len() > crate::Limits::default().max_document_xml_bytes {
        return Err(Error::InvalidXml);
    }
    let doc = parse_xml(DOCUMENT_PART, xml).map_err(|_| Error::InvalidXml)?;
    let mut fields = Vec::new();
    let mut count = 0;
    let mut code = String::new();
    let mut depth = 0usize;
    let mut cached = false;
    let mut simple_end = 0;
    let mut discarded_end = 0;
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        if node.range().start < discarded_end {
            continue;
        }
        if node.has_tag_name((WML_NS, "del")) || node.has_tag_name((WML_NS, "moveFrom")) {
            if depth > 0 {
                check_discarded_markers(node)?;
            }
            discarded_end = node.range().end;
            continue;
        }
        let tag = node.tag_name().name();
        if tag == "t" && depth > 0 && !cached && node.tag_name().namespace() == Some(WML_NS) {
            return Err(Error::InvalidInstruction);
        }
        if !matches!(tag, "fldSimple" | "fldChar" | "instrText" | "delInstrText") {
            continue;
        }
        if node.tag_name().namespace() != Some(WML_NS) || node.range().start < simple_end {
            return Err(Error::InvalidInstruction);
        }
        let field = match tag {
            "fldSimple" if depth == 0 => {
                simple_end = node.range().end;
                Field::parse(
                    node.attribute((WML_NS, "instr"))
                        .ok_or(Error::InvalidInstruction)?,
                )?
            }
            "fldChar" => match node.attribute((WML_NS, "fldCharType")) {
                Some("begin") if !cached => {
                    depth = depth
                        .checked_add(1)
                        .filter(|&n| n <= MAX_DEPTH)
                        .ok_or(Error::DepthExceeded)?;
                    if depth > 1 {
                        append(&mut code, "{", MAX_FIELD_BYTES, Error::FieldTooLong)?;
                    }
                    continue;
                }
                Some("separate") if depth > 0 && !cached => {
                    cached = true;
                    continue;
                }
                Some("end") => {
                    depth = depth.checked_sub(1).ok_or(Error::InvalidInstruction)?;
                    cached = false;
                    if depth > 0 {
                        append(&mut code, "}", MAX_FIELD_BYTES, Error::FieldTooLong)?;
                        continue;
                    }
                    // A child cannot supply a missing parent opcode. In
                    // particular, a lone nested NEXT is not a valid field.
                    if code.trim_start().starts_with('{') {
                        return Err(Error::InvalidInstruction);
                    }
                    let field = Field::parse(&code)?;
                    code.clear();
                    field
                }
                _ => return Err(Error::InvalidInstruction),
            },
            "instrText" if depth > 0 && !cached => {
                for child in node.children() {
                    let text = child
                        .text()
                        .filter(|s| child.is_text() && !s.contains(['{', '}']))
                        .ok_or(Error::InvalidInstruction)?;
                    append(&mut code, text, MAX_FIELD_BYTES, Error::FieldTooLong)?;
                }
                continue;
            }
            _ => return Err(Error::InvalidInstruction),
        };
        charge_fields(&mut count, &field)?;
        fields.push(field);
    }
    if depth != 0 {
        return Err(Error::InvalidInstruction);
    }
    Ok(fields)
}

// Canonical sign, integer, fraction. Compare decimal strings exactly, even
// for identifiers and amounts beyond the precision of floating point.
fn decimal(text: &str) -> Option<(bool, &str, &str)> {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if (whole.is_empty() && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole = whole.trim_start_matches('0');
    let fraction = fraction.trim_end_matches('0');
    let negative = text.starts_with('-') && !(whole.is_empty() && fraction.is_empty());
    Some((negative, whole, fraction))
}

impl Comparison {
    fn matches(self, left: &str, right: &str) -> bool {
        let order = match (decimal(left), decimal(right)) {
            (Some((a, x, f)), Some((b, y, g))) if a == b => {
                let magnitude = (x.len(), x, f).cmp(&(y.len(), y, g));
                if a {
                    magnitude.reverse()
                } else {
                    magnitude
                }
            }
            (Some((a, ..)), Some((b, ..))) => b.cmp(&a),
            _ => left.cmp(right),
        };
        match self {
            Self::Eq => order == Ordering::Equal,
            Self::Ne => order != Ordering::Equal,
            Self::Lt => order == Ordering::Less,
            Self::Le => order != Ordering::Greater,
            Self::Gt => order == Ordering::Greater,
            Self::Ge => order != Ordering::Less,
        }
    }
}

fn check_text(text: &str) -> Result<()> {
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return Err(Error::UnsafeText);
    }
    Ok(())
}

fn check_formula(text: &str) -> Result<()> {
    let start = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if start.starts_with(['=', '+', '-', '@']) && decimal(start.trim_end()).is_none() {
        return Err(Error::UnsafeText);
    }
    Ok(())
}

// Charge the exact entity expansion before allocating the result slot.
fn escaped_len(text: &str) -> Result<usize> {
    text.chars().try_fold(0usize, |bytes, c| {
        let len = match c {
            '&' => 5,
            '<' | '>' => 4,
            '"' | '\'' => 6,
            _ => c.len_utf8(),
        };
        bytes.checked_add(len).ok_or(Error::OutputTooLong)
    })
}

/// One escaped string per top-level field (empty for NEXT) and the final
/// zero-based record index. A failed evaluation exposes neither.
#[derive(Debug, Eq, PartialEq)]
pub struct Evaluation {
    pub results: Vec<String>,
    pub record_index: usize,
}

/// Only the selected branch is evaluated. Two decimal operands compare
/// numerically, otherwise comparison is case-sensitive and lexicographic.
/// Values with control characters or formula prefixes are refused, except
/// that signed decimal numbers are safe. No record is reused after exhaustion.
pub fn evaluate(fields: &[Field], records: &[Record], start: usize) -> Result<Evaluation> {
    if start >= records.len() {
        return Err(Error::NoRecord);
    }
    let mut index = start;
    let mut results = Vec::new();
    let mut count = 0;
    let mut bytes = 0usize;
    for field in fields {
        charge_fields(&mut count, field)?;
        let raw = render(std::slice::from_ref(&field.root), records, &mut index)?;
        check_formula(&raw)?;
        let len = escaped_len(&raw)?;
        bytes = bytes
            .checked_add(len)
            .filter(|&n| n <= MAX_OUTPUT_BYTES)
            .ok_or(Error::OutputTooLong)?;
        let mut escaped = String::with_capacity(len);
        push_escaped_attr(&mut escaped, &raw);
        results.push(escaped);
    }
    Ok(Evaluation {
        results,
        record_index: index,
    })
}

fn render(parts: &[Expr], records: &[Record], index: &mut usize) -> Result<String> {
    let mut out = String::new();
    for expr in parts {
        let value = match expr {
            Expr::Text(text) => text,
            Expr::MergeField(name) => {
                let value = records
                    .get(*index)
                    .ok_or(Error::NoRecord)?
                    .get(name)
                    .ok_or(Error::MissingColumn)?;
                if value.len() > MAX_VALUE_BYTES {
                    return Err(Error::ValueTooLong);
                }
                check_text(value)?;
                check_formula(value)?;
                value
            }
            Expr::Next => {
                *index = index
                    .checked_add(1)
                    .filter(|&i| i < records.len())
                    .ok_or(Error::NoRecord)?;
                continue;
            }
            Expr::If {
                left,
                op,
                right,
                yes,
                no,
            } => {
                let lhs = render(left, records, index)?;
                let rhs = render(right, records, index)?;
                let branch = if op.matches(&lhs, &rhs) { yes } else { no };
                &render(branch, records, index)?
            }
        };
        append(&mut out, value, MAX_VALUE_BYTES, Error::ValueTooLong)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(value: &str) -> Record {
        Record::from([("Name".into(), value.into())])
    }

    fn run(code: &str, value: &str) -> Result<Evaluation> {
        evaluate(&[Field::parse(code)?], &[record(value)], 0)
    }

    #[test]
    fn word_fields_ignore_cached_results_and_escape_once() -> Result<()> {
        let xml = format!(
            r#"<w:p xmlns:w="{WML_NS}">
            <w:r><w:fldChar w:fldCharType="begin"/></w:r>
            <w:r><w:instrText> IF "</w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="begin"/></w:r>
            <w:r><w:instrText>MERGE</w:instrText></w:r>
            <w:r><w:instrText>FIELD Name</w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="separate"/><w:t>stale</w:t></w:r>
            <w:r><w:fldChar w:fldCharType="end"/></w:r>
            <w:r><w:instrText>" = "A&amp;B" "X &lt; Y" "bad"</w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="separate"/><w:t>cached</w:t></w:r>
            <w:r><w:fldChar w:fldCharType="end"/></w:r>
            <w:fldSimple w:instr="next"/>
            <w:fldSimple w:instr="MergeField &quot;Full Name&quot; \* MERGEFORMAT">
              <w:r><w:t>old</w:t></w:r>
            </w:fldSimple>
        </w:p>"#
        );
        let fields = parse_ooxml(&xml)?;
        let second = Record::from([("Full Name".into(), "李<&>\"' {NEXT} &lt;".into())]);
        let result = evaluate(&fields, &[record("A&B"), second], 0)?;
        assert_eq!(result.record_index, 1);
        assert_eq!(
            result.results,
            [
                "X &lt; Y",
                "",
                "李&lt;&amp;&gt;&quot;&apos; {NEXT} &amp;lt;"
            ]
        );
        Ok(())
    }

    #[test]
    fn deleted_fields_neither_advance_nor_consume_result_slots() -> Result<()> {
        let name = r#"<w:fldSimple w:instr="MERGEFIELD Name"/>"#;
        let simple = r#"<w:fldSimple w:instr="NEXT"/>"#;
        let complex = r#"<w:r><w:fldChar w:fldCharType="begin"/>
            <w:instrText>NEXT</w:instrText><w:fldChar w:fldCharType="separate"/>
            <w:t>stale</w:t><w:fldChar w:fldCharType="end"/></w:r>"#;
        for next in [simple, complex] {
            let xml = format!(
                r#"<w:p xmlns:w="{WML_NS}">
                    <w:del>{simple}{complex}</w:del>{name}
                    <w:ins>{next}</w:ins>
                    <w:del><w:ins>{next}</w:ins>{name}</w:del>{name}
                    <w:del>{}</w:del>
                </w:p>"#,
                complex.replace("w:instrText", "w:delInstrText")
            );
            let fields = parse_ooxml(&xml)?;
            let rows = [record("Alice"), record("Bob")];
            let result = evaluate(&fields, &rows, 0)?;
            assert_eq!(result.results, ["Alice", "", "Bob"]);
            assert_eq!(result.record_index, 1);
            assert_eq!(evaluate(&fields, &rows, 1), Err(Error::NoRecord));
        }
        Ok(())
    }

    #[test]
    fn discarded_markers_must_not_bridge_live_complex_fields() {
        let begin = r#"<w:fldChar w:fldCharType="begin"/>"#;
        let end = r#"<w:fldChar w:fldCharType="end"/>"#;
        let sep = r#"<w:fldChar w:fldCharType="separate"/>"#;
        let next = "<w:instrText>NEXT</w:instrText>";
        for tag in ["del", "moveFrom"] {
            let discard = |body: &str| format!("<w:{tag}>{body}</w:{tag}>");
            for body in [
                format!("{}{next}{end}", discard(begin)),
                format!("{begin}{next}{}", discard(end)),
                format!("{begin}{next}{}{end}", discard(sep)),
                format!("{begin}{next}{}{end}", discard(&format!("{end}{begin}"))),
            ] {
                let xml = format!(r#"<w:p xmlns:w="{WML_NS}">{body}</w:p>"#);
                assert_eq!(parse_ooxml(&xml), Err(Error::InvalidInstruction), "{body}");
            }
            let hidden = discard(&format!("{begin}{next}{sep}{end}"));
            let xml = format!(r#"<w:p xmlns:w="{WML_NS}">{begin}{next}{sep}{hidden}{end}</w:p>"#);
            assert_eq!(
                parse_ooxml(&xml),
                Ok(vec![Field::parse("NEXT").expect("live NEXT")])
            );
        }
    }

    #[test]
    fn moved_next_advances_once_at_the_destination() -> Result<()> {
        let complex = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>
            <w:r><w:instrText>NEXT</w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="end"/></w:r>"#;
        let name = r#"<w:fldSimple w:instr="MERGEFIELD Name"/>"#;
        for next in [complex, r#"<w:fldSimple w:instr="NEXT"/>"#] {
            let xml = format!(
                r#"<w:p xmlns:w="{WML_NS}">
                    <w:moveFromRangeStart w:id="1" w:name="m"/>
                    <w:moveFrom w:id="2">{next}</w:moveFrom>
                    <w:moveFromRangeEnd w:id="1"/>
                    {name}
                    <w:moveToRangeStart w:id="3" w:name="m"/>
                    <w:moveTo w:id="4">{next}</w:moveTo>
                    <w:moveToRangeEnd w:id="3"/>
                    {name}
                </w:p>"#
            );
            let fields = parse_ooxml(&xml)?;
            let result = evaluate(&fields, &[record("Alice"), record("Bob")], 0)?;
            assert_eq!(result.results, ["Alice", "", "Bob"]);
            assert_eq!(result.record_index, 1);
        }
        Ok(())
    }

    #[test]
    fn comparisons_are_exact_and_use_unescaped_operands() -> Result<()> {
        for (left, op, right, expected) in [
            ("001.200", "=", "1.2", "yes"),
            ("A&B", "<>", "A&B", "no"),
            ("A", "<", "B", "yes"),
            ("-10.1", "<=", "-2", "yes"),
            ("9007199254740993", ">", "9007199254740992", "yes"),
            ("2", ">=", "10", "no"),
            ("-0", "=", "+0.00", "yes"),
            ("-.25", "<", ".25", "yes"),
        ] {
            let code = format!(r#"IF {{MERGEFIELD Name}}{op}"{right}" "yes" "no""#);
            assert_eq!(run(&code, left)?.results, [expected], "{code}");
        }
        Ok(())
    }

    #[test]
    fn only_selected_branches_read_and_advance() -> Result<()> {
        let fields = [
            Field::parse(r#"{ IF 1 = 1 "Hi {MERGEFIELD Name}{NEXT}" {MERGEFIELD Missing} }"#)?,
            Field::parse(r#"IF 1 <> 1 {NEXT} {MERGEFIELD Name}"#)?,
        ];
        let rows = [record("skip"), record("A"), record("B")];
        let result = evaluate(&fields, &rows, 1)?;
        assert_eq!(result.results, ["Hi A", "B"]);
        assert_eq!(result.record_index, 2);
        assert_eq!(evaluate(&fields, &rows, 2), Err(Error::NoRecord));
        assert_eq!(evaluate(&fields, &rows, usize::MAX), Err(Error::NoRecord));
        assert_eq!(run("MERGEFIELD Missing", "A"), Err(Error::MissingColumn));
        Ok(())
    }

    #[test]
    fn reject_unknown_even_in_dead_branch_and_malformed_codes() {
        assert_eq!(
            Field::parse("IF 1 = 1 ok {DDE cmd}"),
            Err(Error::UnknownField)
        );
        for code in [
            "",
            "NEXT extra",
            "MERGEFIELD",
            "MERGEFIELD \"\"",
            "MERGEFIELD a \\b",
            "MERGEFIELD \"a",
            "{NEXT",
            "NEXT}",
            "IF a == b yes no",
            "IF a = b yes",
            "IF {NEXT} = a b c",
            "IF 0 = 0 \"bad}\" ok",
            "IF 0 = 0 {NEXT ok",
            "IF 0 = 0 ok \"{MERGEFIELD x}\" extra",
            "IF a = b \\x no",
        ] {
            assert!(Field::parse(code).is_err(), "{code}");
        }
    }

    #[test]
    fn reject_unsafe_data_and_generated_literals() {
        for value in [
            "=1+1",
            " +cmd",
            "-2+3",
            "\u{feff}@SUM",
            "\t=x",
            "a\nb",
            "a\0",
            "\u{7f}",
            "\u{85}",
            "\u{fffe}",
            "\u{ffff}",
        ] {
            assert_eq!(run("MERGEFIELD Name", value), Err(Error::UnsafeText));
        }
        assert_eq!(run("IF 1 = 1 \"=1\" ok", ""), Err(Error::UnsafeText));
        assert_eq!(Field::parse("NEXT\0"), Err(Error::UnsafeText));
    }

    #[test]
    fn depth_includes_the_root_and_inactive_branches() -> Result<()> {
        let mut code = "MERGEFIELD Name".to_owned();
        for _ in 1..MAX_DEPTH {
            code = format!("IF 1 = 1 {{{code}}} no");
        }
        assert_eq!(run(&code, "A")?.results, ["A"]);
        let too_deep = format!("IF 1 = 1 yes {{{code}}}");
        assert_eq!(Field::parse(&too_deep), Err(Error::DepthExceeded));
        Ok(())
    }

    #[test]
    fn byte_and_field_caps_include_nested_and_escaped_content() -> Result<()> {
        let code = format!("{:width$}", "MERGEFIELD Name", width = MAX_FIELD_BYTES);
        let field = Field::parse(&code)?;
        assert_eq!(Field::parse(&format!("{code}x")), Err(Error::FieldTooLong));
        let full = "é".repeat(MAX_VALUE_BYTES / 2);
        assert_eq!(run(&code, &format!("{full}x")), Err(Error::ValueTooLong));
        let fields = vec![field; MAX_OUTPUT_BYTES / MAX_VALUE_BYTES];
        let ok = evaluate(&fields, &[record(&full)], 0)?;
        assert_eq!(
            ok.results.iter().map(String::len).sum::<usize>(),
            MAX_OUTPUT_BYTES
        );
        assert_eq!(
            evaluate(&fields, &[record(&"&".repeat(MAX_VALUE_BYTES))], 0),
            Err(Error::OutputTooLong)
        );
        let nested = Field::parse("IF 1 = 1 a {NEXT}")?;
        let mut many = vec![nested; MAX_FIELDS / 2];
        assert!(evaluate(&many, &[Record::new()], 0).is_ok());
        many.push(Field::parse("NEXT")?);
        assert_eq!(
            evaluate(&many, &[Record::new()], 0),
            Err(Error::TooManyFields)
        );
        Ok(())
    }

    #[test]
    fn xml_expansion_cost_matches_the_writer() -> Result<()> {
        let value = "é<😀>&\"'";
        let result = run("MERGEFIELD Name", value)?;
        assert_eq!(
            escaped_len(value)?,
            result.results.iter().map(String::len).sum::<usize>()
        );
        let mut fields = vec![Field::parse("MERGEFIELD Name")?; MAX_OUTPUT_BYTES / MAX_VALUE_BYTES];
        let exact = format!("{}&", "a".repeat(MAX_VALUE_BYTES - 5));
        let rows = [record(&exact)];
        assert!(evaluate(&fields, &rows, 0).is_ok());
        fields.push(Field::parse("IF 1 = 1 x y")?);
        assert_eq!(evaluate(&fields, &rows, 0), Err(Error::OutputTooLong));
        Ok(())
    }

    #[test]
    fn xml_requires_balanced_markers_and_safe_instructions() {
        let begin = r#"<w:fldChar w:fldCharType="begin"/>"#;
        let end = r#"<w:fldChar w:fldCharType="end"/>"#;
        let sep = r#"<w:fldChar w:fldCharType="separate"/>"#;
        for body in [
            begin.to_owned(),
            end.to_owned(),
            sep.to_owned(),
            format!("{begin}{sep}{sep}{end}"),
            format!("<w:moveFrom>{begin}</w:moveFrom><w:instrText>NEXT</w:instrText>{end}"),
            format!("{begin}{begin}<w:instrText>NEXT</w:instrText>{end}{end}"),
            format!("{begin}<w:t>ignored</w:t><w:instrText>NEXT</w:instrText>{end}"),
            "<fldSimple instr=\"NEXT\"/>".into(),
            "<w:instrText>NEXT</w:instrText>".into(),
            "<w:fldSimple w:instr=\"INCLUDETEXT x\"/>".into(),
            "<w:fldSimple w:instr=\"NEXT\"><w:fldSimple w:instr=\"NEXT\"/></w:fldSimple>".into(),
            format!("{begin}<w:instrText>NEXT</w:instrText>{sep}{begin}{end}{end}"),
        ] {
            let xml = format!(r#"<w:p xmlns:w="{WML_NS}">{body}</w:p>"#);
            assert!(parse_ooxml(&xml).is_err(), "{body}");
        }
        let xml = format!(
            r#"<w:p xmlns:w="{WML_NS}">{}</w:p>"#,
            begin.repeat(MAX_DEPTH + 1)
        );
        assert_eq!(parse_ooxml(&xml), Err(Error::DepthExceeded));
        assert_eq!(
            parse_ooxml("<!DOCTYPE p [<!ENTITY x 'a'>]><p>&x;</p>"),
            Err(Error::InvalidXml)
        );
    }
}
