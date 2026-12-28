//! Strict, in-memory Word mail merge over a literal CSV table.
//!
//! [MailMergePlan::parse] accepts an unpacked WordprocessingML document or a
//! single paragraph. The supported subset is plain paragraphs, runs, text and
//! simple or complex MERGEFIELDs. Field depth is one, including cached results.
//! [MailMergePlan::expand] builds fresh, static document XML per recipient.
//! No source markup, field codes, cached results or formatting are copied.
//! The plan does not authorize opening or saving the original package.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use roxmltree::{Document, Node, ParsingOptions};

use crate::mail_merge::{CellValue, DataSourceFormat, DataTable, FormulaStatus, TableLimits};
pub use crate::mail_merge_eval::{MAX_FIELDS, MAX_FIELD_BYTES, MAX_VALUE_BYTES};
use crate::model::{push_escaped_text, tag_header};
use crate::package::WML_NS as W;

pub const MAX_IDENTIFIER_BYTES: usize = 64;
pub const MAX_RECIPIENTS: usize = 10_000;
pub const MAX_DOCUMENT_BYTES: usize = 512 * 1024;
pub const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidXml,
    UnsupportedStructure,
    InvalidField,
    InvalidIdentifier,
    InvalidTable,
    MissingColumn,
    Limit(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX mail merge guard {self:?}")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

fn charge(used: usize, bytes: usize, limit: usize, what: &'static str) -> Result<usize> {
    used.checked_add(bytes)
        .filter(|&n| n <= limit)
        .ok_or(Error::Limit(what))
}

fn identifier(name: &str) -> Result<&str> {
    if name.len() > MAX_IDENTIFIER_BYTES
        || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Error::InvalidIdentifier);
    }
    Ok(name)
}

/// Parse a decoded instruction. Names match `[A-Za-z_][A-Za-z0-9_]*` with a
/// 64-byte limit. Only ASCII spaces separate tokens. Quotes around a name
/// and the formatting-only `\* MERGEFORMAT` are optional.
pub fn parse_merge_field(code: &str) -> Result<&str> {
    if code.len() > MAX_FIELD_BYTES {
        return Err(Error::Limit("instruction"));
    }
    let mut words = code.split(' ').filter(|word| !word.is_empty());
    if !words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("MERGEFIELD"))
    {
        return Err(Error::InvalidField);
    }
    let token = words.next().ok_or(Error::InvalidField)?;
    let name = token
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(token);
    if let Some(switch) = words.next() {
        if switch != "\\*"
            || !words
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("MERGEFORMAT"))
            || words.next().is_some()
        {
            return Err(Error::InvalidField);
        }
    }
    identifier(name)
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
}

enum CellTarget {
    Csv,
    WordText,
}

// Match mail_merge_eval's signed decimal grammar without reformatting the digits.
fn is_signed_decimal(value: &str) -> bool {
    let Some(digits) = value.trim().strip_prefix(['+', '-']) else {
        return false;
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    !(whole.is_empty() && fraction.is_empty())
        && whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
}

/// Strip controls and bidi formatting. For CSV, prefix formula-like values
/// (including signed numbers) with an apostrophe before any leading whitespace.
pub fn sanitize_value(value: &str) -> Result<String> {
    sanitize_cell(value, CellTarget::Csv)
}

fn sanitize_cell(value: &str, target: CellTarget) -> Result<String> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(Error::Limit("cell"));
    }
    let mut clean: String = value.chars().filter(|&c| !unsafe_char(c)).collect();
    // An apostrophe would be visible in static Word text.
    if matches!(target, CellTarget::WordText) && is_signed_decimal(&clean) {
        return Ok(clean);
    }
    // Joiners are meaningful in names and emoji, but cannot hide a prefix.
    if clean
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '\u{200c}' | '\u{200d}'))
        .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
    {
        charge(clean.len(), 1, MAX_VALUE_BYTES, "cell")?;
        clean.insert(0, '\'');
    }
    Ok(clean)
}

/// Encode one decoded cell for comma-separated CSV, with quotes doubled.
/// Quoting alone would still let a spreadsheet interpret a formula.
pub fn sanitize_csv_cell(value: &str) -> Result<String> {
    let clean = sanitize_value(value)?;
    Ok(format!("\"{}\"", clean.replace('"', "\"\"")))
}

fn parse_xml(xml: &str) -> Result<Document<'_>> {
    if xml.len() > crate::Limits::default().max_document_xml_bytes {
        return Err(Error::Limit("template"));
    }
    // Bound namespace expansion and attribute comparisons before building the tree.
    let mut namespaces = 0;
    for part in xml.split('<').skip(1) {
        let header = tag_header(part).unwrap_or(part);
        namespaces = charge(
            namespaces,
            header.matches("xmlns").count(),
            256,
            "namespaces",
        )?;
        if header.matches('=').count() > 128 {
            return Err(Error::Limit("XML attributes"));
        }
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|_| Error::InvalidXml)?;
    for node in doc.descendants() {
        if node.ancestors().nth(MAX_XML_DEPTH).is_some() {
            return Err(Error::Limit("XML depth"));
        }
        if node.is_element() && node.tag_name().namespace() != Some(W) {
            return Err(Error::UnsupportedStructure);
        }
        if node.is_pi() || node.is_comment() {
            return Err(Error::UnsupportedStructure);
        }
        if node.is_text()
            && !node.text().is_some_and(|t| t.trim().is_empty())
            && !node
                .parent()
                .is_some_and(|p| matches!(p.tag_name().name(), "t" | "instrText"))
        {
            return Err(Error::UnsupportedStructure);
        }
    }
    Ok(doc)
}

#[derive(Debug)]
struct Placeholder {
    name: String,
    offset: usize,
}

/// Insertion offsets refer only to the immutable, escaped paragraph text.
#[derive(Debug)]
pub struct MailMergePlan {
    xml: String,
    fields: Vec<Placeholder>,
}

enum State {
    Text,
    Instruction(String),
    Cached,
    SimpleResult,
}

impl MailMergePlan {
    pub fn parse(xml: &str) -> Result<Self> {
        let doc = parse_xml(xml)?;
        let root = doc.root_element();
        let mut plan = Self {
            xml: format!(r#"<w:document xmlns:w="{W}"><w:body>"#),
            fields: Vec::new(),
        };
        if root.has_tag_name((W, "p")) {
            plan.paragraph(root)?;
        } else {
            let mut children = root.children().filter(Node::is_element);
            let body = children
                .next()
                .filter(|n| n.has_tag_name((W, "body")))
                .ok_or(Error::UnsupportedStructure)?;
            if !root.has_tag_name((W, "document")) || children.next().is_some() {
                return Err(Error::UnsupportedStructure);
            }
            for p in body.children().filter(Node::is_element) {
                plan.paragraph(p)?;
            }
        }
        plan.xml.push_str("</w:body></w:document>");
        if plan.fields.is_empty() {
            return Err(Error::InvalidField);
        }
        if plan.xml.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Limit("document"));
        }
        Ok(plan)
    }

    /// Exact, case-sensitive column names in occurrence order, including repeats.
    pub fn fields(&self) -> impl ExactSizeIterator<Item = &str> {
        self.fields.iter().map(|field| field.name.as_str())
    }

    fn placeholder(&mut self, code: &str) -> Result<()> {
        if self.fields.len() >= MAX_FIELDS {
            return Err(Error::Limit("fields"));
        }
        self.fields.push(Placeholder {
            name: parse_merge_field(code)?.to_owned(),
            offset: self.xml.len(),
        });
        Ok(())
    }

    fn paragraph(&mut self, p: Node<'_, '_>) -> Result<()> {
        if !p.has_tag_name((W, "p")) {
            return Err(Error::UnsupportedStructure);
        }
        self.xml.push_str(r#"<w:p><w:r><w:t xml:space="preserve">"#);
        let mut state = State::Text;
        for child in p.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "r" => self.run(child, &mut state)?,
                "fldSimple" if matches!(state, State::Text) => {
                    self.placeholder(child.attribute((W, "instr")).ok_or(Error::InvalidField)?)?;
                    for run in child.children().filter(Node::is_element) {
                        if !run.has_tag_name((W, "r")) {
                            return Err(Error::InvalidField);
                        }
                        self.run(run, &mut State::SimpleResult)?;
                    }
                }
                _ => return Err(Error::UnsupportedStructure),
            }
        }
        if !matches!(state, State::Text) {
            return Err(Error::InvalidField);
        }
        self.xml.push_str("</w:t></w:r></w:p>");
        if self.xml.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Limit("document"));
        }
        Ok(())
    }

    fn run(&mut self, run: Node<'_, '_>, state: &mut State) -> Result<()> {
        for node in run.children().filter(Node::is_element) {
            if node.children().any(|child| !child.is_text()) {
                return Err(Error::InvalidField);
            }
            let text = node.text().unwrap_or_default();
            match (node.tag_name().name(), &mut *state) {
                ("t", State::Text) => {
                    let mut size = self.xml.len();
                    for c in text.chars() {
                        if unsafe_char(c) {
                            return Err(Error::UnsupportedStructure);
                        }
                        let bytes = match c {
                            '&' => 5,
                            '<' | '>' => 4,
                            _ => c.len_utf8(),
                        };
                        size = charge(size, bytes, MAX_DOCUMENT_BYTES, "document")?;
                    }
                    push_escaped_text(&mut self.xml, text);
                }
                ("t", State::Cached | State::SimpleResult) => {}
                ("instrText", State::Instruction(code)) => {
                    charge(code.len(), text.len(), MAX_FIELD_BYTES, "instruction")?;
                    code.push_str(text);
                }
                ("fldChar", current) if text.is_empty() => {
                    *state = match (node.attribute((W, "fldCharType")), current) {
                        (Some("begin"), State::Text) => State::Instruction(String::new()),
                        (Some("separate"), State::Instruction(code)) => {
                            self.placeholder(code)?;
                            State::Cached
                        }
                        (Some("end"), State::Instruction(code)) => {
                            self.placeholder(code)?;
                            State::Text
                        }
                        (Some("end"), State::Cached) => State::Text,
                        _ => return Err(Error::InvalidField),
                    };
                }
                _ => return Err(Error::InvalidField),
            }
        }
        Ok(())
    }

    /// Expand a table from [crate::mail_merge::parse_csv]. Static Word text
    /// preserves signed decimal literals. A malformed row, missing header or
    /// budget failure discards the entire batch.
    pub fn expand(&self, table: &DataTable) -> Result<Vec<String>> {
        let limits = TableLimits::default();
        if table.rows.len() > MAX_RECIPIENTS {
            return Err(Error::Limit("recipients"));
        }
        if table.format != DataSourceFormat::Csv
            || table.rows.is_empty()
            || table.headers.is_empty()
            || table.headers.len() > limits.max_columns
        {
            return Err(Error::InvalidTable);
        }
        let mut names = BTreeSet::new();
        for header in &table.headers {
            if !names.insert(identifier(header)?.to_ascii_lowercase()) {
                return Err(Error::InvalidTable);
            }
        }
        let columns = self
            .fields()
            .map(|name| table.header_index(name).ok_or(Error::MissingColumn))
            .collect::<Result<Vec<_>>>()?;

        let mut documents = Vec::with_capacity(table.rows.len());
        let mut input = 0;
        let mut batch = 0;
        for row in &table.rows {
            if row.cells.len() != table.headers.len() {
                return Err(Error::InvalidTable);
            }
            // Escape once per cell. Charge every use, even when names repeat.
            let mut values = Vec::with_capacity(row.cells.len());
            for cell in &row.cells {
                let text = match (&cell.formula, &cell.value) {
                    (FormulaStatus::Literal, CellValue::Text(text)) => text.as_str(),
                    (FormulaStatus::Literal, CellValue::Empty) => "",
                    _ => return Err(Error::InvalidTable),
                };
                input = charge(input, text.len(), limits.max_input_bytes, "input")?;
                let mut escaped = String::new();
                push_escaped_text(&mut escaped, &sanitize_cell(text, CellTarget::WordText)?);
                values.push(escaped);
            }
            let mut size = self.xml.len();
            for &column in &columns {
                let value = values.get(column).ok_or(Error::MissingColumn)?;
                size = charge(size, value.len(), MAX_DOCUMENT_BYTES, "document")?;
            }
            batch = charge(batch, size, MAX_BATCH_BYTES, "batch")?;
            let mut document = String::with_capacity(size);
            let mut start = 0;
            for (field, &column) in self.fields.iter().zip(&columns) {
                document.push_str(
                    self.xml
                        .get(start..field.offset)
                        .ok_or(Error::InvalidField)?,
                );
                document.push_str(values.get(column).ok_or(Error::MissingColumn)?);
                start = field.offset;
            }
            document.push_str(self.xml.get(start..).ok_or(Error::InvalidField)?);
            documents.push(document);
        }
        Ok(documents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_merge::{parse_csv, CsvOptions};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const NAME: &str = r#"<w:fldSimple w:instr="MERGEFIELD Name"/>"#;
    const BEGIN: &str = r#"<w:fldChar w:fldCharType="begin"/>"#;
    const SEP: &str = r#"<w:fldChar w:fldCharType="separate"/>"#;
    const END: &str = r#"<w:fldChar w:fldCharType="end"/>"#;
    const CODE: &str = "<w:instrText>MERGEFIELD Name</w:instrText>";

    fn paragraph(inner: &str) -> String {
        format!(r#"<w:p xmlns:w="{W}">{inner}</w:p>"#)
    }

    fn table(csv: &str) -> DataTable {
        parse_csv(csv.as_bytes(), &CsvOptions::default()).expect("test CSV")
    }

    #[test]
    fn exact_instruction_grammar() {
        assert_eq!(
            parse_merge_field(r#" mergeFIELD "_A9" \* mergeformat "#),
            Ok("_A9")
        );
        for bad in [
            "",
            "MERGEFIELD",
            "MERGEFIELD 0x",
            "MERGEFIELD a.b",
            "MERGEFIELD a-b",
            "MERGEFIELD \"first last\"",
            "MERGEFIELD \"a",
            "MERGEFIELD a b",
            "MERGEFIELD a\\b",
            "MERGEFIELD x \u{202e}",
            "MERGEFIELD \tX",
            "MERGEFIELD Ａ",
            "MERGEFIELD A \u{0}",
            "MERGEFIELD X \\* MERGEFORMAT NEXT",
            "IF 1 = 1 { MERGEFIELD A } { DDE x }",
            "NEXT",
        ] {
            assert!(parse_merge_field(bad).is_err(), "{bad:?}");
        }
        let name = "a".repeat(MAX_IDENTIFIER_BYTES);
        assert!(parse_merge_field(&format!("MERGEFIELD {name}")).is_ok());
        assert!(parse_merge_field(&format!("MERGEFIELD {name}a")).is_err());
        assert_eq!(
            parse_merge_field(&" ".repeat(MAX_FIELD_BYTES + 1)),
            Err(Error::Limit("instruction"))
        );
    }

    #[test]
    fn split_codes_and_simple_fields_produce_only_static_text() -> Result<()> {
        let xml = format!(
            r#"<w:document xmlns:w="{W}"><w:body>
            <w:p><w:r><w:t>你好 &amp; </w:t>{BEGIN}<w:instrText>MERGE</w:instrText></w:r>
            <w:r><w:instrText>FIELD Name</w:instrText>{SEP}<w:t>stale</w:t>{END}</w:r>
            <w:fldSimple w:instr="MERGEFIELD &quot;City&quot; \* MERGEFORMAT">
                <w:r><w:t>cached</w:t></w:r></w:fldSimple></w:p>
            <w:p><w:r>{BEGIN}{CODE}{END}</w:r></w:p></w:body></w:document>"#
        );
        let plan = MailMergePlan::parse(&xml)?;
        assert_eq!(plan.fields().collect::<Vec<_>>(), ["Name", "City", "Name"]);
        let docs = plan.expand(&table("City,Name\n<&>,李{NEXT}\n001,=1+2\n"))?;
        assert_eq!(docs.len(), 2);
        for (xml, expected) in docs.iter().zip([
            ["你好 & 李{NEXT}<&>", "李{NEXT}"],
            ["你好 & '=1+2001", "'=1+2"],
        ]) {
            let doc = Document::parse(xml).expect("static XML");
            let texts: Vec<_> = doc
                .descendants()
                .filter(Node::is_text)
                .filter_map(|n| n.text())
                .collect();
            assert_eq!(texts, expected);
            assert!(!xml.contains("fld") && !xml.contains("instrText"));
        }
        Ok(())
    }

    #[test]
    fn signed_literals_keep_their_spelling_in_word_only() -> Result<()> {
        let plan = MailMergePlan::parse(&paragraph(
            r#"<w:fldSimple w:instr="MERGEFIELD Phone"/>
               <w:r><w:t> | </w:t></w:r>
               <w:fldSimple w:instr="MERGEFIELD Balance"/>"#,
        ))?;
        let docs = plan.expand(&table(
            "Phone,Balance\n+442071234567,-125.50\n +00123 ,\u{202e}-0.00\n+SUM(A1),-2+3\n",
        ))?;
        let expected = [
            "+442071234567 | -125.50",
            " +00123  | -0.00",
            "'+SUM(A1) | '-2+3",
        ];
        assert_eq!(docs.len(), expected.len());
        for (xml, text) in docs.iter().zip(expected) {
            let doc = Document::parse(xml).expect("static XML");
            let node = doc.descendants().find(|n| n.has_tag_name((W, "t")));
            assert_eq!(node.and_then(|n| n.text()), Some(text));
        }
        assert_eq!(sanitize_csv_cell("+442071234567")?, "\"'+442071234567\"");
        assert_eq!(sanitize_csv_cell("-125.50")?, "\"'-125.50\"");
        Ok(())
    }

    #[test]
    fn no_executable_fields_even_in_cached_results_or_split_across_runs() {
        for op in ["IncludeText", "INCLUDEPICTURE", "dde", "DdEaUtO"] {
            for code in [
                format!("{op} X"),
                format!("MERGEFIELD X {{ {op} Y }}"),
                format!("MERGEFIELD \"{{{op} X}}\""),
            ] {
                assert!(parse_merge_field(&code).is_err());
            }
            let child = format!("{BEGIN}<w:instrText>{op} X</w:instrText>{END}");
            for content in [
                format!("<w:r>{BEGIN}{CODE}{child}{END}</w:r>"),
                format!("<w:r>{BEGIN}{CODE}{SEP}{child}{END}</w:r>"),
                format!(
                    r#"<w:fldSimple w:instr="MERGEFIELD Name"><w:r>{child}</w:r></w:fldSimple>"#
                ),
            ] {
                assert!(MailMergePlan::parse(&paragraph(&content)).is_err());
            }
        }
        for content in [
            format!("<w:r>{BEGIN}<w:instrText>D&#68;</w:instrText></w:r><w:r><w:instrText>EAUTO x</w:instrText>{END}</w:r>"),
            format!(r#"<w:fldSimple w:instr="MERGEFIELD Name">{NAME}</w:fldSimple>"#),
            format!(r#"<w:fldSimple w:instr="MERGEFIELD Name"><w:r>{END}{BEGIN}{CODE}{END}</w:r></w:fldSimple>"#),
            r#"<w:fldSimple w:instr="MERGEFIELD Name &#123;DDE X&#125;"/>"#.to_string(),
        ] {
            assert!(MailMergePlan::parse(&paragraph(&content)).is_err());
        }
    }

    #[test]
    fn malformed_namespace_depth_and_marker_sequences_fail_closed() {
        for bad in [
            format!("{BEGIN}{CODE}"),
            format!("{BEGIN}{CODE}{SEP}{SEP}{END}"),
            format!("{BEGIN}{CODE}{BEGIN}{CODE}{END}{END}"),
            format!("{BEGIN}{CODE}<w:t>hidden</w:t>{END}"),
            format!("{BEGIN}{CODE}{SEP}{CODE}{END}"),
            format!("{BEGIN}{END}"),
            CODE.into(),
            SEP.into(),
            END.into(),
            "<w:delInstrText>DDE</w:delInstrText>".into(),
        ] {
            assert!(MailMergePlan::parse(&paragraph(&format!("{NAME}<w:r>{bad}</w:r>"))).is_err());
        }
        assert!(MailMergePlan::parse(&paragraph(NAME).replace(W, "urn:other")).is_err());
        assert!(MailMergePlan::parse(&format!(
            "<!DOCTYPE p [<!ENTITY x 'a'>]>{}",
            paragraph(NAME)
        ))
        .is_err());
        let deep = paragraph(&format!(
            "{}{NAME}{}",
            "<w:r>".repeat(MAX_XML_DEPTH),
            "</w:r>".repeat(MAX_XML_DEPTH)
        ));
        assert_eq!(
            MailMergePlan::parse(&deep).unwrap_err(),
            Error::Limit("XML depth")
        );
    }

    #[test]
    fn neutralization_precedes_formula_check_and_csv_quoting() -> Result<()> {
        for prefix in ['=', '+', '-', '@', '＝', '＋', '－', '＠'] {
            let value = format!(
                "\0\t\u{85}\u{061c}\u{200f}\u{202e}\u{2066}\u{feff} \u{200b}{prefix}a\r\nb"
            );
            assert_eq!(sanitize_value(&value)?, format!("' {prefix}ab"));
        }
        assert_eq!(sanitize_csv_cell("=1,\"x\"")?, "\"'=1,\"\"x\"\"\"");
        assert_eq!(sanitize_value("00123 李")?, "00123 李");
        assert_eq!(sanitize_value("👩‍💻")?, "👩‍💻");
        assert_eq!(sanitize_value("\u{200d}=2")?, "'\u{200d}=2");
        let signed = format!("+{}", "0".repeat(MAX_VALUE_BYTES - 1));
        assert_eq!(sanitize_value(&signed), Err(Error::Limit("cell")));
        assert_eq!(
            sanitize_value(&"x".repeat(MAX_VALUE_BYTES + 1)),
            Err(Error::Limit("cell"))
        );
        Ok(())
    }

    #[test]
    fn bad_rows_and_ambiguous_bindings_block_the_batch() -> Result<()> {
        let plan = MailMergePlan::parse(&paragraph(NAME))?;
        assert_eq!(plan.expand(&table("name\nA")), Err(Error::MissingColumn));
        assert_eq!(
            plan.expand(&table("Name\nA\nB,C")),
            Err(Error::InvalidTable)
        );
        let mut data = table("Name,Other\nA,B");
        data.headers = vec!["Name".into(), "NAME".into()];
        assert_eq!(plan.expand(&data), Err(Error::InvalidTable));
        let mut data = table("Name\nA");
        data.rows = vec![data.rows[0].clone(); MAX_RECIPIENTS + 1];
        assert_eq!(plan.expand(&data), Err(Error::Limit("recipients")));
        data.rows.pop();
        assert_eq!(plan.expand(&data)?.len(), MAX_RECIPIENTS);
        Ok(())
    }

    #[test]
    fn charge_occurrences_static_markup_and_escaped_bytes() -> Result<()> {
        let plan = MailMergePlan::parse(&paragraph(&NAME.repeat(MAX_FIELDS)))?;
        assert_eq!(
            MailMergePlan::parse(&paragraph(&NAME.repeat(MAX_FIELDS + 1))).unwrap_err(),
            Error::Limit("fields")
        );
        let mut data = table(&format!("Name\n{}", "&".repeat(102)));
        let size = plan.expand(&data)?[0].len();
        assert_eq!(size, plan.xml.len() + 510 * MAX_FIELDS);
        data.rows = vec![data.rows[0].clone(); MAX_BATCH_BYTES / size + 1];
        assert_eq!(plan.expand(&data), Err(Error::Limit("batch")));
        assert_eq!(
            plan.expand(&table(&format!("Name\n{}", "&".repeat(103)))),
            Err(Error::Limit("document"))
        );
        assert_eq!(
            plan.expand(&table(&format!("Name\n{}", "a".repeat(512)))),
            Err(Error::Limit("document"))
        );
        assert_eq!(
            charge(usize::MAX, 1, usize::MAX, "test"),
            Err(Error::Limit("test"))
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x4d45_5247_4546_4c44),
            ..ProptestConfig::default()
        })]

        #[test]
        fn quoted_cell_round_trips_as_one_literal(value in ".{0,128}") {
            let clean = sanitize_value(&value).unwrap();
            prop_assert!(!clean.chars().any(unsafe_char));
            prop_assert_eq!(sanitize_value(&clean).unwrap(), clean.as_str());
            let csv = format!("Name\n{}\n", sanitize_csv_cell(&value).unwrap());
            let parsed = table(&csv);
            prop_assert_eq!(parsed.rows.len(), 1);
            prop_assert_eq!(parsed.rows[0].cells.len(), 1);
            prop_assert_eq!(parsed.rows[0].cells[0].display_text().unwrap_or_default(), clean);
        }
    }
}
