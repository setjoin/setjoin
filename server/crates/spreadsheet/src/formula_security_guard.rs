//! Static checks for untrusted spreadsheets. Use [scan_xlsx] on original bytes
//! to include package evidence, or [scan_workbook] on an already admitted model.
//! Neither path evaluates formulas or opens targets. Block on any finding.
//! Always apply [quote_csv_field] to each final untrusted CSV field, including
//! calculated display text that was unavailable when the workbook was scanned.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::eval::{is_builtin, parse_with_bindings, Expr};
use crate::exchange::{self, Format};
use crate::model::MAX_FORMULA_CHARS;
use crate::{CellLocation, CellValue, CfRuleKind, Limits, Workbook, MAX_TEXT_UNITS};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Risk {
    /// Includes VBA, XLM, macro-enabled formats, ActiveX and embedded OLE.
    Package(exchange::Risk),
    UnsupportedWorkbook,
    LimitExceeded,
    InvalidText,
    UnsupportedFormula,
    ExternalReference,
    NetworkPath,
    WebService,
    Rtd,
    Dde,
    NativeCall,
    RegisterId,
    UnsafeHyperlink,
    CsvInjection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Workbook,
    Cell(CellLocation),
    DefinedName(usize),
    Validation { sheet: usize, rule: usize },
    ConditionalFormat { sheet: usize, rule: usize },
    TableColumn { table: usize, column: usize },
    PivotCalculatedField { pivot: usize, field: usize },
    PivotCalculatedItem { pivot: usize, item: usize },
}

/// First occurrence per risk, using zero-based indices and no source strings.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct ScanReport {
    findings: BTreeMap<Risk, Source>,
}

impl ScanReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn findings(&self) -> &BTreeMap<Risk, Source> {
        &self.findings
    }

    fn blocked(risk: Risk) -> Self {
        Self {
            findings: BTreeMap::from([(risk, Source::Workbook)]),
        }
    }
}

/// Admit only a literal HTTPS destination with an ASCII hostname, optional
/// nonzero port and no credentials or ambiguous separators. No URL resolution.
fn literal_https(target: &str) -> bool {
    let Some((scheme, rest)) = target.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https")
        || target
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '"' | '<' | '>'))
    {
        return false;
    }
    let Some(authority) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if !port.bytes().all(|b| b.is_ascii_digit()) || !matches!(port.parse::<u16>(), Ok(1..))
            {
                return false;
            }
            host
        }
        None => authority,
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn network_path(text: &str) -> bool {
    let mut previous = None;
    let mut before = None;
    for byte in text.bytes() {
        match (before, previous, byte) {
            (Some(b':'), Some(b'/'), b'/') => {}
            (_, Some(b'/' | b'\\'), b'/' | b'\\') => return true,
            _ => {}
        }
        before = previous;
        previous = Some(byte);
    }
    // Match schemes at token boundaries, so e.g. "profile:" is ordinary text.
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != ':')
        .any(|token| {
            let mut parts = token.split(':');
            parts.next_back(); // Only the last segment lacks a trailing colon.
            parts.any(|scheme| {
                scheme.eq_ignore_ascii_case("smb")
                    || scheme.eq_ignore_ascii_case("cifs")
                    || scheme.eq_ignore_ascii_case("file")
            })
        })
}

// A bare name can also be passed as a function to a higher-order call.
fn check_function(name: &str, args: Option<&[Expr]>) -> Result<(), Risk> {
    let upper = name.to_ascii_uppercase();
    let bare = upper
        .trim_start_matches("_XLFN.")
        .trim_start_matches("_XLWS.");
    match bare {
        "WEBSERVICE" => Err(Risk::WebService),
        "RTD" => Err(Risk::Rtd),
        "DDE" => Err(Risk::Dde),
        "CALL" | "EXEC" | "RUN" | "REGISTER" | "EVALUATE" => Err(Risk::NativeCall),
        "REGISTER.ID" => Err(Risk::RegisterId),
        "IMAGE" | "STOCKHISTORY" | "INDIRECT" | "TRANSLATE" | "DETECTLANGUAGE" | "CUBEMEMBER"
        | "CUBEMEMBERPROPERTY" | "CUBEKPIMEMBER" | "CUBERANKEDMEMBER" | "CUBESET"
        | "CUBESETCOUNT" | "CUBEVALUE" => Err(Risk::ExternalReference),
        "HYPERLINK" => match args {
            Some([Expr::Text(url)] | [Expr::Text(url), _]) if literal_https(url) => Ok(()),
            _ => Err(Risk::UnsafeHyperlink),
        },
        _ if args.is_none() || is_builtin(&upper) => Ok(()),
        _ => Err(Risk::UnsupportedFormula),
    }
}

/// Inspect one OOXML formula with or without '='. Unknown calls, computed
/// callees, unresolved destinations and unsupported syntax are blocking.
pub fn scan_formula(text: &str) -> Result<(), Risk> {
    if text.len() > 4 * MAX_FORMULA_CHARS + 1
        || crate::formula::normalize_formula(text).chars().count() > MAX_FORMULA_CHARS
    {
        return Err(Risk::LimitExceeded);
    }
    if !crate::value::is_xml_safe_text(text) {
        return Err(Risk::InvalidText);
    }
    if network_path(text) {
        return Err(Risk::NetworkPath);
    }
    // DDE service|topic!item is outside the expression grammar. Doubled
    // quotes toggle twice, so even segments are outside string literals.
    if text.split('"').step_by(2).any(|part| part.contains('|')) {
        return Err(Risk::Dde);
    }
    if text.contains('!') {
        let refs = crate::scan_sheet_references(text).map_err(|_| Risk::ExternalReference)?;
        if refs
            .iter()
            .any(|r| crate::validate_sheet_name(&r.sheet).is_err())
        {
            return Err(Risk::ExternalReference);
        }
    }
    // Keep authored calls intact, including INDIRECT and unreachable branches.
    let root = parse_with_bindings(text, false).map_err(|_| Risk::UnsupportedFormula)?;
    let mut pending = vec![&root];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Call { name, args } => {
                check_function(name, Some(args))?;
                pending.extend(args);
            }
            Expr::Invoke { callee, args } => {
                // Whitespace before '(' is parsed as application of a name.
                let Expr::Name(name) = callee.as_ref() else {
                    return Err(Risk::UnsupportedFormula);
                };
                check_function(name, Some(args))?;
                pending.extend(args);
            }
            Expr::Binary { left, right, .. } => {
                pending.push(right);
                pending.push(left);
            }
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                pending.push(operand);
            }
            Expr::Array { values, .. } => pending.extend(values),
            Expr::Name(name) => check_function(name, None)?,
            Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Missing
            | Expr::Reference(_)
            | Expr::SpillRef { .. }
            | Expr::StructuredRef(_) => {}
        }
    }
    Ok(())
}

/// Check decoded field content before CSV escaping. A leading tab or line
/// break is itself hazardous, even when no formula operator follows it.
pub fn scan_csv_field(field: &str) -> Result<(), Risk> {
    if field.len() > 3 * MAX_TEXT_UNITS || field.encode_utf16().count() > MAX_TEXT_UNITS {
        return Err(Risk::LimitExceeded);
    }
    if !crate::value::is_xml_safe_text(field) {
        return Err(Risk::InvalidText);
    }
    if is_suspicious_literal(field) {
        return Err(Risk::CsvInjection);
    }
    if network_path(field) {
        return Err(Risk::NetworkPath);
    }
    Ok(())
}

pub(crate) fn is_suspicious_literal(field: &str) -> bool {
    let start = field.trim_start_matches(|c: char| {
        matches!(c, '\u{feff}' | '\u{200b}' | '\u{2060}')
            || (c.is_whitespace() && !matches!(c, '\t' | '\r' | '\n'))
    });
    start.starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠'])
}

/// Encode exactly one comma-separated field. Excel removes CSV delimiters
/// before interpreting formulas, so prefix hazardous text inside the quotes.
pub fn quote_csv_field(field: &str) -> Result<String, Risk> {
    let prefix = match scan_csv_field(field) {
        Ok(()) => false,
        Err(Risk::CsvInjection | Risk::NetworkPath) => true,
        Err(error) => return Err(error),
    };
    if prefix && field.encode_utf16().count() == MAX_TEXT_UNITS {
        return Err(Risk::LimitExceeded);
    }
    let capacity = field
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(3))
        .ok_or(Risk::LimitExceeded)?;
    let mut out = String::new();
    out.try_reserve(capacity).map_err(|_| Risk::LimitExceeded)?;
    out.push('"');
    if prefix {
        out.push('\'');
    }
    for c in field.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

// Bound aggregate work independently of ZIP limits. An in-memory workbook
// may have been edited since import, and many cells can share one string.
const MAX_ITEMS: usize = 1_000_000;
const MAX_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_NAMES_XML: usize = 1024 * 1024;

struct Scanner {
    report: ScanReport,
    items_left: usize,
    bytes_left: usize,
}

impl Scanner {
    fn charge(&mut self, bytes: usize) -> Result<(), Risk> {
        self.items_left = self.items_left.checked_sub(1).ok_or(Risk::LimitExceeded)?;
        self.bytes_left = self
            .bytes_left
            .checked_sub(bytes)
            .ok_or(Risk::LimitExceeded)?;
        Ok(())
    }

    fn record(&mut self, source: Source, result: Result<(), Risk>) {
        if let Err(risk) = result {
            self.report.findings.entry(risk).or_insert(source);
        }
    }

    fn formula(&mut self, source: Source, text: &str) -> Result<(), Risk> {
        self.charge(text.len())?;
        self.record(source, scan_formula(text));
        Ok(())
    }

    fn visit(&mut self, book: &Workbook) -> Result<(), Risk> {
        if book.sheets().is_empty() {
            return Err(Risk::UnsupportedWorkbook);
        }
        for (sheet, data) in book.sheets().iter().enumerate() {
            self.charge(0)?;
            for (address, cell) in data.cells() {
                self.charge(0)?;
                let source = Source::Cell(CellLocation {
                    sheet_index: sheet,
                    address,
                });
                if let Some(formula) = &cell.formula {
                    self.formula(source, formula)?;
                }
                for value in std::iter::once(&cell.value).chain(cell.cached.as_ref()) {
                    if let CellValue::Text(text) = value {
                        self.charge(text.len())?;
                        self.record(source, scan_csv_field(text));
                    }
                }
            }
            for (rule, validation) in book.data_validations(sheet).iter().enumerate() {
                self.charge(0)?;
                for text in [&validation.formula1, &validation.formula2]
                    .into_iter()
                    .flatten()
                {
                    self.formula(Source::Validation { sheet, rule }, text)?;
                }
            }
            for (rule, format) in book.conditional_formats(sheet).iter().enumerate() {
                self.charge(0)?;
                let source = Source::ConditionalFormat { sheet, rule };
                match &format.kind {
                    CfRuleKind::Expression { formula } => self.formula(source, formula)?,
                    CfRuleKind::CellIs { formulas, .. } => {
                        for text in formulas {
                            self.formula(source, text)?;
                        }
                    }
                    CfRuleKind::ContainsText { .. }
                    | CfRuleKind::NotContainsText { .. }
                    | CfRuleKind::BeginsWith { .. }
                    | CfRuleKind::EndsWith { .. } => {}
                }
            }
        }
        for (table, definition) in book.tables().iter().enumerate() {
            self.charge(0)?;
            for (column, col) in definition.columns.iter().enumerate() {
                self.charge(0)?;
                for text in [&col.calculated_column_formula, &col.totals_row_formula]
                    .into_iter()
                    .flatten()
                {
                    self.formula(Source::TableColumn { table, column }, text)?;
                }
            }
        }
        for (pivot, table) in book.pivot_tables().iter().enumerate() {
            self.charge(0)?;
            let definition = table.definition();
            for (field, formula) in definition.calculated_fields.values().enumerate() {
                self.formula(Source::PivotCalculatedField { pivot, field }, formula)?;
            }
            for (item, calc) in definition.calculated_items.iter().enumerate() {
                self.formula(Source::PivotCalculatedItem { pivot, item }, &calc.formula)?;
            }
        }
        if book
            .meta
            .defined_names
            .as_ref()
            .is_some_and(|xml| xml.len() > MAX_NAMES_XML)
        {
            return Err(Risk::LimitExceeded);
        }
        let names = book
            .all_defined_names()
            .map_err(|_| Risk::UnsupportedWorkbook)?;
        for (index, name) in names.iter().enumerate() {
            self.formula(Source::DefinedName(index), &name.formula)?;
        }
        Ok(())
    }
}

/// Inspect formula sources and potential CSV text (including display caches).
/// Package-only features such as macros and OLE cannot survive model admission.
pub fn scan_workbook(book: &Workbook) -> ScanReport {
    let mut scanner = Scanner {
        report: ScanReport {
            findings: BTreeMap::new(),
        },
        items_left: MAX_ITEMS,
        bytes_left: MAX_SCAN_BYTES,
    };
    if let Err(risk) = scanner.visit(book) {
        scanner.record(Source::Workbook, Err(risk));
    }
    scanner.report
}

// Call only after exchange has checked the archive's entries and XML limits.
// The reader clones shared strings into cells. Bound that expansion before
// constructing the model, even if every cell uses the longest string. Each
// admitted string has at most one <t> whose source span bounds its UTF-8 text
// (no DTDs). No reliance on the untrusted shared-string count attributes.
fn admission_limits(bytes: &[u8]) -> Result<Limits, Risk> {
    use crate::xlsx::SHARED_STRINGS_PART;
    use std::io::{Cursor, Read};

    let mut limits = Limits::default();
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Risk::UnsupportedWorkbook)?;
    let file = match archive.by_name(SHARED_STRINGS_PART) {
        Ok(file) => file,
        Err(zip::result::ZipError::FileNotFound) => return Ok(limits),
        Err(_) => return Err(Risk::UnsupportedWorkbook),
    };
    let mut xml = String::new();
    file.take(8 * 1024 * 1024 + 1)
        .read_to_string(&mut xml)
        .map_err(|_| Risk::UnsupportedWorkbook)?;
    if xml.len() > 8 * 1024 * 1024 {
        return Err(Risk::LimitExceeded);
    }
    let doc =
        crate::xml::parse_xml(&xml, SHARED_STRINGS_PART).map_err(|_| Risk::UnsupportedWorkbook)?;
    let longest = doc
        .descendants()
        .filter(|node| node.has_tag_name("t"))
        .map(|node| node.range().len())
        .max()
        .unwrap_or(0);
    if let Some(bound) = MAX_SCAN_BYTES.checked_div(longest) {
        limits.max_cells = limits.max_cells.min(bound);
    }
    Ok(limits)
}

/// Inspect original bytes before model admission. Any package risk blocks
/// further processing and preserves the full package inventory of risks.
pub fn scan_xlsx(bytes: &[u8]) -> ScanReport {
    let Ok(package) = exchange::inspect(bytes) else {
        return ScanReport::blocked(Risk::LimitExceeded);
    };
    let inspection = package.inspection();
    if !inspection.risks.is_empty() {
        return ScanReport {
            findings: inspection
                .risks
                .iter()
                .map(|&r| (Risk::Package(r), Source::Workbook))
                .collect(),
        };
    }
    if inspection.format != Format::Xlsx {
        return ScanReport::blocked(Risk::UnsupportedWorkbook);
    }
    let limits = match admission_limits(bytes) {
        Ok(limits) => limits,
        Err(risk) => return ScanReport::blocked(risk),
    };
    match Workbook::from_bytes_with_limits(bytes, &limits) {
        Ok(book) => scan_workbook(&book),
        Err(crate::Error::LimitExceeded(_)) => ScanReport::blocked(Risk::LimitExceeded),
        Err(_) => ScanReport::blocked(Risk::UnsupportedWorkbook),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CellAddr, CfStyle, ConditionalFormatRule};

    #[test]
    fn scans_calls_in_every_branch_without_treating_quoted_text_as_code() {
        for (text, risk) in [
            ("=IF(FALSE,@_xlfn.WeBsErViCe (A1),0)", Risk::WebService),
            ("SUM(1,rTd(A1,B1,C1))", Risk::Rtd),
            ("+DDE(A1,B1,C1)", Risk::Dde),
            ("=service|'topic'!item", Risk::Dde),
            ("=1+CALL(A1)", Risk::NativeCall),
            ("=-_xlfn.Register.Id(A1)", Risk::RegisterId),
            ("={1,EXEC(A1)}", Risk::NativeCall),
            ("=INDIRECT(A1)", Risk::ExternalReference),
            ("=MAP(A1:A2,_xlfn.WEBSERVICE)", Risk::WebService),
            ("='[Other.xlsx]Data'!A1", Risk::ExternalReference),
        ] {
            assert_eq!(scan_formula(text), Err(risk), "{text}");
        }
        for text in [
            "=SUM('Sales Q1'!A1:B3,2)",
            "SUM(Sales[Amount])",
            r#"="Profile: "&Customer"#,
            r#"="text ""CALL("" and service|topic!item"" here""#,
            r#"=HYPERLINK("HtTpS://example.org:443/a?b=1#c","open")"#,
            r#"=HYPERLINK ("https://example.org")"#,
        ] {
            assert_eq!(scan_formula(text), Ok(()), "{text}");
        }
    }

    #[test]
    fn cube_functions_are_external_references() {
        for name in [
            "CUBEMEMBER",
            "CUBEMEMBERPROPERTY",
            "CUBEKPIMEMBER",
            "CUBERANKEDMEMBER",
            "CUBESET",
            "CUBESETCOUNT",
            "CUBEVALUE",
        ] {
            assert_eq!(
                scan_formula(&format!("{name}(A1,B1)")),
                Err(Risk::ExternalReference),
                "{name}"
            );
        }
    }

    #[test]
    fn hyperlinks_require_a_complete_literal_https_target() {
        for target in [
            "http://example.org",
            "file:///book",
            "javascript:void(0)",
            "data:,text",
            "mailto:a@example.org",
            "//example.org",
            "https://",
            "https:///book",
            "https://user@example.org",
            "https://host:0",
            "https://host:65536",
            "https://host\\path",
            " https://host",
            "https://host\t",
        ] {
            assert!(
                scan_formula(&format!(r#"HYPERLINK("{target}")"#)).is_err(),
                "{target}"
            );
        }
        for text in [
            "HYPERLINK()",
            "HYPERLINK(A1)",
            r#"HYPERLINK("https://host"&B1)"#,
            r#"HYPERLINK("https://host",1,2)"#,
        ] {
            assert_eq!(scan_formula(text), Err(Risk::UnsafeHyperlink));
        }
        assert_eq!(
            scan_formula(r#"HYPERLINK("https://example.org",RTD(A1))"#),
            Err(Risk::Rtd)
        );
    }

    #[test]
    fn network_paths_are_blocked_in_text_and_formulas() {
        for path in [
            r"\\host\share",
            "//host/share",
            r"\/host",
            r"/\host",
            "SmB://host",
            "CIFS://host",
        ] {
            assert_eq!(scan_csv_field(path), Err(Risk::NetworkPath));
            assert_eq!(
                scan_formula(&format!(r#"="{path}""#)),
                Err(Risk::NetworkPath)
            );
            assert_eq!(quote_csv_field(path), Ok(format!("\"'{path}\"")));
        }
        assert_eq!(
            scan_formula(r"='\\host\share\[Book.xlsx]Data'!A1"),
            Err(Risk::NetworkPath)
        );
    }

    #[test]
    fn colon_prefixed_network_schemes_are_blocked_and_quoted() {
        for path in [
            "url:smb://evil/share",
            "note:cifs://evil/share",
            "see:file://evil/share",
            "https://example.org/p:smb://evil/share",
            "a:b:FiLe:share",
        ] {
            assert_eq!(
                scan_formula(&format!(r#"="{path}""#)),
                Err(Risk::NetworkPath)
            );
            assert_eq!(scan_csv_field(path), Err(Risk::NetworkPath));
            assert_eq!(quote_csv_field(path), Ok(format!("\"'{path}\"")));
        }
        for field in ["profile:", "note:file"] {
            assert_eq!(scan_formula(&format!(r#"="{field}""#)), Ok(()));
            assert_eq!(scan_csv_field(field), Ok(()));
            assert_eq!(quote_csv_field(field), Ok(format!("\"{field}\"")));
        }
    }

    #[test]
    fn csv_quotes_delimiters_and_neutralizes_prefixes_inside_the_field() {
        for field in [
            "=1",
            "+2",
            "-3",
            "@A1",
            "\ttext",
            "\rtext",
            "\ntext",
            "   =A1",
            "\u{feff} \u{200b}@text",
            "＝1",
            "=service|'topic'!item",
        ] {
            assert_eq!(scan_csv_field(field), Err(Risk::CsvInjection));
            assert_eq!(quote_csv_field(field), Ok(format!("\"'{field}\"")));
        }
        assert_eq!(quote_csv_field(""), Ok("\"\"".into()));
        assert_eq!(quote_csv_field("=1,\"x\""), Ok("\"'=1,\"\"x\"\"\"".into()));
        assert_eq!(
            quote_csv_field("a,\"b\"\r\n+c"),
            Ok("\"a,\"\"b\"\"\r\n+c\"".into())
        );
        assert_eq!(quote_csv_field("'=1"), Ok("\"'=1\"".into()));
    }

    #[test]
    fn failures_and_limits_are_blocking() {
        for text in [
            "",
            "SUM(",
            "=unknown(A1)",
            "[1]Sheet!A1",
            "=(A1+1)(B2)",
            "A\0B",
        ] {
            assert!(scan_formula(text).is_err(), "{text}");
        }
        assert_eq!(
            scan_formula(&"a".repeat(MAX_FORMULA_CHARS + 1)),
            Err(Risk::LimitExceeded)
        );
        assert_eq!(quote_csv_field("=\0"), Err(Risk::InvalidText));
        assert_eq!(
            quote_csv_field(&"😀".repeat(16_384)),
            Err(Risk::LimitExceeded)
        );
        assert_eq!(
            quote_csv_field(&"=".repeat(MAX_TEXT_UNITS)),
            Err(Risk::LimitExceeded)
        );
        assert!(quote_csv_field(&"a".repeat(MAX_TEXT_UNITS)).is_ok());
        let mut book = Workbook::new();
        book.meta.defined_names = Some("x".repeat(MAX_NAMES_XML + 1));
        assert!(scan_workbook(&book)
            .findings()
            .contains_key(&Risk::LimitExceeded));
        book.meta.defined_names = Some("<invalid".into());
        assert!(!scan_workbook(&book).is_clean());
        assert!(!scan_xlsx(b"PK").is_clean());
    }

    #[test]
    fn reports_first_location_per_risk_across_sheets_names_and_rules() -> crate::Result<()> {
        let mut book = Workbook::new();
        let sheet = book.add_sheet("Sales")?;
        let address = CellAddr::new(2, 1)?;
        book.set_formula(sheet, address, "RTD(A1)")?;
        book.set_formula(sheet, CellAddr::new(3, 1)?, "RTD(A2)")?;
        book.set_cell_value(0, address, CellValue::Text("+1".into()))?;
        book.set_scoped_defined_name("Rate", "WEBSERVICE(A1)", Some(sheet))?;
        book.add_conditional_format(
            sheet,
            ConditionalFormatRule::new(
                vec![(address, address)],
                1,
                false,
                CfRuleKind::Expression {
                    formula: "CALL(A1)".into(),
                },
                CfStyle::default(),
            ),
        )?;
        let report = scan_workbook(&book);
        assert_eq!(
            report.findings(),
            &BTreeMap::from([
                (
                    Risk::CsvInjection,
                    Source::Cell(CellLocation {
                        sheet_index: 0,
                        address
                    })
                ),
                (
                    Risk::Rtd,
                    Source::Cell(CellLocation {
                        sheet_index: sheet,
                        address
                    })
                ),
                (Risk::WebService, Source::DefinedName(0)),
                (
                    Risk::NativeCall,
                    Source::ConditionalFormat { sheet, rule: 0 }
                ),
            ])
        );
        Ok(())
    }

    #[test]
    fn scans_table_columns_and_second_validation_bounds() -> crate::Result<()> {
        let mut book = Workbook::new();
        let start = CellAddr::new(1, 1)?;
        let end = CellAddr::new(2, 1)?;
        book.add_table(0, "Sales", start, end, 1, 0, false)?;
        book.set_table_calculated_column_formula("Sales", "Column1", "REGISTER.ID(B1)")?;
        // Clear the generated cell so only the table definition carries this risk.
        book.clear_cell(0, end)?;
        book.add_data_validation(
            0,
            crate::DataValidationRule {
                sqref: vec![(end, end)],
                kind: crate::ValidationType::Whole,
                operator: crate::ValidationOperator::Between,
                error_style: crate::ValidationErrorStyle::Stop,
                allow_blank: true,
                formula1: Some("1".into()),
                formula2: Some("RTD(B2)".into()),
                error_title: None,
                error_message: None,
                show_error_message: false,
            },
        )?;
        let report = scan_workbook(&book);
        assert_eq!(
            report.findings().get(&Risk::RegisterId),
            Some(&Source::TableColumn {
                table: 0,
                column: 0
            })
        );
        assert_eq!(
            report.findings().get(&Risk::Rtd),
            Some(&Source::Validation { sheet: 0, rule: 0 })
        );
        Ok(())
    }

    #[test]
    fn scans_imported_pivot_field_and_item_formulas() -> Result<(), Box<dyn std::error::Error>> {
        use crate::pivot::{CalculatedItem, PivotDefinition, PivotSource};
        use crate::TotalsRowFunction::Sum;
        use std::io::{Cursor, Read, Write};
        use zip::write::SimpleFileOptions;

        let mut book = Workbook::with_sheet_name("Data")?;
        let start = CellAddr::new(1, 1)?;
        let end = CellAddr::new(2, 2)?;
        book.set_cell_value(0, start, CellValue::Text("Dept".into()))?;
        book.set_cell_value(0, CellAddr::new(1, 2)?, CellValue::Text("Amount".into()))?;
        book.set_cell_value(0, CellAddr::new(2, 1)?, CellValue::Text("West".into()))?;
        book.set_cell_value(0, end, CellValue::Number(10.0))?;
        let source = PivotSource::Range {
            sheet: "Data".into(),
            start,
            end,
        };
        let mut def = PivotDefinition::new("Sales", source, "Data", CellAddr::new(1, 4)?);
        def.rows.push("Dept".into());
        def.values.push(("Amount".into(), Sum));
        def.calculated_fields
            .insert("Tax".into(), "Amount*2".into());
        def.calculated_items.push(CalculatedItem {
            field: "Dept".into(),
            name: "Double".into(),
            formula: "West*2".into(),
        });
        book.add_pivot(def)?;
        book.refresh_pivot("Sales")?;
        let bytes = book.to_bytes()?;
        assert!(scan_xlsx(&bytes).is_clean());

        // Imported formulas are uncompiled until refresh. Change only the cache XML.
        const CACHE: &str = "xl/pivotCache/pivotCacheDefinition1.xml";
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
        let mut output = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..archive.len() {
            let mut part = archive.by_index(index)?;
            if part.name()? == CACHE {
                let mut xml = String::new();
                part.read_to_string(&mut xml)?;
                let xml = xml
                    .replace("Amount*2", "WEBSERVICE (A1)")
                    .replace("West*2", "INDIRECT(A1)");
                output.start_file(CACHE, SimpleFileOptions::DEFAULT)?;
                output.write_all(xml.as_bytes())?;
            } else {
                output.raw_copy_file(part)?;
            }
        }
        let bytes = output.finish()?.into_inner();
        let imported = Workbook::from_bytes(&bytes)?;
        for report in [scan_workbook(&imported), scan_xlsx(&bytes)] {
            assert_eq!(
                report.findings().get(&Risk::WebService),
                Some(&Source::PivotCalculatedField { pivot: 0, field: 0 })
            );
            assert_eq!(
                report.findings().get(&Risk::ExternalReference),
                Some(&Source::PivotCalculatedItem { pivot: 0, item: 0 })
            );
        }
        Ok(())
    }

    #[test]
    fn admission_bounds_shared_string_expansion_before_loading_cells() -> crate::Result<()> {
        let mut book = Workbook::new();
        book.set_cell_value(
            0,
            CellAddr::new(1, 1)?,
            CellValue::Text("a".repeat(MAX_TEXT_UNITS)),
        )?;
        let bytes = book.to_bytes()?;
        assert!(scan_xlsx(&bytes).is_clean());
        let bound = admission_limits(&bytes).unwrap().max_cells;
        assert!((1..=MAX_SCAN_BYTES / MAX_TEXT_UNITS).contains(&bound));
        for row in 2..=u32::try_from(bound).unwrap() + 1 {
            book.set_cell_value(0, CellAddr::new(row, 1)?, CellValue::Number(1.0))?;
        }
        assert!(scan_xlsx(&book.to_bytes()?)
            .findings()
            .contains_key(&Risk::LimitExceeded));
        Ok(())
    }

    #[test]
    fn package_scan_checks_admitted_formulas() -> crate::Result<()> {
        let mut book = Workbook::new();
        let address = CellAddr::new(1, 1)?;
        book.set_formula(0, address, "SUM(1,2)")?;
        assert!(scan_xlsx(&book.to_bytes()?).is_clean());
        book.set_formula(0, address, "HYPERLINK(B1)")?;
        let report = scan_xlsx(&book.to_bytes()?);
        assert!(report.findings().contains_key(&Risk::UnsafeHyperlink));
        Ok(())
    }

    #[test]
    fn package_scan_preserves_active_content_flags_even_on_invalid_input() {
        use std::io::Cursor;
        use zip::write::SimpleFileOptions;

        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for part in [
            "xl/vbaProject.bin",
            "xl/embeddings/oleObject1.bin",
            "xl/externalLinks/link.xml",
        ] {
            zip.start_file(part, SimpleFileOptions::DEFAULT).unwrap();
        }
        let bytes = zip.finish().unwrap().into_inner();
        let report = scan_xlsx(&bytes);
        for flag in [
            exchange::Risk::Vba,
            exchange::Risk::EmbeddedObject,
            exchange::Risk::ExternalLink,
        ] {
            assert!(report.findings().contains_key(&Risk::Package(flag)));
        }
    }
}
