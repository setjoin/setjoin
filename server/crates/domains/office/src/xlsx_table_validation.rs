//! C05 Stage A. Check a complete inventory of decoded declarations in memory.
//! The workbook supplies worksheet identity and the date system. Its stored
//! tables, names and validations are neither imported nor modified here.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub use setjoin_spreadsheet::data_validation_eval::{ErrorStyle, Kind, Operator, Rule};
use setjoin_spreadsheet::data_validation_eval::{
    Outcome, MAX_LIST_BYTES, MAX_LIST_ITEMS, MAX_LIST_ITEM_BYTES,
};
use setjoin_spreadsheet::named_range_guard::validate_name;
use setjoin_spreadsheet::named_range_scope::MAX_NAMES;
use setjoin_spreadsheet::{CellAddr, CellValue, Error, Result, Workbook, MAX_TEXT_UNITS};

pub const MAX_TABLES: usize = 1_024;
pub const MAX_HEADERS: usize = 16_384;
pub const MAX_RULES: usize = 2_048;
const MAX_HEADER_UNITS: usize = 255;

/// Inclusive corners on a zero-based worksheet. Never expand ranges into cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub sheet: usize,
    pub start: CellAddr,
    pub end: CellAddr,
}

impl Range {
    fn check(self, book: &Workbook) -> Result<()> {
        if book.sheet(self.sheet).is_none()
            || self.start.row() > self.end.row()
            || self.start.column() > self.end.column()
        {
            return Err(Error::Invalid("invalid worksheet or reversed range".into()));
        }
        Ok(())
    }

    fn intersects(self, other: Self) -> bool {
        self.sheet == other.sheet
            && self.start.row() <= other.end.row()
            && other.start.row() <= self.end.row()
            && self.start.column() <= other.end.column()
            && other.start.column() <= self.end.column()
    }
}

/// One header row followed by one or more data rows, without totals.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    pub name: &'a str,
    pub range: Range,
    pub headers: &'a [&'a str],
}

/// Workbook-scoped name bound to a single static range.
#[derive(Clone, Copy, Debug)]
pub struct DefinedName<'a> {
    pub name: &'a str,
    pub range: Range,
}

/// List entries and numeric operands must already be resolved by the caller.
#[derive(Clone, Copy, Debug)]
pub struct DataValidation<'a> {
    pub range: Range,
    pub rule: Rule<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation {
    /// Zero-based position in the supplied validation inventory.
    pub rule_index: usize,
    pub action: ErrorStyle,
}

/// Advisory failures permit the edit with a diagnostic. Any Stop vetoes it.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Report {
    pub violations: Vec<Violation>,
}

impl Report {
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn is_blocked(&self) -> bool {
        self.violations.iter().any(|v| v.action == ErrorStyle::Stop)
    }
}

struct Binding {
    range: Range,
    columns: BTreeMap<String, Range>,
}

pub struct Engine<'a> {
    book: &'a Workbook,
    bindings: BTreeMap<String, Binding>,
    rules: Vec<DataValidation<'a>>,
}

impl<'a> Engine<'a> {
    /// Admit the entire batch before exposing lookups or accepting any input.
    pub fn new(
        book: &'a Workbook,
        tables: &[Table<'_>],
        names: &[DefinedName<'_>],
        validations: &[DataValidation<'a>],
    ) -> Result<Self> {
        if tables.len() > MAX_TABLES || names.len() > MAX_NAMES || validations.len() > MAX_RULES {
            return Err(Error::LimitExceeded("C05 declaration count".into()));
        }
        let mut bindings = BTreeMap::new();
        let mut headers_left = MAX_HEADERS;
        for (index, table) in tables.iter().enumerate() {
            let range = table.range;
            range.check(book)?;
            let key = identifier(table.name)?;
            if bindings.contains_key(&key) {
                return Err(Error::Conflict("duplicate table identifier".into()));
            }
            if tables.iter().take(index).any(|t| range.intersects(t.range)) {
                return Err(Error::Conflict("overlapping tables".into()));
            }
            headers_left = headers_left
                .checked_sub(table.headers.len())
                .ok_or_else(|| Error::LimitExceeded("table headers".into()))?;
            bindings.insert(
                key,
                Binding {
                    range,
                    columns: table.columns()?,
                },
            );
        }
        for name in names {
            name.range.check(book)?;
            let key = identifier(name.name)?;
            let binding = Binding {
                range: name.range,
                columns: BTreeMap::new(),
            };
            if bindings.insert(key, binding).is_some() {
                return Err(Error::Conflict("duplicate table or defined name".into()));
            }
        }

        let mut rules = Vec::with_capacity(validations.len());
        let mut lists = ListBudget {
            items: MAX_LIST_ITEMS,
            bytes: MAX_LIST_BYTES,
        };
        for mut validation in validations.iter().copied() {
            validation.range.check(book)?;
            validation.rule.kind = check_kind(book, validation.rule.kind, &mut lists)?;
            rules.push(validation);
        }
        Ok(Self {
            book,
            bindings,
            rules,
        })
    }

    /// Resolve a table's full rectangle or a defined name.
    pub fn resolve(&self, name: &str) -> Result<Range> {
        Ok(self.binding(name)?.range)
    }

    /// Resolve `Table[Header]` to the data cells only.
    pub fn column(&self, table: &str, header: &str) -> Result<Range> {
        self.binding(table)?
            .columns
            .get(&header_key(header)?)
            .copied()
            .ok_or_else(|| Error::Invalid("unknown structured column".into()))
    }

    fn binding(&self, name: &str) -> Result<&Binding> {
        self.bindings
            .get(&identifier(name)?)
            .ok_or_else(|| Error::Invalid("unknown table or defined name".into()))
    }

    /// Return every failed rule in declaration order. Malformed cell values
    /// are hard errors even outside a rule's range or under advisory styles.
    pub fn validate(&self, sheet: usize, address: CellAddr, value: &CellValue) -> Result<Report> {
        let cell = Range {
            sheet,
            start: address,
            end: address,
        };
        cell.check(self.book)?;
        match value {
            CellValue::Text(text) => check_text(text, MAX_TEXT_UNITS)?,
            CellValue::Error(_) => return Err(Error::Invalid("error cell input".into())),
            CellValue::Number(n) if !n.is_finite() => {
                return Err(Error::Invalid("nonfinite cell input".into()));
            }
            CellValue::Date(_) => {
                // ExcelDate can also hold out-of-calendar serials. Check in
                // the workbook epoch before a list or numeric rule sees one.
                let calendar = Rule {
                    kind: Kind::Date(Operator::GreaterOrEqual(0.0)),
                    allow_blank: false,
                    error_style: ErrorStyle::Stop,
                };
                if calendar.evaluate(self.book, sheet, address, value)? != Outcome::Valid {
                    return Err(Error::Invalid("date outside workbook calendar".into()));
                }
            }
            _ => {}
        }

        let mut violations = Vec::new();
        for (rule_index, validation) in self.rules.iter().enumerate() {
            if !validation.range.intersects(cell) {
                continue;
            }
            let rule = validation.rule;
            let outcome = rule.evaluate(self.book, sheet, address, value)?;
            if let Outcome::Violation(action) = outcome {
                violations.push(Violation { rule_index, action });
            }
        }
        Ok(Report { violations })
    }
}

fn identifier(name: &str) -> Result<String> {
    validate_name(name)?;
    Ok(name.to_lowercase())
}

fn check_text(text: &str, units: usize) -> Result<()> {
    if text.encode_utf16().nth(units).is_some() {
        return Err(Error::LimitExceeded("XLSX text length".into()));
    }
    if text.chars().any(|c| {
        matches!(c, '\u{fffe}' | '\u{ffff}') || c < ' ' && !matches!(c, '\t' | '\n' | '\r')
    }) {
        return Err(Error::Invalid("invalid XLSX text".into()));
    }
    Ok(())
}

fn header_key(header: &str) -> Result<String> {
    check_text(header, MAX_HEADER_UNITS)?;
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(Error::Invalid("blank table header".into()));
    }
    Ok(trimmed.to_lowercase())
}

impl Table<'_> {
    fn columns(&self) -> Result<BTreeMap<String, Range>> {
        let Range { sheet, start, end } = self.range;
        let columns = start.column()..=end.column();
        if start.row() == end.row() || columns.clone().count() != self.headers.len() {
            return Err(Error::Invalid("table height or header count".into()));
        }
        let mut result = BTreeMap::new();
        for (column, header) in columns.zip(self.headers) {
            let data = Range {
                sheet,
                start: CellAddr::new(start.row() + 1, column)?,
                end: CellAddr::new(end.row(), column)?,
            };
            if result.insert(header_key(header)?, data).is_some() {
                return Err(Error::Conflict("duplicate table header".into()));
            }
        }
        Ok(result)
    }
}

// Charge the complete source of every list, including repeated slices.
struct ListBudget {
    items: usize,
    bytes: usize,
}

fn check_kind<'a>(book: &Workbook, kind: Kind<'a>, lists: &mut ListBudget) -> Result<Kind<'a>> {
    Ok(match kind {
        Kind::List(items) => {
            if items.is_empty() {
                return Err(Error::Invalid("empty validation list".into()));
            }
            lists.items = lists
                .items
                .checked_sub(items.len())
                .ok_or_else(|| Error::LimitExceeded("validation list count".into()))?;
            for item in items {
                lists.bytes = lists
                    .bytes
                    .checked_sub(item.len())
                    .ok_or_else(|| Error::LimitExceeded("validation list bytes".into()))?;
                if item.len() > MAX_LIST_ITEM_BYTES {
                    return Err(Error::LimitExceeded("validation list item".into()));
                }
                check_text(item, MAX_TEXT_UNITS)?;
                if item.trim().is_empty() {
                    return Err(Error::Invalid("blank validation list entry".into()));
                }
            }
            kind
        }
        Kind::Whole(op) => Kind::Whole(bounds(op, |n| n.fract() == 0.0)?),
        Kind::Decimal(op) => Kind::Decimal(bounds(op, |_| true)?),
        Kind::Date(op) => Kind::Date(bounds(op, |n| book.serial_day(n).is_ok())?),
        Kind::TextLength(op) => Kind::TextLength(bounds(op, |n| {
            n.fract() == 0.0 && (0.0..=MAX_TEXT_UNITS as f64).contains(&n)
        })?),
        Kind::Time(_) | Kind::Custom(_) => {
            return Err(Error::Unsupported("C05 validation kind".into()));
        }
    })
}

fn bounds(op: Operator, in_domain: impl Fn(f64) -> bool) -> Result<Operator> {
    use Operator::*;
    let valid = |n: f64| n.is_finite() && in_domain(n);
    let ok = match op {
        Between(a, b) | NotBetween(a, b) => valid(a) && valid(b) && a <= b,
        Equal(n) | NotEqual(n) | GreaterThan(n) | LessThan(n) | GreaterOrEqual(n)
        | LessOrEqual(n) => valid(n),
    };
    if !ok {
        return Err(Error::Invalid("invalid validation bounds".into()));
    }
    // Singleton intervals give exact comparisons without the worksheet
    // evaluator's equality tolerance, even for decimals very close to zero.
    Ok(match op {
        Equal(n) => Between(n, n),
        NotEqual(n) => NotBetween(n, n),
        _ => op,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::ExcelDate;
    use ErrorStyle::{Information, Stop, Warning};
    use Kind::*;
    use Operator::*;

    fn range(sheet: usize, start: &str, end: &str) -> Range {
        Range {
            sheet,
            start: CellAddr::from_a1(start).expect("test start"),
            end: CellAddr::from_a1(end).expect("test end"),
        }
    }

    fn sales() -> Table<'static> {
        Table {
            name: "Sales",
            range: range(0, "B2", "C5"),
            headers: &["Region", "Qty"],
        }
    }

    fn validation(kind: Kind<'_>, error_style: ErrorStyle) -> DataValidation<'_> {
        DataValidation {
            range: range(0, "B3", "C5"),
            rule: Rule {
                kind,
                error_style,
                allow_blank: false,
            },
        }
    }

    fn text(value: &str) -> CellValue {
        CellValue::Text(value.to_owned())
    }

    #[test]
    fn resolves_names_and_structured_columns_without_the_header() -> Result<()> {
        let book = Workbook::new();
        let name = DefinedName {
            name: "Überblick",
            range: range(0, "B3", "B3"),
        };
        let engine = Engine::new(&book, &[sales()], &[name], &[])?;
        assert_eq!(engine.resolve("überBLICK")?, name.range);
        assert_eq!(engine.resolve("SALES")?, sales().range);
        assert_eq!(engine.column("sales", " qTY ")?, range(0, "C3", "C5"));
        assert!(engine.column("Sales", "Missing").is_err());
        assert!(engine.column(name.name, "Qty").is_err());
        assert!(engine.resolve("Unknown").is_err());
        Ok(())
    }

    #[test]
    fn identifiers_share_one_namespace_across_sheets() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Other")?;
        let other = Table {
            name: "sALES",
            range: range(1, "B2", "C5"),
            ..sales()
        };
        let name = DefinedName {
            name: "sales",
            range: other.range,
        };
        assert!(Engine::new(&book, &[sales(), other], &[], &[]).is_err());
        assert!(Engine::new(&book, &[sales()], &[name], &[]).is_err());
        let duplicate = DefinedName {
            name: "SALES",
            ..name
        };
        assert!(Engine::new(&book, &[], &[name, duplicate], &[]).is_err());
        for invalid in [
            "",
            "Bad name",
            "A1",
            "R1C1",
            "TRUE",
            "9start",
            &"x".repeat(256),
        ] {
            let table = Table {
                name: invalid,
                ..sales()
            };
            let alias = DefinedName {
                name: invalid,
                ..name
            };
            assert!(Engine::new(&book, &[table], &[], &[]).is_err());
            assert!(Engine::new(&book, &[], &[alias], &[]).is_err());
        }
        Ok(())
    }

    #[test]
    fn inclusive_table_overlap_is_sheet_local_and_adjacency_is_allowed() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Other")?;
        let pair = |range| {
            [
                sales(),
                Table {
                    name: "OtherSales",
                    range,
                    ..sales()
                },
            ]
        };
        for overlap in [
            range(0, "C5", "D6"),
            range(0, "A1", "B2"),
            range(0, "B3", "C4"),
        ] {
            assert!(matches!(
                Engine::new(&book, &pair(overlap), &[], &[]),
                Err(Error::Conflict(_))
            ));
        }
        for disjoint in [
            range(0, "D2", "E5"),
            range(0, "B6", "C7"),
            range(1, "B2", "C5"),
        ] {
            Engine::new(&book, &pair(disjoint), &[], &[])?;
        }
        Ok(())
    }

    #[test]
    fn rejects_bad_ranges_and_ambiguous_or_incomplete_headers() {
        let book = Workbook::new();
        for bad in [
            range(0, "B3", "C2"),
            range(0, "C2", "B3"),
            range(1, "B2", "C3"),
        ] {
            let table = Table {
                range: bad,
                ..sales()
            };
            let name = DefinedName {
                name: "MyRange",
                range: bad,
            };
            let rule = DataValidation {
                range: bad,
                ..validation(Whole(Equal(1.0)), Stop)
            };
            assert!(Engine::new(&book, &[table], &[], &[]).is_err());
            assert!(Engine::new(&book, &[], &[name], &[]).is_err());
            assert!(Engine::new(&book, &[], &[], &[rule]).is_err());
        }
        let flat = Table {
            range: range(0, "B2", "C2"),
            ..sales()
        };
        assert!(Engine::new(&book, &[flat], &[], &[]).is_err());
        for headers in [
            &["Only"][..],
            &["A", "B", "C"],
            &["A", " "],
            &["A", "B\0"],
            &["Été", " été "],
            &["A", &"x".repeat(MAX_HEADER_UNITS + 1)],
        ] {
            assert!(Engine::new(&book, &[Table { headers, ..sales() }], &[], &[]).is_err());
        }
    }

    #[test]
    fn malformed_rules_fail_before_blank_or_advisory_handling() {
        let book = Workbook::new();
        for kind in [
            List(&[]),
            List(&["ok", " "]),
            List(&["ok", "\0"]),
            Whole(Equal(1.5)),
            Whole(Between(0.0, 2.5)),
            Decimal(NotBetween(1.0, 0.0)),
            Decimal(Equal(f64::NAN)),
            Decimal(Between(1.0, f64::INFINITY)),
            Date(Equal(-1.0)),
            Date(GreaterThan(2_958_466.0)),
            TextLength(Equal(-1.0)),
            TextLength(LessThan(2.5)),
            TextLength(Equal(32_768.0)),
            Custom("TRUE"),
            Time(Equal(0.5)),
        ] {
            let mut invalid = validation(kind, Information);
            invalid.rule.allow_blank = true;
            assert!(
                Engine::new(&book, &[], &[], &[invalid]).is_err(),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn number_rules_check_type_integrality_endpoints_and_exact_equality() -> Result<()> {
        let book = Workbook::new();
        for (kind, value, valid) in [
            (Whole(Between(-1.0, 2.0)), CellValue::Number(-1.0), true),
            (Whole(Between(-1.0, 2.0)), CellValue::Number(2.0), true),
            (Whole(Between(-1.0, 2.0)), CellValue::Number(1.5), false),
            (Whole(Equal(1.0)), text("1"), false),
            (Decimal(GreaterThan(0.5)), CellValue::Number(0.5), false),
            (Decimal(LessOrEqual(0.5)), CellValue::Number(0.5), true),
            (Decimal(NotBetween(0.0, 1.0)), CellValue::Number(1.0), false),
            (Decimal(Equal(0.0)), CellValue::Number(1e-14), false),
            (Decimal(NotEqual(0.0)), CellValue::Number(1e-14), true),
            (Decimal(GreaterOrEqual(0.0)), text("0.5"), false),
            (Decimal(LessThan(1.0)), CellValue::Boolean(false), false),
        ] {
            let rule = validation(kind, Stop);
            let engine = Engine::new(&book, &[], &[], &[rule])?;
            let report = engine.validate(0, rule.range.start, &value)?;
            assert_eq!(report.is_valid(), valid, "{kind:?}, {value:?}");
            assert_eq!(report.is_blocked(), !valid);
        }
        Ok(())
    }

    #[test]
    fn dates_check_calendar_spelling_and_workbook_epoch() -> Result<()> {
        let book = Workbook::with_date1904();
        let rule = validation(Date(Between(0.0, 1.0)), Stop);
        let engine = Engine::new(&book, &[], &[], &[rule])?;
        for value in [
            text("1904-01-01"),
            text("1904-01-02"),
            CellValue::Number(0.0),
            CellValue::Date(ExcelDate::from_ymd(1904, 1, 1)?),
        ] {
            assert!(engine.validate(0, rule.range.start, &value)?.is_valid());
        }
        for value in [
            text("1904-1-1"),
            text("1904-01-03"),
            CellValue::Number(-1.0),
        ] {
            assert!(engine.validate(0, rule.range.start, &value)?.is_blocked());
        }
        let rule = validation(Date(GreaterOrEqual(0.0)), Stop);
        let engine = Engine::new(&book, &[], &[], &[rule])?;
        assert!(engine
            .validate(0, rule.range.end, &text("2024-02-29"))?
            .is_valid());
        for invalid in ["2023-02-29", "2024-04-31", "2024-01-01x", "2024-13-01"] {
            assert!(engine
                .validate(0, rule.range.end, &text(invalid))?
                .is_blocked());
        }
        Ok(())
    }

    #[test]
    fn literal_lists_and_utf16_lengths_respect_explicit_blank_policy() -> Result<()> {
        let book = Workbook::new();
        let mut list = validation(List(&["Yes", "No, thanks"]), Stop);
        let at = list.range.start;
        let engine = Engine::new(&book, &[], &[], &[list])?;
        assert!(engine.validate(0, at, &text("YES"))?.is_valid());
        assert!(engine.validate(0, at, &text("No, thanks"))?.is_valid());
        for value in [text("No"), text("Yes "), text(""), CellValue::Empty] {
            assert!(engine.validate(0, at, &value)?.is_blocked());
        }
        list.rule.allow_blank = true;
        let engine = Engine::new(&book, &[], &[], &[list])?;
        for value in [text(""), CellValue::Empty] {
            assert!(engine.validate(0, at, &value)?.is_valid());
        }
        let length = validation(TextLength(Equal(3.0)), Stop);
        let engine = Engine::new(&book, &[], &[], &[length])?;
        assert!(engine.validate(0, at, &text("a😀"))?.is_valid());
        assert!(engine.validate(0, at, &text("😀😀"))?.is_blocked());
        Ok(())
    }

    #[test]
    fn overlapping_advisories_are_visible_and_cannot_mask_stop() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Other")?;
        let rules = [
            validation(Whole(Equal(1.0)), Information),
            validation(Whole(Equal(2.0)), Warning),
            validation(Whole(Equal(3.0)), Stop),
        ];
        let engine = Engine::new(&book, &[], &[], &rules)?;
        let at = rules[0].range.end;
        let report = engine.validate(0, at, &CellValue::Number(3.0))?;
        assert!(!report.is_valid());
        assert!(!report.is_blocked());
        assert_eq!(
            report.violations,
            [
                Violation {
                    rule_index: 0,
                    action: Information
                },
                Violation {
                    rule_index: 1,
                    action: Warning
                },
            ]
        );
        let report = engine.validate(0, at, &CellValue::Empty)?;
        assert!(report.is_blocked());
        assert_eq!(report.violations.len(), 3);
        assert!(engine.validate(1, at, &CellValue::Empty)?.is_valid());
        assert!(engine
            .validate(0, sales().range.start, &CellValue::Empty)?
            .is_valid());
        assert!(engine.validate(2, at, &CellValue::Empty).is_err());
        Ok(())
    }

    #[test]
    fn malformed_inputs_are_errors_even_without_a_matching_rule() -> Result<()> {
        let book = Workbook::new();
        let rule = validation(Decimal(NotEqual(1.0)), Warning);
        let engine = Engine::new(&book, &[], &[], &[rule])?;
        for value in [
            CellValue::Number(f64::NAN),
            CellValue::Number(f64::NEG_INFINITY),
            CellValue::Date(ExcelDate::from_serial(2_958_466.0)?),
            CellValue::Error("#N/A".into()),
            text("bad\0"),
            text(&"x".repeat(MAX_TEXT_UNITS + 1)),
        ] {
            assert!(engine.validate(0, rule.range.start, &value).is_err());
            assert!(engine.validate(0, sales().range.start, &value).is_err());
        }
        Ok(())
    }

    #[test]
    fn budgets_cover_the_whole_inventory_including_reused_list_sources() {
        let book = Workbook::new();
        let tables = vec![sales(); MAX_TABLES + 1];
        assert!(matches!(
            Engine::new(&book, &tables, &[], &[]),
            Err(Error::LimitExceeded(_))
        ));
        let name = DefinedName {
            name: "Alias",
            range: sales().range,
        };
        let names = vec![name; MAX_NAMES + 1];
        assert!(matches!(
            Engine::new(&book, &[], &names, &[]),
            Err(Error::LimitExceeded(_))
        ));
        let headers = vec!["Qty"; MAX_HEADERS + 1];
        let table = Table {
            headers: &headers,
            ..sales()
        };
        assert!(matches!(
            Engine::new(&book, &[table], &[], &[]),
            Err(Error::LimitExceeded(_))
        ));
        let rule = validation(Whole(Equal(1.0)), Stop);
        let too_many = vec![rule; MAX_RULES + 1];
        assert!(matches!(
            Engine::new(&book, &[], &[], &too_many),
            Err(Error::LimitExceeded(_))
        ));
        let items = vec!["ok"; MAX_LIST_ITEMS / 2 + 1];
        let list = validation(List(&items), Information);
        assert!(Engine::new(&book, &[], &[], &[list]).is_ok());
        assert!(matches!(
            Engine::new(&book, &[], &[], &[list, list]),
            Err(Error::LimitExceeded(_))
        ));
        let item = "x".repeat(MAX_TEXT_UNITS);
        let items = vec![item.as_str(); MAX_LIST_BYTES / item.len() + 1];
        let list = validation(List(&items), Warning);
        assert!(matches!(
            Engine::new(&book, &[], &[], &[list]),
            Err(Error::LimitExceeded(_))
        ));
    }
}
