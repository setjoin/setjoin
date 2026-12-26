//! Synthetic X11 examples for the fixed local profile in DOX.md.
//! All comparisons are exact, including result variant, Unicode and error literal.
//! Native Excel comparison remains pending.

#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{
    CellValue::{self, Boolean, Number},
    Error, Workbook, MAX_TEXT_UNITS,
};
use support::{a1, replace_part_text};

fn text(s: &str) -> CellValue {
    CellValue::Text(s.to_owned())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.to_owned())
}

fn invalid() -> CellValue {
    error("#VALUE!")
}

fn check_results(book: &Workbook, cases: &[(&str, CellValue)]) {
    for (i, (formula, expected)) in cases.iter().enumerate() {
        let address = a1(&format!("B{}", i + 1));
        let cell = book.cell(0, address).expect("formula cell");
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{address}");
        assert_eq!(cell.value, CellValue::Empty, "{formula}");
        assert_eq!(cell.cached.as_ref(), Some(expected), "{address} {formula}");
    }
}

// B1 depends on A1, B2 depends on B1. All other formulas must stay clean
// after the A1 edit. Plant wrong caches on the whole chain and every control.
fn exercise(
    formula: &str,
    before: (CellValue, CellValue),
    after: (CellValue, CellValue),
    examples: &[(&str, CellValue)],
) {
    let name = formula.split_once('(').expect("function").0;
    let bad_arity = format!("{name}()");
    let propagated = formula.replace("A1", "#DIV/0!");
    let mut cases = vec![
        (formula, before.1.clone()),
        ("B1", before.1.clone()),
        (&bad_arity, invalid()),
        (&propagated, error("#DIV/0!")),
    ];
    cases.extend_from_slice(examples);
    let mut clean = Workbook::with_sheet_name("Text").expect("workbook");
    clean.set_cell_value(0, a1("A1"), before.0).expect("input");
    for (i, (expr, _)) in cases.iter().enumerate() {
        clean
            .set_formula(0, a1(&format!("B{}", i + 1)), expr)
            .expect("formula");
    }
    let poisoned = replace_part_text(
        &clean.to_bytes().expect("uncalculated workbook"),
        "xl/worksheets/sheet1.xml",
        |xml| {
            assert_eq!(xml.matches("</f>").count(), cases.len());
            xml.replace("</f>", "</f><v>-9001</v>")
        },
    );
    let imported = Workbook::from_bytes(&poisoned).expect("wrong caches are valid XML");
    for (mut book, initial) in [(clean, None), (imported, Some(Number(-9001.0)))] {
        let mut expected = cases.clone();
        for i in 1..=expected.len() {
            assert_eq!(
                book.cell(0, a1(&format!("B{i}"))).expect("cell").cached,
                initial
            );
        }
        assert_eq!(
            book.evaluate_cell(0, a1("B2")).expect("fresh evaluation"),
            before.1
        );
        let first = book.recalculate_incremental().expect("first calculation");
        assert_eq!(first.recalculated, expected.len());
        assert!(!first.has_cycles());
        check_results(&book, &expected);

        book.set_cell_value(0, a1("A1"), after.0.clone())
            .expect("edit");
        expected[0].1 = after.1.clone();
        expected[1].1 = after.1.clone();
        let changed = book.recalculate_incremental().expect("dirty closure");
        assert_eq!((changed.dirty, changed.recalculated), (2, 2), "{formula}");
        check_results(&book, &expected);
        let bytes = book.to_bytes().expect("save incremental results");
        book.recalculate().expect("full recalc");
        check_results(&book, &expected);
        let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
        check_results(&reopened, &expected);
        let fresh = reopened
            .recalculate_incremental()
            .expect("recalculate on open");
        assert_eq!(fresh.recalculated, expected.len());
        check_results(&reopened, &expected);
    }
}

#[test]
fn asc() {
    exercise(
        "ASC(A1)",
        (text("Ａ１　ガパ。中"), text("A1 ｶﾞﾊﾟ｡中")),
        (text("！～ヴ"), text("!~ｳﾞ")),
        &[
            ("ASC(\"\")", text("")),
            ("ASC(\"aｱかな😀\")", text("aｱかな😀")),
            ("ASC(\"「ヲ」、・ー\")", text("｢ｦ｣､･ｰ")),
        ],
    );
}

#[test]
fn char_byte() {
    exercise(
        "CHAR(A1)",
        (Number(65.9), text("A")),
        (Number(128.0), text("€")),
        &[
            ("CHAR(255)", text("ÿ")),
            ("CHAR(10)", text("\n")),
            ("CHAR(13)", text("\r")),
            ("CHAR(1)", invalid()), // XML 1.0 cannot carry this final cache.
            ("CHAR(0)", invalid()),
            ("CHAR(256)", invalid()),
            ("CHAR(-1)", invalid()),
            ("CHAR(\"x\")", invalid()),
        ],
    );
}

#[test]
fn clean() {
    let mut book = Workbook::with_sheet_name("NUL").expect("workbook");
    assert!(matches!(
        book.set_cell_value(0, a1("A1"), text("\0")),
        Err(Error::Unsupported(_))
    ));
    let all = (1..=31)
        .map(|n| format!("CHAR({n})"))
        .collect::<Vec<_>>()
        .join("&");
    exercise(
        "CLEAN(A1)",
        (text("\t中\r\n文"), text("中文")),
        (text("a\u{7f}\u{a0}"), text("a\u{7f}\u{a0}")),
        &[
            ("CLEAN(\"\")", text("")),
            (&format!("CLEAN(\"a\"&{all}&\"中\")"), text("a中")),
            ("CLEAN(CHAR(0))", invalid()),
            ("CLEAN(UNICHAR(31))", text("")),
        ],
    );
}

#[test]
fn code() {
    exercise(
        "CODE(A1)",
        (text("A中"), Number(65.0)),
        (text("€"), Number(128.0)),
        &[
            ("CODE(CHAR(1))", Number(1.0)),
            ("CODE(\"ÿ\")", Number(255.0)),
            ("CODE(\"中\")", invalid()),
            ("CODE(\"\")", invalid()),
        ],
    );
}

#[test]
fn dbcs() {
    exercise(
        "DBCS(A1)",
        (text("a 1ｶﾞﾊﾟ"), text("ａ　１ガパ")),
        (text("!~中"), text("！～中")),
        &[
            ("DBCS(\"\")", text("")),
            ("DBCS(\"ｳﾞｦﾞﾜﾞ\")", text("ヴヺヷ")),
            ("_xlfn.DBCS(\"ＡA\")", text("ＡＡ")),
        ],
    );
}

#[test]
fn exact() {
    exercise(
        "EXACT(A1,\"Ab中\")",
        (text("Ab中"), Boolean(true)),
        (text("ab中"), Boolean(false)),
        &[
            ("EXACT(\"\",\"\")", Boolean(true)),
            ("EXACT(\"é\",\"e\u{301}\")", Boolean(false)),
            ("EXACT(\"a\",\"a \")", Boolean(false)),
            ("EXACT(12,\"12\")", Boolean(true)),
            ("EXACT(1,#N/A)", error("#N/A")),
        ],
    );
}

#[test]
fn find() {
    exercise(
        "FIND(\"B\",A1)",
        (text("b中B"), Number(3.0)),
        (text("😀中B"), Number(4.0)),
        &[
            ("FIND(\"*?\",\"a*?\")", Number(2.0)),
            ("FIND(\"a\",\"aa\",2)", Number(2.0)),
            ("FIND(\"\",\"\")", Number(1.0)),
            ("FIND(\"a\",\"A\")", invalid()),
            ("FIND(\"a\",\"a\",0)", invalid()),
            ("FIND(\"a\",\"a\",2)", invalid()),
        ],
    );
}

#[test]
fn findb() {
    exercise(
        "FINDB(\"B\",A1)",
        (text("A中B"), Number(4.0)),
        (text("漢語B"), Number(5.0)),
        &[
            ("FINDB(\"中\",\"中中\",2)", Number(3.0)),
            ("FINDB(\"\",\"中\")", Number(1.0)),
            ("FINDB(\"\",\"中\",2)", Number(2.0)),
            ("FINDB(\"?\",\"中?\")", Number(3.0)),
            ("FINDB(\"b\",\"中B\")", invalid()),
            ("FINDB(\"中\",\"中\",0)", invalid()),
            ("FINDB(\"中\",\"中\",3)", invalid()),
        ],
    );
}

#[test]
fn jis() {
    exercise(
        "JIS(A1)",
        (text("Abｶﾀｶﾅ"), text("Ａｂカタカナ")),
        (text("ｶﾞ"), text("ガ")),
        &[
            ("JIS(\"\")", text("")),
            ("JIS(\"！中 ｡｢｣､･ﾞﾟ\")", text("！中　。「」、・゛゜")),
            (
                "JIS(ASC(\"パピプペポガザダバ\"))",
                text("パピプペポガザダバ"),
            ),
        ],
    );
}

#[test]
fn left() {
    exercise(
        "LEFT(A1,2)",
        (text("中文a"), text("中文")),
        (text("😀B"), text("😀")),
        &[
            ("LEFT(\"中B\")", text("中")),
            ("LEFT(\"abc\",0)", text("")),
            ("LEFT(\"abc\",1E100)", text("abc")),
            ("LEFT(\"😀\",1)", invalid()),
            ("LEFT(\"x\",-1)", invalid()),
        ],
    );
}

#[test]
fn leftb() {
    exercise(
        "LEFTB(A1,2)",
        (text("中文"), text("中")),
        (text("a中"), text("a ")),
        &[
            ("LEFTB(\"中\")", text(" ")),
            ("LEFTB(\"\",2)", text("")),
            ("LEFTB(\"a中\",0)", text("")),
            ("LEFTB(\"a中\",-1)", invalid()),
        ],
    );
}

#[test]
fn len() {
    exercise(
        "LEN(A1)",
        (text("A中😀"), Number(4.0)),
        (text("e\u{301}"), Number(2.0)),
        &[
            ("LEN(\"\")", Number(0.0)),
            ("LEN(TRUE)", Number(4.0)),
            ("LEN(\"😀\u{fe0f}\")", Number(3.0)),
            ("LEN(C1:C2)", invalid()),
        ],
    );
}

#[test]
fn lenb() {
    exercise(
        "LENB(A1)",
        (text("A中Ｂ"), Number(5.0)),
        (text("ｶﾞガ"), Number(4.0)),
        &[
            ("LENB(\"\")", Number(0.0)),
            ("LENB(\"😀\")", Number(2.0)),
            ("LENB(\"A B\")", Number(3.0)),
            ("LENB(C1:C2)", invalid()),
        ],
    );
}

#[test]
fn lower() {
    exercise(
        "LOWER(A1)",
        (text("MiX中"), text("mix中")),
        (text("ÉＡß"), text("éａß")),
        &[
            ("LOWER(\"\")", text("")),
            ("LOWER(TRUE)", text("true")),
            ("LOWER(\"İ\")", text("i\u{307}")),
        ],
    );
}

#[test]
fn mid() {
    exercise(
        "MID(A1,2,2)",
        (text("A😀中"), text("😀")),
        (text("A中文"), text("中文")),
        &[
            ("MID(\"abc\",2.8,1.9)", text("b")),
            ("MID(\"abc\",4,1)", text("")),
            ("MID(\"😀\",2,0)", text("")),
            ("MID(\"😀\",2,1)", invalid()),
            ("MID(\"a\",0,1)", invalid()),
            ("MID(\"a\",1,-1)", invalid()),
            ("MID(\"a\",1E100,1E100)", text("")),
        ],
    );
}

#[test]
fn midb() {
    exercise(
        "MIDB(A1,2,2)",
        (text("A中文"), text("中")),
        (text("中a文"), text(" a")),
        &[
            ("MIDB(\"中文\",2,2)", text("  ")),
            ("MIDB(\"中文\",3,1)", text(" ")),
            ("MIDB(\"中文\",5,2)", text("")),
            ("MIDB(\"中文\",1,0)", text("")),
            ("MIDB(\"中文\",0,1)", invalid()),
            ("MIDB(\"中文\",2,-1)", invalid()),
        ],
    );
}

#[test]
fn phonetic() {
    exercise(
        "PHONETIC(A1)",
        (text("東京"), error("#N/A")),
        (text(""), text("")),
        &[
            ("PHONETIC(C1)", text("")),
            ("PHONETIC(\"東京\")", invalid()),
            ("PHONETIC(C1:C2)", invalid()),
            ("PHONETIC(#REF!)", error("#REF!")),
        ],
    );
}

#[test]
fn proper() {
    exercise(
        "PROPER(A1)",
        (text("2-way sTREET"), text("2-Way Street")),
        (text("o'NEIL 年a"), text("O'Neil 年a")),
        &[
            ("PROPER(\"\")", text("")),
            ("PROPER(\"étÉ  12abc\")", text("Été  12Abc")),
        ],
    );
}

#[test]
fn right() {
    exercise(
        "RIGHT(A1,2)",
        (text("A中b"), text("中b")),
        (text("A😀"), text("😀")),
        &[
            ("RIGHT(\"abc\")", text("c")),
            ("RIGHT(\"abc\",0)", text("")),
            ("RIGHT(\"a\",1E100)", text("a")),
            ("RIGHT(\"😀\",1)", invalid()),
            ("RIGHT(\"x\",-1)", invalid()),
        ],
    );
}

#[test]
fn rightb() {
    exercise(
        "RIGHTB(A1,2)",
        (text("a中文"), text("文")),
        (text("中文a"), text(" a")),
        &[
            ("RIGHTB(\"中\")", text(" ")),
            ("RIGHTB(\"中\",0)", text("")),
            ("RIGHTB(\"中\",1E100)", text("中")),
            ("RIGHTB(\"中\",-1)", invalid()),
        ],
    );
}

#[test]
fn search() {
    exercise(
        "SEARCH(\"a?*Z\",A1)",
        (text("中A文z"), Number(2.0)),
        (text("😀A😀xZ"), Number(3.0)),
        &[
            ("SEARCH(\"~*~?~~\",\"x*?~\")", Number(2.0)),
            ("SEARCH(\"~x\",\"A~X\")", Number(2.0)),
            ("SEARCH(\"??b\",\"😀B\")", Number(1.0)),
            ("SEARCH(\"*b\",\"abc\",2)", Number(2.0)),
            ("SEARCH(\"a**b*c\",\"aabBC\")", Number(1.0)),
            ("SEARCH(\"é\",\"中É\")", Number(2.0)),
            ("SEARCH(\"ab\",\"AbAB\",2)", Number(3.0)),
            ("SEARCH(\"\",\"\")", Number(1.0)),
            ("SEARCH(\"?\",\"\")", invalid()),
            ("SEARCH(\"a*b\",\"ba\")", invalid()),
            ("SEARCH(\"a\",\"a\",0)", invalid()),
            ("SEARCH(\"a\",\"a\",#N/A)", error("#N/A")),
        ],
    );
}

#[test]
fn searchb() {
    exercise(
        "SEARCHB(\"a?*Z\",A1)",
        (text("中A文z"), Number(3.0)),
        (text("中文aｶaZ"), Number(5.0)),
        &[
            ("SEARCHB(\"~?~*~~\",\"中?*~\")", Number(3.0)),
            ("SEARCHB(\"?B\",\"中B\")", Number(1.0)),
            ("SEARCHB(\"b\",\"中B\",2)", Number(3.0)),
            ("SEARCHB(\"b\",\"B中B\",2)", Number(4.0)),
            ("SEARCHB(\"\",\"中\")", Number(1.0)),
            ("SEARCHB(\"\",\"中\",2)", Number(2.0)),
            ("SEARCHB(\"a\",\"中\")", invalid()),
            ("SEARCHB(\"a\",\"a\",0)", invalid()),
            ("SEARCHB(\"*\",\"中\",9)", invalid()),
        ],
    );
}

#[test]
fn trim() {
    exercise(
        "TRIM(A1)",
        (text("  a   中  "), text("a 中")),
        (text(" \t  \u{a0}  "), text("\t \u{a0}")),
        &[
            ("TRIM(\"\")", text("")),
            ("TRIM(\"    \")", text("")),
            ("TRIM(\"　 a　 \")", text("　 a　")),
        ],
    );
}

#[test]
fn unichar() {
    exercise(
        "UNICHAR(A1)",
        (Number(20013.0), text("中")),
        (Number(128512.0), text("😀")),
        &[
            ("_xlfn.UNICHAR(65)", text("A")),
            ("UNICHAR(1114111)", text("\u{10ffff}")),
            ("UNICHAR(0)", invalid()),
            ("UNICHAR(-1)", invalid()),
            ("UNICHAR(55296)", invalid()),
            ("UNICHAR(57343)", invalid()),
            ("UNICHAR(65535)", invalid()),
            ("UNICHAR(1114112)", invalid()),
            ("UNICHAR(1E100)", invalid()),
        ],
    );
}

#[test]
fn unicode() {
    exercise(
        "UNICODE(A1)",
        (text("中abc"), Number(20013.0)),
        (text("😀a"), Number(128512.0)),
        &[
            ("_xlfn.UNICODE(\"A\")", Number(65.0)),
            ("UNICODE(UNICHAR(1114111))", Number(1114111.0)),
            ("UNICODE(\"\")", invalid()),
        ],
    );
}

#[test]
fn upper() {
    exercise(
        "UPPER(A1)",
        (text("MiX中"), text("MIX中")),
        (text("éａß"), text("ÉＡSS")),
        &[
            ("UPPER(\"\")", text("")),
            ("UPPER(FALSE)", text("FALSE")),
            ("UPPER(42)", text("42")),
        ],
    );
}

#[test]
fn expanding_transforms_check_the_utf16_limit_before_nested_consumers() {
    for (name, expanding) in [
        ("ASC", "ガ"),
        ("UPPER", "ß"),
        ("LOWER", "İ"),
        ("PROPER", "İ"),
    ] {
        let mut book = Workbook::with_sheet_name("Limit").expect("workbook");
        let s = format!("a{}", expanding.repeat(MAX_TEXT_UNITS / 2));
        book.set_cell_value(0, a1("A1"), text(&s))
            .expect("at limit");
        book.set_formula(0, a1("B1"), &format!("LEN({name}(A1))"))
            .expect("formula");
        assert_eq!(
            book.evaluate_cell(0, a1("B1")).expect("length"),
            Number(MAX_TEXT_UNITS as f64),
            "{name}"
        );
        book.set_cell_value(0, a1("A1"), text(&format!("{s}a")))
            .expect("expands over limit");
        assert_eq!(
            book.evaluate_cell(0, a1("B1")).expect("overflow"),
            invalid(),
            "{name}"
        );
    }
}

#[test]
fn pathological_search_is_charged_and_cannot_commit_partial_results() {
    let mut book = Workbook::with_sheet_name("Budget").expect("workbook");
    book.set_cell_value(0, a1("A1"), text(&"a".repeat(MAX_TEXT_UNITS)))
        .expect("source");
    book.set_cell_value(0, a1("A2"), text(&format!("{}?b", "a".repeat(300))))
        .expect("pattern");
    book.set_formula(0, a1("B1"), "LEN(A1)")
        .expect("first formula");
    book.set_formula(0, a1("B2"), "IFERROR(SEARCH(A2,A1),0)")
        .expect("second formula");
    assert!(matches!(book.recalculate(), Err(Error::LimitExceeded(_))));
    for cell in ["B1", "B2"] {
        assert_eq!(book.cell(0, a1(cell)).expect("cell").cached, None);
    }
}
