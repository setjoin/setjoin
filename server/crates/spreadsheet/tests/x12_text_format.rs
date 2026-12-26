//! Synthetic X12 examples. Exact typed expected values, including exact f64
//! equality (absolute and relative tolerance zero) for these fixed inputs.
mod support;

use setjoin_spreadsheet::{CellValue, CellValue::Number, Workbook, MAX_TEXT_UNITS};
use support::{a1, replace_part_text};

fn t(s: &str) -> CellValue {
    CellValue::Text(s.to_owned())
}

fn err(s: &str) -> CellValue {
    CellValue::Error(s.to_owned())
}

fn bad() -> CellValue {
    err("#VALUE!")
}

fn check(cases: &[(&str, CellValue)]) {
    let mut book = Workbook::new();
    for (i, (formula, _)) in cases.iter().enumerate() {
        book.set_formula(0, a1(&format!("B{}", i + 1)), formula)
            .unwrap();
    }
    book.recalculate().unwrap();
    for (i, (formula, want)) in cases.iter().enumerate() {
        assert_eq!(
            book.effective_value(0, a1(&format!("B{}", i + 1))),
            Some(want),
            "{formula}"
        );
    }
}

#[test]
fn all_nineteen_clean_poisoned_incremental_full_and_round_trip() {
    let cases = [
        ("ARRAYTOTEXT(A1,1)", t(r#"{"12"}"#), t(r#"{"21"}"#)),
        ("BAHTTEXT(A1)", t("สิบสองบาทถ้วน"), t("ยี่สิบเอ็ดบาทถ้วน")),
        ("DOLLAR(A1)", t("$12.00"), t("$21.00")),
        ("FIXED(A1,1)", t("12.0"), t("21.0")),
        ("NUMBERVALUE(A1)", Number(12.0), Number(21.0)),
        ("T(A1)", t("12"), t("21")),
        ("VALUE(A1)", Number(12.0), Number(21.0)),
        ("VALUETOTEXT(A1,1)", t("\"12\""), t("\"21\"")),
        (r#"CONCAT(A1,"!")"#, t("12!"), t("21!")),
        (r#"CONCATENATE("a",A1)"#, t("a12"), t("a21")),
        (r#"TEXTAFTER("x/"&A1,"/")"#, t("12"), t("21")),
        (r#"TEXTBEFORE(A1&"/x","/")"#, t("12"), t("21")),
        (r#"TEXTJOIN("-",TRUE,A1,A1)"#, t("12-12"), t("21-21")),
        (r#"_xlfn.TEXTSPLIT(A1&","&A1,",")"#, t("12"), t("21")),
        (r#"REPLACE(A1,1,1,"x")"#, t("x2"), t("x1")),
        (r#"REPLACEB("中"&A1,1,2,"x")"#, t("x12"), t("x21")),
        ("REPT(A1,2)", t("1212"), t("2121")),
        (r#"SUBSTITUTE(A1,"1","!")"#, t("!2"), t("2!")),
        (r#"TEXT(A1,"000")"#, t("012"), t("021")),
    ];
    let mut clean = Workbook::new();
    clean.set_cell_value(0, a1("A1"), t("12")).unwrap();
    let address = |i: usize| a1(&format!("B{}", i + 1));
    for (i, (formula, _, _)) in cases.iter().enumerate() {
        clean.set_formula(0, address(i), formula).unwrap();
    }
    let verify = |book: &Workbook, edited: bool| {
        for (i, (formula, before, after)) in cases.iter().enumerate() {
            let cell = book.cell(0, address(i)).unwrap();
            assert_eq!(cell.formula.as_deref(), Some(*formula));
            assert_eq!(
                cell.cached.as_ref(),
                Some(if edited { after } else { before }),
                "{formula}"
            );
        }
        assert_eq!(
            book.spill_range(0, a1("B14")).unwrap().to_a1_ref(),
            "B14:C14"
        );
        assert_eq!(
            book.effective_value(0, a1("C14")),
            Some(&t(if edited { "21" } else { "12" }))
        );
    };
    assert_eq!(clean.recalculate().unwrap().recalculated, 19);
    verify(&clean, false);
    let bytes = clean.to_bytes().unwrap();
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        let mut parts = xml.split("</f><v>");
        let mut result = parts.next().unwrap().to_owned();
        for part in parts {
            result.push_str("</f><v>999999</v>");
            result.push_str(part.split_once("</v>").unwrap().1);
        }
        result
    });
    let mut reopened = Workbook::from_bytes(&poisoned).unwrap();
    for (i, (_, before, _)) in cases.iter().enumerate() {
        let poison = if matches!(before, Number(_)) {
            Number(999999.0)
        } else {
            t("999999")
        };
        assert_eq!(reopened.cell(0, address(i)).unwrap().cached, Some(poison));
        assert_eq!(&reopened.evaluate_cell(0, address(i)).unwrap(), before);
    }
    assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 19);
    verify(&reopened, false);
    reopened.set_cell_value(0, a1("A1"), t("21")).unwrap();
    assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 19);
    verify(&reopened, true);
    assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 0);
    reopened.recalculate().unwrap();
    verify(&reopened, true);
    let mut saved = Workbook::from_bytes(&reopened.to_bytes().unwrap()).unwrap();
    for (i, (_, _, after)) in cases.iter().enumerate() {
        assert_eq!(
            saved.cell(0, address(i)).unwrap().cached.as_ref(),
            Some(after)
        );
    }
    saved.recalculate().unwrap();
    verify(&saved, true);
}

#[test]
fn value_types_errors_and_strict_quoting() {
    check(&[
        (r#"ARRAYTOTEXT({1,"a";TRUE,#N/A})"#, t("1, a, TRUE, #N/A")),
        (
            r#"ARRAYTOTEXT({1,"a""b";TRUE,#N/A},1)"#,
            t(r#"{1,"a""b";TRUE,#N/A}"#),
        ),
        ("ARRAYTOTEXT({},1)", err("#CALC!")),
        ("ARRAYTOTEXT(1,2)", bad()),
        ("ARRAYTOTEXT(1,#REF!)", err("#REF!")),
        ("ARRAYTOTEXT(A:A)", bad()),
        ("VALUETOTEXT(#DIV/0!,1)", t("#DIV/0!")),
        ("VALUETOTEXT(FALSE)", t("FALSE")),
        ("VALUETOTEXT(123,1)", t("123")),
        (r#"VALUETOTEXT("",1)"#, t("\"\"")),
        (r#"VALUETOTEXT("""",1)"#, t("\"\"\"\"")),
        ("VALUETOTEXT(1,-1)", bad()),
        ("VALUETOTEXT(1,#REF!)", err("#REF!")),
        ("T(TRUE)", t("")),
        ("T(1)", t("")),
        ("T(A1)", t("")),
        ("T(#N/A)", err("#N/A")),
        ("T()", bad()),
        (r#"CONCAT({1,"",FALSE},"!",A1)"#, t("1FALSE!")),
        ("CONCAT()", bad()),
        ("CONCAT({1,#DIV/0!})", err("#DIV/0!")),
        ("CONCATENATE(A1:A2)", bad()),
        ("CONCATENATE(TRUE,#REF!)", err("#REF!")),
        (r#"CONCATENATE("",,FALSE,2)"#, t("FALSE2")),
        (r#"TEXTJOIN({",",";"},FALSE,"a","","b","c")"#, t("a,;b,c")),
        (r#"TEXTJOIN(".",TRUE,{"","a";1,TRUE})"#, t("a.1.TRUE")),
        (r#"TEXTJOIN(".",TRUE,A:A)"#, t("")),
        (r#"TEXTJOIN(".",FALSE,A1:A3)"#, t("..")),
        (r#"TEXTJOIN(".",FALSE,A:A)"#, bad()),
        (r#"TEXTJOIN(".",TRUE,"a",#N/A)"#, err("#N/A")),
        (r#"TEXTJOIN(#REF!,TRUE,1)"#, err("#REF!")),
        (r#"TEXTJOIN({},TRUE,1)"#, bad()),
    ]);
}

#[test]
fn exact_utf16_limits_and_preallocation_guards() {
    let full = format!("{}x", "😀".repeat(16383));
    assert_eq!(full.encode_utf16().count(), MAX_TEXT_UNITS);
    check(&[
        (r#"REPT("a",32767)"#, t(&"a".repeat(MAX_TEXT_UNITS))),
        (r#"REPT("😀",16384)"#, bad()),
        (r#"CONCAT(REPT("😀",16383),"x")"#, t(&full)),
        (r#"CONCAT(REPT("😀",16383),"xx")"#, bad()),
        (r#"CONCATENATE(REPT("😀",16383),"x")"#, t(&full)),
        (r#"TEXTJOIN("x",FALSE,REPT("😀",16383),"")"#, t(&full)),
        (r#"TEXTJOIN("😀",FALSE,REPT("😀",16383),"")"#, bad()),
        (r#"REPT("a",1E300)"#, bad()),
        (r#"REPT("",1E300)"#, t("")),
        (r#"REPT("xx",0)"#, t("")),
        (r#"REPT("x",2.8)"#, t("xx")),
        (r#"REPT("x",-1)"#, bad()),
        (r#"REPT("x",#REF!)"#, err("#REF!")),
        (r#"REPLACE(REPT("x",32767),1,0,"!")"#, bad()),
        (r#"REPLACEB(REPT("中",32767),1,0,"!")"#, bad()),
        (r#"SUBSTITUTE(REPT("a",32767),"a",REPT("x",32767))"#, bad()),
        (r#"VALUETOTEXT(REPT("x",32766),1)"#, bad()),
        (r#"ARRAYTOTEXT(REPT("x",32764),1)"#, bad()),
        (r#"TEXT(REPT("x",32767),"@@")"#, bad()),
        (r#"TEXTSPLIT(REPT(",",300)&REPT(";",300),",",";")"#, bad()),
        (
            r#"TEXTSPLIT(REPT(",",40)&";a",",",";",,,REPT("x",32767))"#,
            bad(),
        ),
    ]);
}

#[test]
fn extract_instance_direction_multi_delimiter_and_fallback() {
    check(&[
        (r#"TEXTAFTER("","-")"#, err("#N/A")),
        (r#"TEXTBEFORE("","-")"#, err("#N/A")),
        (r#"TEXTAFTER("","-",,,,"missing")"#, t("missing")),
        (r#"TEXTBEFORE("","-",-1,,,42)"#, Number(42.0)),
        (r#"TEXTBEFORE("","-",,,,#REF!)"#, err("#REF!")),
        (r#"TEXTAFTER("","-",,,1,#REF!)"#, t("")),
        (r#"TEXTBEFORE("","-",-1,,1)"#, t("")),
        (r#"TEXTAFTER("","")"#, t("")),
        (r#"TEXTBEFORE("","",-1)"#, t("")),
        (r#"TEXTAFTER("","-",2,,,42)"#, bad()),
        (r#"TEXTBEFORE("","",-2)"#, bad()),
        (r#"TEXTAFTER("x::y::z","::",2)"#, t("z")),
        (r#"TEXTBEFORE("x::y::z","::",-2)"#, t("x")),
        (r#"TEXTAFTER("a/b.c",{"/","."},-1)"#, t("c")),
        (r#"TEXTBEFORE("前ä后","Ä",,1)"#, t("前")),
        (r#"TEXTAFTER("aÄß","ä",,1)"#, t("ß")),
        (r#"TEXTAFTER("a::",":",2)"#, t("")),
        (r#"TEXTBEFORE("a::",":",2)"#, t("a:")),
        (r#"TEXTBEFORE("abc","")"#, t("")),
        (r#"TEXTAFTER("abc","")"#, t("abc")),
        (r#"TEXTBEFORE("abc","",-1)"#, t("abc")),
        (r#"TEXTAFTER("abc","",-1)"#, t("")),
        (r#"TEXTBEFORE("abc","x",,,1)"#, t("abc")),
        (r#"TEXTAFTER("abc","x",-1,,1)"#, t("abc")),
        (r#"TEXTAFTER("abc","x",,,1)"#, t("")),
        (r#"TEXTBEFORE("abc","x",,,,42)"#, Number(42.0)),
        (r#"TEXTAFTER("abc","x",,,,"none")"#, t("none")),
        (r#"TEXTAFTER("abc","a",,,,#REF!)"#, t("bc")),
        (r#"TEXTBEFORE("abc","x",,,,#REF!)"#, err("#REF!")),
        (r#"TEXTAFTER("abc","x")"#, err("#N/A")),
        (r#"TEXTBEFORE("a","a",2)"#, bad()),
        (r#"TEXTAFTER("a","a",0)"#, bad()),
        (r#"TEXTAFTER("a","a",1,2)"#, bad()),
        (r#"TEXTBEFORE("a","a",1,0,3)"#, bad()),
        (r#"TEXTAFTER("a",#REF!)"#, err("#REF!")),
        (r#"TEXTBEFORE(#DIV/0!,"")"#, err("#DIV/0!")),
    ]);
}

#[test]
fn spill_shape_padding_and_shrinking() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), t("aXxβ;z,")).unwrap();
    for (addr, formula) in [
        ("B1", r#"TEXTSPLIT(A1,{"x",","},";",FALSE,1)"#),
        ("B4", r#"TEXTSPLIT(A1,{"x",","},";",TRUE,1,99)"#),
        ("B7", r#"TEXTSPLIT("a||b||||c",,"||",TRUE)"#),
        ("B10", r#"TEXTSPLIT("a,b;;c",",",";",,,#REF!)"#),
        ("B14", r#"TEXTSPLIT("a;b.c:d",{";",":"},{".","|"})"#),
        ("F1", r#"TEXTJOIN("+",FALSE,B4#)"#),
        ("F3", r#"VALUETOTEXT({1,"A"},1)"#),
        ("F4", r#"T({"b",FALSE})"#),
        ("F5", r#"ARRAYTOTEXT(A1:A2,1)"#),
    ] {
        book.set_formula(0, a1(addr), formula).unwrap();
    }
    book.recalculate().unwrap();
    for (cell, want) in [
        ("B1", t("a")),
        ("C1", t("")),
        ("D1", t("β")),
        ("B2", t("z")),
        ("C2", t("")),
        ("D2", err("#N/A")),
        ("B4", t("a")),
        ("C4", t("β")),
        ("B5", t("z")),
        ("C5", Number(99.0)),
        ("B7", t("a")),
        ("B8", t("b")),
        ("B9", t("c")),
        ("B11", t("")),
        ("C11", err("#REF!")),
        ("B12", t("c")),
        ("B14", t("a")),
        ("C14", t("b")),
        ("B15", t("c")),
        ("C15", t("d")),
        ("F1", t("a+β+z+99")),
        ("F3", t("1")),
        ("G3", t("\"A\"")),
        ("F4", t("b")),
        ("G4", t("")),
        ("F5", t(r#"{"aXxβ;z,";}"#)),
    ] {
        assert_eq!(book.effective_value(0, a1(cell)), Some(&want), "{cell}");
    }
    assert_eq!(book.spill_range(0, a1("B1")).unwrap().to_a1_ref(), "B1:D2");
    book.set_cell_value(0, a1("A1"), t("a,x,c")).unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(book.effective_value(0, a1("F1")), Some(&t("a+c")));
    assert_eq!(book.effective_value(0, a1("C5")), None);
    assert_eq!(book.effective_value(0, a1("D2")), None);
    check(&[
        (r#"TEXTSPLIT("","-")"#, t("")),
        (r#"TEXTSPLIT("hello",",")"#, t("hello")),
        (r#"TEXTSPLIT(",,",",",,TRUE)"#, err("#CALC!")),
        (r#"TEXTSPLIT("x",,)"#, bad()),
        (r#"TEXTSPLIT("x","")"#, bad()),
        (r#"TEXTSPLIT("x",{"a",""})"#, bad()),
        (r#"TEXTSPLIT("x","a",,,3)"#, bad()),
        (r#"TEXTSPLIT("x","a",,,,{1,2})"#, bad()),
        (r#"TEXTSPLIT("x","a",#REF!)"#, err("#REF!")),
        (r#"TEXTSPLIT(#N/A,",")"#, err("#N/A")),
    ]);
}

#[test]
fn replacement_and_dbcs_cut_positions() {
    check(&[
        (r#"REPLACE("😀中文",2,1,"A")"#, t("😀A文")),
        (r#"REPLACE("abc",2,0,"x")"#, t("axbc")),
        (r#"REPLACE("abc",1E300,1E300,"!")"#, t("abc!")),
        (r#"REPLACE("abc",2,1E300,"")"#, t("a")),
        (r#"REPLACE("",1,1,"x")"#, t("x")),
        (r#"REPLACE("a",0,1,"x")"#, bad()),
        (r#"REPLACE("a",1,#DIV/0!,"x")"#, err("#DIV/0!")),
        (r#"REPLACEB("A中B",2,1,"x")"#, t("Ax B")),
        (r#"REPLACEB("A中B",3,1,"x")"#, t("A xB")),
        (r#"REPLACEB("A中B",3,0,"x")"#, t("A x B")),
        (r#"REPLACEB("ｶ中文",2,2,"")"#, t("ｶ文")),
        (r#"REPLACEB("a",1,-1,"x")"#, bad()),
        (r#"REPLACEB("a",1,1,#REF!)"#, err("#REF!")),
        (r#"SUBSTITUTE("aaaaa","aa","X")"#, t("XXa")),
        (r#"SUBSTITUTE("Ababa","a","!",2)"#, t("Abab!")),
        (r#"SUBSTITUTE("abc","x","y",2)"#, t("abc")),
        (r#"SUBSTITUTE("abc","","y")"#, t("abc")),
        (r#"SUBSTITUTE("a","a","y",0)"#, bad()),
        (r#"SUBSTITUTE("a",#N/A,"y")"#, err("#N/A")),
    ]);
}

#[test]
fn locale_independent_numbers_currency_and_thai_words() {
    check(&[
        (r#"NUMBERVALUE(" 2.500,27 ",",",".")"#, Number(2500.27)),
        (r#"NUMBERVALUE("1 2 3.4 5")"#, Number(123.45)),
        (r#"NUMBERVALUE("1'234,5",",x","'x")"#, Number(1234.5)),
        (r#"NUMBERVALUE("1,234.50")"#, Number(1234.5)),
        (r#"NUMBERVALUE("1,234.56")"#, Number(1234.56)),
        (r#"NUMBERVALUE("1,234.56",".")"#, bad()),
        (r#"NUMBERVALUE("12,34",",")"#, Number(12.34)),
        (r#"NUMBERVALUE("12,34",",",)"#, Number(12.34)),
        (r#"NUMBERVALUE("1 23"," ",",")"#, Number(1.23)),
        (r#"NUMBERVALUE("1 2 3"," ",",")"#, bad()),
        (r#"NUMBERVALUE("1 234.56",," ")"#, Number(1234.56)),
        (r#"NUMBERVALUE("1.2 3","."," ")"#, bad()),
        (r#"NUMBERVALUE("50%%")"#, Number(0.005)),
        (r#"NUMBERVALUE("")"#, Number(0.0)),
        (r#"NUMBERVALUE("1.2,3")"#, bad()),
        (r#"NUMBERVALUE("1.2.3")"#, bad()),
        (r#"NUMBERVALUE("1%2")"#, bad()),
        (r#"NUMBERVALUE("1",",",",")"#, bad()),
        (r#"NUMBERVALUE("1",""," ") "#, bad()),
        (r#"NUMBERVALUE("1",#REF!)"#, err("#REF!")),
        (r#"NUMBERVALUE("1E999")"#, bad()),
        (r#"VALUE("($1,234.56)")"#, Number(-1234.56)),
        (r#"VALUE("-$1,234.56")"#, Number(-1234.56)),
        (r#"VALUE("--1")"#, bad()),
        (r#"VALUE("1,,234")"#, bad()),
        (r#"VALUE("12,5")"#, bad()),
        (r#"VALUE(" -3.5E2 ")"#, Number(-350.0)),
        (r#"VALUE("50%")"#, Number(0.5)),
        (r#"VALUE("50%%")"#, bad()),
        (r#"VALUE("")"#, bad()),
        (r#"VALUE("2024-06-15")"#, Number(45458.0)),
        (r#"VALUE("2024-06-15-")"#, bad()),
        (r#"VALUE("2024-+6-15")"#, bad()),
        (r#"VALUE("2024-06-+5")"#, bad()),
        (r#"VALUE("+6:00")"#, bad()),
        (r#"VALUE("06:+0:00")"#, bad()),
        (r#"VALUE("06:00:+0")"#, bad()),
        (r#"VALUE("12:00")"#, Number(0.5)),
        (r#"VALUE("06:00:00")"#, Number(0.25)),
        (r#"VALUE("24:60:00")"#, bad()),
        ("VALUE(TRUE)", bad()),
        ("VALUE(3)", Number(3.0)),
        ("VALUE(#N/A)", err("#N/A")),
        ("DOLLAR(-1234.565)", t("($1,234.57)")),
        ("DOLLAR(1250,-2)", t("$1,300")),
        ("DOLLAR(0)", t("$0.00")),
        ("DOLLAR(1,1E100)", bad()),
        ("DOLLAR(1,#REF!)", err("#REF!")),
        ("FIXED(-1999.995)", t("-2,000.00")),
        ("FIXED(999.5,0)", t("1,000")),
        ("FIXED(1234.5,,TRUE)", t("1234.50")),
        ("FIXED(10,-3)", t("0")),
        ("FIXED(50,-2)", t("100")),
        ("FIXED(1,-309)", bad()),
        ("FIXED(1,2,#N/A)", err("#N/A")),
        ("BAHTTEXT(0)", t("ศูนย์บาทถ้วน")),
        ("BAHTTEXT(-1.01)", t("ลบหนึ่งบาทหนึ่งสตางค์")),
        ("BAHTTEXT(0.25)", t("ยี่สิบห้าสตางค์")),
        ("BAHTTEXT(1.995)", t("สองบาทถ้วน")),
        ("BAHTTEXT(1000001)", t("หนึ่งล้านเอ็ดบาทถ้วน")),
        (
            "BAHTTEXT(123456.78)",
            t("หนึ่งแสนสองหมื่นสามพันสี่ร้อยห้าสิบหกบาทเจ็ดสิบแปดสตางค์"),
        ),
        ("BAHTTEXT(1E12)", bad()),
        ("BAHTTEXT(999999999999.999)", bad()),
        ("BAHTTEXT(#REF!)", err("#REF!")),
    ]);
}

#[test]
fn format_sections_dates_literals_and_unsupported_patterns() {
    check(&[
        (r##"TEXT(1234.5,"$#,##0.00")"##, t("$1,234.50")),
        (r#"TEXT(1.005,"0.00")"#, t("1.01")),
        (r#"TEXT(0.12345,"0.00%")"#, t("12.35%")),
        (r#"TEXT(0.5,"0.##")"#, t("0.5")),
        (r#"TEXT(2,"0.##")"#, t("2")),
        (r#"TEXT(-2,"0.0")"#, t("-2.0")),
        (r#"TEXT(-2,"0;(0);""zero""")"#, t("(2)")),
        (r#"TEXT(0,"0;(0);""zero""")"#, t("zero")),
        (r#"TEXT(7,"""id;""000\!")"#, t("id;007!")),
        (r#"TEXT(50,"0\%")"#, t("50%")),
        (r#"TEXT("cat","0;0;0;""tag=""@")"#, t("tag=cat")),
        (r#"TEXT("cat","0;0;0;[Red]@")"#, bad()),
        (r#"TEXT("cat","0;0;0;[>=1]@")"#, bad()),
        (r#"TEXT("cat","0;0;0;""[Red]""Tag=@")"#, t("[Red]Tag=cat")),
        (r#"TEXT(1234,"0,")"#, t("1")),
        (r#"TEXT(1500,"0,")"#, t("2")),
        (r#"TEXT(1,"0.000,")"#, t("0.001")),
        (r#"TEXT(1,"0.00,,")"#, t("0.00")),
        (r##"TEXT(1234567000,"#,##0,,.00")"##, t("1,234.57")),
        (r#"TEXT(1234,"0\,")"#, t("1234,")),
        (r#"TEXT("cat","0")"#, t("cat")),
        (r#"TEXT(5,"@")"#, t("5")),
        (r#"TEXT(1.5,"General")"#, t("1.5")),
        (r#"TEXT(TRUE,"0")"#, t("TRUE")),
        (r#"TEXT(1,"")"#, t("")),
        (r#"TEXT(VALUE("2024-06-15"),"yyyy-mm-dd")"#, t("2024-06-15")),
        (
            r#"TEXT(45458.999999,"yyyy-mm-dd hh:mm:ss")"#,
            t("2024-06-16 00:00:00"),
        ),
        (r#"TEXT(2958465.999999,"yyyy-mm-dd hh:mm:ss")"#, bad()),
        (r#"TEXT(45458.999999,"dddd")"#, t("Sunday")),
        (r#"TEXT(45458.99999,"hh:mm:ss")"#, t("23:59:59")),
        (
            r#"TEXT(45458.5,"ddd, mmm d, yy hh:mm:ss AM/PM")"#,
            t("Sat, Jun 15, 24 12:00:00 PM"),
        ),
        (r#"TEXT(45458,"dddd, mmmm d")"#, t("Saturday, June 15")),
        (r#"TEXT(0.25,"h:mm AM/PM")"#, t("6:00 AM")),
        (r#"TEXT(0.75,"hh:mm:ss")"#, t("18:00:00")),
        (r#"TEXT(60,"mm/dd")"#, t("02/29")),
        (r#"TEXT("2024-06-15","dd ""of"" mmmm")"#, t("15 of June")),
        (r#"TEXT(#N/A,#REF!)"#, err("#N/A")),
        (r#"TEXT(1E300,REPT("@",255))"#, bad()),
        (r#"TEXT(-1,"yyyy")"#, bad()),
        (r#"TEXT(1,"yyyyy")"#, bad()),
        (r#"TEXT(1,"0.0.0")"#, bad()),
        (r#"TEXT(1,"0-0")"#, bad()),
        (r#"TEXT(1,"[Red]0")"#, bad()),
        (r#"TEXT(1,"???")"#, bad()),
        (r#"TEXT(1,"""oops")"#, bad()),
        (r#"TEXT(1,"0\")"#, bad()),
        (r#"TEXT(1,REPT("0",256))"#, bad()),
        (r#"TEXT(#REF!,"0")"#, err("#REF!")),
        (r#"TEXT(1,#N/A)"#, err("#N/A")),
    ]);
}

#[test]
fn large_arrays_stay_bounded_and_oversized_work_is_atomic() {
    check(&[
        (
            r#"TEXTJOIN("",TRUE,TEXTSPLIT(REPT("a,",16383)&"a",","))"#,
            t(&"a".repeat(16384)),
        ),
        (
            r#"ARRAYTOTEXT(VALUETOTEXT({REPT("a",32766),"ok"},1))"#,
            t("#VALUE!, \"ok\""),
        ),
    ]);
    let mut nested = r#"TEXTSPLIT(REPT(",",4095),",")"#.to_owned();
    for _ in 0..10 {
        nested = format!("VALUETOTEXT({nested},1)");
    }
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), "1+2").unwrap();
    book.set_formula(0, a1("B1"), &nested).unwrap();
    assert!(matches!(
        book.recalculate(),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    assert_eq!(book.cell(0, a1("A1")).unwrap().cached, None);
    assert_eq!(book.cell(0, a1("B1")).unwrap().cached, None);
}
