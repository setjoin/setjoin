//! Synthetic, in-memory X28 coverage. No external provider is configured.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text, xlsx_entries};

const SHEET: &str = "xl/worksheets/sheet1.xml";
const EXTERNAL: [(&str, &str, &str); 6] = [
    ("B1", r#"CALL("missing","entry","J",A1)"#, "#VALUE!"),
    ("C1", r#"REGISTER.ID("missing",A1,"J")"#, "#VALUE!"),
    ("D1", r#"RTD("missing",,A1)"#, "#N/A"),
    (
        "E1",
        r#"_xlfn.WEBSERVICE("https://offline.invalid/"&A1)"#,
        "#VALUE!",
    ),
    (
        "F1",
        r#"_xlfn.IMAGE("https://offline.invalid/x.png",A1,3,20,40)"#,
        "#BLOCKED!",
    ),
    (
        "G1",
        "_xlfn.STOCKHISTORY(A1,43000,43001,0,1,0,1)",
        "#BLOCKED!",
    ),
];

fn text(s: &str) -> CellValue {
    CellValue::Text(s.to_owned())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.to_owned())
}

fn evaluate(input: CellValue, formula: &str) -> CellValue {
    let mut workbook = Workbook::new();
    workbook.set_cell_value(0, a1("A1"), input).unwrap();
    workbook.set_formula(0, a1("B1"), formula).unwrap();
    workbook.evaluate_cell(0, a1("B1")).unwrap()
}

fn query(xml: &str, path: &str) -> CellValue {
    evaluate(
        text(xml),
        &format!(r#"FILTERXML(A1,"{}")"#, path.replace('"', "\"\"")),
    )
}

#[test]
fn encodeurl_uses_utf8_unreserved_bytes_and_bounded_cell_text() {
    for (input, expected) in [
        (text(""), ""),
        (text("AazZ90-_.~"), "AazZ90-_.~"),
        (
            text(":/?#[]@!$&'()*+,;=% "),
            "%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D%25%20",
        ),
        (text("é中🦀"), "%C3%A9%E4%B8%AD%F0%9F%A6%80"),
        (CellValue::Number(-42.5), "-42.5"),
        (CellValue::Boolean(true), "TRUE"),
        (CellValue::Empty, ""),
    ] {
        assert_eq!(evaluate(input, "_xlfn.EncodeUrl(A1)"), text(expected));
    }
    let exact = "x".repeat(32767);
    assert_eq!(evaluate(text(&exact), "ENCODEURL(A1)"), text(&exact));
    assert_eq!(
        evaluate(text(&" ".repeat(10923)), "ENCODEURL(A1)"),
        error("#VALUE!")
    );
    assert_eq!(
        evaluate(text(&"中".repeat(32767)), "ENCODEURL(A1)"),
        error("#VALUE!")
    );
}

#[test]
fn xml_location_paths_return_text_and_respect_sibling_positions() {
    let xml = r#"<root><g><v id="a">A&amp;B</v><v id="b/c]">01</v></g><g><v>z</v></g></root>"#;
    for (path, expected) in [
        ("/root/g[1]/v[2]", "01"),
        ("./root/g[1]/v[1]/text()", "A&B"),
        ("root/g[1]/v[2]/@id", "b/c]"),
        ("//v[@id='b/c]']", "01"),
        (r#"/root//v[@id = "a"][1]/@id"#, "a"),
        ("/root/*[2]", "z"),
        ("//v[2]", "01"),
        (".//v[@id='a']", "A&B"),
    ] {
        assert_eq!(query(xml, path), text(expected), "{path}");
    }
    for path in ["g[1]/v[2]", "./g[1]/v[1]"] {
        assert_eq!(query(xml, path), error("#VALUE!"), "{path}");
    }
    let mixed = "<r>abc<i>de</i>fg<![CDATA[<h>]]></r>";
    assert_eq!(query(mixed, "/r"), text("abcdefg<h>"));
    assert_eq!(query(mixed, "/r/text()[1]"), text("abc"));
    assert_eq!(query("<r/>", "/r"), text(""));
}

#[test]
fn relative_xpath_starts_at_the_document_node() {
    let nested = "<r><r>inner</r>outer</r>";
    for path in ["r", "./r"] {
        assert_eq!(query(nested, path), text("innerouter"), "{path}");
    }
    assert_eq!(query("<r>ok</r>", ".//r"), text("ok"));

    let xml = "<root><g><v>01</v></g></root>";
    for path in ["root/g/v", "./root/g/v"] {
        assert_eq!(query(xml, path), text("01"), "{path}");
    }
    for path in ["g/v", "./g/v"] {
        assert_eq!(query(xml, path), error("#VALUE!"), "{path}");
    }
    for path in ["@id", "./@id"] {
        assert_eq!(query("<r id='1'/>", path), error("#VALUE!"), "{path}");
    }
}

#[test]
fn malformed_or_unsupported_xml_and_xpath_fail_closed() {
    for xml in [
        "",
        "<r>",
        "<r/><s/>",
        "<r>&unknown;</r>",
        "<r xmlns='urn:example'>x</r>",
        "<!DOCTYPE r><r>plain</r>",
        "<!DOCTYPE r SYSTEM 'https://offline.invalid/never'><r/>",
        "<!ENTITY x 'no'><r>&x;</r>",
        "<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///never'>]><r>&x;</r>",
        "<!DOCTYPE r [<!ENTITY x 'abc'><!ENTITY y '&x;&x;'>]><r>&y;</r>",
    ] {
        assert_eq!(query(xml, "/r"), error("#VALUE!"), "{xml}");
    }
    for path in [
        "",
        "/",
        "//",
        "///r",
        "/r/",
        "/r/missing",
        "/r/../r",
        "/r/@missing",
        "//x[0]",
        "//x[-1]",
        "//x[999999999999999999999999]",
        "//x[last()]",
        "//x[@a!='1']",
        "//x[@a=1]",
        "//x[@a='1']",
        "//x[@a='2' or @a='1']",
        "//x/text()/x",
        "//x/@a/junk",
        "//x|//x",
        "count(//x)",
        "descendant::x",
        "//p:x",
    ] {
        assert_eq!(
            query("<r><x a='2'>x</x></r>", path),
            error("#VALUE!"),
            "{path}"
        );
    }
    assert_eq!(
        query(&format!("<r>{}</r>", "中".repeat(12000)), "/r"),
        error("#VALUE!")
    );
    assert_eq!(
        query(&format!("<r>{}</r>", "<x/>".repeat(4096)), "/r"),
        error("#VALUE!")
    );
    assert_eq!(
        query("<r/>", &format!("/r{}", " ".repeat(1024))),
        error("#VALUE!")
    );
    let wide = format!(
        "{}{}{}",
        "<r>".repeat(32),
        "<r/>".repeat(3000),
        "</r>".repeat(32)
    );
    assert_eq!(query(&wide, "//r"), error("#VALUE!"));
    let nested = format!("{}v{}", "<r a='/> '>".repeat(33), "</r>".repeat(33));
    assert_eq!(query(&nested, &"/r".repeat(32)), text("v"));
    assert_eq!(query(&nested, &"/r".repeat(33)), error("#VALUE!"));
    assert_eq!(
        query("<r><!--</r>--><?pi <r>?><![CDATA[<r>]]></r>", "/r"),
        text("<r>")
    );
    let large = format!("<r><r>{}</r></r>", "x".repeat(16500));
    assert_eq!(query(&large, "//r"), error("#VALUE!"));
}

#[test]
fn scalar_errors_shapes_and_disabled_calls() {
    for (_, formula, _) in EXTERNAL {
        assert_eq!(
            evaluate(error("#DIV/0!"), formula),
            error("#DIV/0!"),
            "{formula}"
        );
    }
    for formula in [
        "ENCODEURL(A1)",
        "FILTERXML(A1,\"//x\")",
        "FILTERXML(\"<r/>\",A1)",
    ] {
        assert_eq!(evaluate(error("#REF!"), formula), error("#REF!"));
    }
    for formula in [
        "ENCODEURL()",
        "ENCODEURL(1,2)",
        "ENCODEURL(A1:A2)",
        "FILTERXML(1)",
        "CALL()",
        "REGISTER.ID()",
        "RTD(1)",
        "RTD(1,2,A1:A2)",
        "WEBSERVICE()",
        "IMAGE()",
        "IMAGE(1)",
        "IMAGE(A1:A2)",
        "IMAGE(A1,,4)",
        "IMAGE(A1,,3)",
        "IMAGE(A1,,0,1)",
        "IMAGE(A1,,3,0)",
        "IMAGE(A1,,3,1,1,1)",
        "STOCKHISTORY(A1)",
        "STOCKHISTORY(A1:A2,1)",
        "STOCKHISTORY(A1,1,,3)",
        "STOCKHISTORY(A1,1,,,3)",
        "STOCKHISTORY(A1,1,,,,6)",
        "STOCKHISTORY(A1,1,,,,0,1,2,3,4,5,0)",
    ] {
        assert_eq!(
            evaluate(text("https://offline.invalid/x"), formula),
            error("#VALUE!"),
            "{formula}"
        );
    }
    assert_eq!(
        evaluate(text("https://offline.invalid/x"), "IMAGE(A1)"),
        error("#BLOCKED!")
    );
    assert_eq!(
        evaluate(text("ABC"), "STOCKHISTORY(A1,43000)"),
        error("#BLOCKED!")
    );
    assert_eq!(evaluate(text("ABC"), "WEBSERVICE(A1)"), error("#VALUE!"));
    assert_eq!(
        evaluate(text("ABC"), "IFNA(RTD(A1,,1),42)"),
        CellValue::Number(42.0)
    );
}

fn cache(workbook: &Workbook, addr: &str) -> CellValue {
    workbook.cell(0, a1(addr)).unwrap().cached.clone().unwrap()
}

fn check_external(workbook: &Workbook) {
    for (addr, formula, expected) in EXTERNAL {
        assert_eq!(cache(workbook, addr), error(expected), "{formula}");
        assert_eq!(
            workbook.cell(0, a1(addr)).unwrap().formula.as_deref(),
            Some(formula)
        );
    }
}

// Forge the requested cells directly. A blocked result can have no <v> at
// all in a standard XLSX export, while neighboring formulas still have one.
fn forge_caches(xml: &str, values: &[(&str, &str, &str)]) -> String {
    let doc = roxmltree::Document::parse(xml).expect("worksheet XML");
    let mut output = xml.to_owned();
    let mut count = 0;
    for cell in doc.descendants().rev().filter(|n| n.has_tag_name("c")) {
        let addr = cell.attribute("r").expect("cell address");
        let Some((_, kind, value)) = values.iter().find(|(target, _, _)| *target == addr) else {
            continue;
        };
        let formula = cell
            .children()
            .find(|n| n.has_tag_name("f"))
            .expect("formula");
        let raw = &xml[formula.range()];
        output.replace_range(
            cell.range(),
            &format!(r#"<c r="{addr}" t="{kind}">{raw}<v>{value}</v></c>"#),
        );
        count += 1;
    }
    assert_eq!(count, values.len());
    output
}

fn reopen_external(bytes: &[u8]) -> Workbook {
    let parts = xlsx_entries(bytes);
    let xml = std::str::from_utf8(&parts[SHEET]).unwrap();
    // Four classic errors have a native cache. IMAGE and STOCKHISTORY need
    // recalculation because the export does not carry rich-error metadata.
    assert_eq!(xml.matches(r#"t="e""#).count(), 4);
    assert!(!xml.contains("#BLOCKED!"));
    let metadata = std::str::from_utf8(&parts["xl/workbook.xml"]).unwrap();
    assert!(metadata.contains(r#"fullCalcOnLoad="1""#));
    let book = Workbook::from_bytes(bytes).unwrap();
    for (addr, formula, literal) in EXTERNAL {
        let cell = book.cell(0, a1(addr)).expect("external call");
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_eq!(
            cell.cached,
            (literal != "#BLOCKED!").then(|| error(literal)),
            "{formula}"
        );
    }
    book
}

#[test]
fn clean_and_poisoned_caches_are_replaced_across_calculation_and_save() {
    let mut clean = Workbook::new();
    clean.set_cell_value(0, a1("A1"), text("ABC")).unwrap();
    for (addr, formula, _) in EXTERNAL {
        clean.set_formula(0, a1(addr), formula).unwrap();
    }
    clean.set_formula(0, a1("H1"), "ENCODEURL(A1)").unwrap();
    clean
        .set_formula(0, a1("I1"), r#"_xlfn.FILTERXML("<r>"&A1&"</r>","/r")"#)
        .unwrap();
    clean
        .set_formula(0, a1("J1"), r#"IFERROR(F1,"offline")"#)
        .unwrap();
    clean.set_formula(0, a1("K1"), "1+1").unwrap();
    clean.recalculate().unwrap();
    check_external(&clean);
    let bytes = clean.to_bytes().unwrap();
    let mut pristine = reopen_external(&bytes);
    pristine.recalculate_incremental().unwrap();
    check_external(&pristine);
    let poisoned = replace_part_text(&bytes, SHEET, |xml| {
        let values =
            ["B1", "C1", "D1", "E1", "F1", "G1", "H1", "I1"].map(|addr| (addr, "str", "forged"));
        let xml = forge_caches(xml, &values);
        assert_eq!(xml.matches("<v>forged</v>").count(), 8);
        xml
    });

    let imported = Workbook::from_bytes(&poisoned).unwrap();
    check_external(&imported);
    assert_eq!(cache(&imported, "H1"), text("forged"));
    assert_eq!(cache(&imported, "I1"), text("forged"));
    let mut resaved = reopen_external(&imported.to_bytes().unwrap());
    resaved.recalculate_incremental().unwrap();
    check_external(&resaved);
    assert_eq!(cache(&resaved, "H1"), text("ABC"));
    assert_eq!(cache(&resaved, "I1"), text("ABC"));
    for (addr, _, expected) in EXTERNAL {
        assert_eq!(
            imported.evaluate_cell(0, a1(addr)).unwrap(),
            error(expected)
        );
    }
    for full in [false, true] {
        let mut workbook = Workbook::from_bytes(&poisoned).unwrap();
        let report = if full {
            workbook.recalculate()
        } else {
            workbook.recalculate_incremental()
        }
        .unwrap();
        assert_eq!(report.recalculated, 10);
        check_external(&workbook);
        assert_eq!(cache(&workbook, "H1"), text("ABC"));
        assert_eq!(cache(&workbook, "I1"), text("ABC"));
        assert_eq!(cache(&workbook, "J1"), text("offline"));

        workbook.set_cell_value(0, a1("A1"), text("XY Z")).unwrap();
        let report = workbook.recalculate_incremental().unwrap();
        assert_eq!(report.recalculated, 9);
        check_external(&workbook);
        assert_eq!(cache(&workbook, "H1"), text("XY%20Z"));
        assert_eq!(cache(&workbook, "I1"), text("XY Z"));
        let saved = workbook.to_bytes().unwrap();
        let parts = xlsx_entries(&saved);
        let xml = std::str::from_utf8(&parts[SHEET]).unwrap();
        assert!(!xml.contains("forged"));
        let mut reopened = reopen_external(&saved);
        reopened.recalculate().unwrap();
        check_external(&reopened);
        assert_eq!(cache(&reopened, "H1"), text("XY%20Z"));
        assert_eq!(cache(&reopened, "I1"), text("XY Z"));
    }
}

#[test]
fn clean_save_discards_numeric_and_boolean_successes_but_preserves_fallbacks() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), r#"(_xlfn.image("https://offline.invalid/a"))"#)
        .unwrap();
    book.set_formula(0, a1("B1"), r#"rtd("missing",,"topic")"#)
        .unwrap();
    book.set_formula(0, a1("C1"), r#"IFERROR(WEBSERVICE("disabled"),7)"#)
        .unwrap();
    book.recalculate().unwrap();
    let forged = replace_part_text(&book.to_bytes().unwrap(), SHEET, |xml| {
        let forged = forge_caches(xml, &[("A1", "n", "12345"), ("B1", "b", "1")]);
        assert!(forged.contains("<v>12345</v>"));
        assert!(forged.contains("<v>1</v>"));
        forged
    });
    let imported = Workbook::from_bytes(&forged).unwrap();
    assert_eq!(cache(&imported, "A1"), error("#BLOCKED!"));
    assert_eq!(cache(&imported, "B1"), error("#N/A"));
    assert_eq!(cache(&imported, "C1"), CellValue::Number(7.0));
    let bytes = imported.to_bytes().unwrap();
    let parts = xlsx_entries(&bytes);
    let saved = std::str::from_utf8(&parts[SHEET]).unwrap();
    assert!(!saved.contains("#BLOCKED!"));
    assert!(saved.contains("<v>#N/A</v>"));
    assert!(!saved.contains("<v>12345</v>"));
    assert!(!saved.contains("<v>1</v>"));
    assert!(saved.contains("<v>7</v>"));
    let mut reopened = Workbook::from_bytes(&bytes).unwrap();
    let image = reopened.cell(0, a1("A1")).expect("image call");
    assert_eq!(image.formula, imported.cell(0, a1("A1")).unwrap().formula);
    assert_eq!(image.cached, None);
    assert_eq!(cache(&reopened, "B1"), error("#N/A"));
    assert_eq!(cache(&reopened, "C1"), CellValue::Number(7.0));
    assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 3);
    assert_eq!(cache(&reopened, "A1"), error("#BLOCKED!"));
    assert_eq!(cache(&reopened, "B1"), error("#N/A"));
    assert_eq!(cache(&reopened, "C1"), CellValue::Number(7.0));
}

#[test]
fn xml_spills_in_document_order_without_repeated_descendants_and_shrinks() {
    let mut workbook = Workbook::new();
    let input = "<r><g><v>a</v><g><v>b</v></g><v>c</v></g><g><v>d</v></g></r>";
    workbook.set_cell_value(0, a1("A1"), text(input)).unwrap();
    workbook
        .set_formula(0, a1("B1"), r#"FILTERXML(A1,"//g//v")"#)
        .unwrap();
    workbook
        .set_formula(0, a1("C1"), r#"FILTERXML(A1,"//v[1]")"#)
        .unwrap();
    workbook.set_formula(0, a1("D1"), "CONCAT(B1#)").unwrap();
    workbook.recalculate().unwrap();
    assert_eq!(cache(&workbook, "D1"), text("abcd"));
    let mut reopened = Workbook::from_bytes(&workbook.to_bytes().unwrap()).unwrap();
    reopened.recalculate_incremental().unwrap();
    for (addr, value) in [
        ("B1", "a"),
        ("B2", "b"),
        ("B3", "c"),
        ("B4", "d"),
        ("C1", "a"),
        ("C2", "b"),
        ("C3", "d"),
    ] {
        assert_eq!(reopened.effective_value(0, a1(addr)), Some(&text(value)));
    }
    reopened
        .set_cell_value(0, a1("A1"), text("<g><v>only</v></g>"))
        .unwrap();
    reopened.recalculate_incremental().unwrap();
    assert_eq!(cache(&reopened, "B1"), text("only"));
    assert!(reopened.spill_range(0, a1("B1")).is_none());
    assert!(reopened.spilled_value(0, a1("B2")).is_none());
    assert_eq!(cache(&reopened, "D1"), error("#REF!"));
}
