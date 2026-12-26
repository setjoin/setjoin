//! X29 offline validation and XLSX cache replacement.
mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text, xlsx_entries};

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.to_owned())
}

fn check(formula: &str, expected: CellValue) {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), formula).expect("formula");
    assert_eq!(
        book.evaluate_cell(0, a1("B1")).expect("evaluate"),
        expected,
        "{formula}"
    );
}

fn check_error(formula: &str, literal: &str, code: f64) {
    check(formula, error(literal));
    check(&format!("ERROR.TYPE({formula})"), CellValue::Number(code));
}

#[test]
fn well_formed_calls_report_unavailable() {
    for formula in [
        r#"CUBEMEMBER("c","[A]")"#,
        r#"CUBEMEMBER("c","[A]","a")"#,
        r#"CUBEMEMBERPROPERTY("c","[A]","Caption")"#,
        r#"CUBEKPIMEMBER("c","Sales",1)"#,
        r#"CUBEKPIMEMBER("c","Sales",6,"goal")"#,
        r#"CUBERANKEDMEMBER("c","[S]",1)"#,
        r#"CUBERANKEDMEMBER("c","[S]",2,"second")"#,
        r#"CUBESET("c","[S]")"#,
        r#"CUBESET("c","[S]",,0)"#,
        r#"CUBESET("c","[S]",,1,"[Measure]")"#,
        r#"CUBESET("c","[S]","set",6,"[Measure]")"#,
        r#"CUBESETCOUNT(CUBESET("c","[S]"))"#,
        r#"CUBEVALUE("c")"#,
        r#"CUBEVALUE("c","[A]","[B]","[C]")"#,
        r#"_xlfn.CubeValue("ThisWorkbookDataModel")"#,
    ] {
        check_error(formula, "#N/A", 7.0);
    }
    check("CUBEUNKNOWN()", error("#NAME?"));
}

#[test]
fn bad_arity_types_and_numeric_domains_are_value_errors() {
    for formula in [
        r#"CUBEMEMBER("c")"#,
        r#"CUBEMEMBER("c","m","caption","extra")"#,
        r#"CUBEMEMBERPROPERTY("c","m")"#,
        r#"CUBEMEMBERPROPERTY("c","m","p","extra")"#,
        r#"CUBEKPIMEMBER("c","k")"#,
        r#"CUBEKPIMEMBER("c","k",1,"caption","extra")"#,
        r#"CUBERANKEDMEMBER("c","s")"#,
        r#"CUBERANKEDMEMBER("c","s",1,"caption","extra")"#,
        r#"CUBESET("c")"#,
        r#"CUBESET("c","s","caption",1,"key","extra")"#,
        "CUBESETCOUNT()",
        "CUBESETCOUNT(1,2)",
        "CUBEVALUE()",
        "CUBEVALUE(1)",
        r#"CUBEVALUE("  ")"#,
        r#"CUBEVALUE("c","m",TRUE)"#,
        r#"CUBEMEMBER(,"m")"#,
        r#"CUBEMEMBER("c",)"#,
        r#"CUBEMEMBER("c","m",42)"#,
        r#"CUBEMEMBERPROPERTY("c","m",FALSE)"#,
        r#"CUBEKPIMEMBER("c","k",0)"#,
        r#"CUBEKPIMEMBER("c","k",7)"#,
        r#"CUBEKPIMEMBER("c","k",1.5)"#,
        r#"CUBERANKEDMEMBER("c","s",-1)"#,
        r#"CUBERANKEDMEMBER("c","s",0)"#,
        r#"CUBERANKEDMEMBER("c","s",1.5)"#,
        r#"CUBERANKEDMEMBER("c","s","1")"#,
        r#"CUBESET("c","s",,-1)"#,
        r#"CUBESET("c","s",,7)"#,
        r#"CUBESET("c","s",,1.5)"#,
        r#"CUBESET("c","s",,TRUE)"#,
        r#"CUBESET("c","s",,2)"#,
        r#"CUBESET("c","s",,2,3)"#,
        "CUBESETCOUNT(A1)",
        "CUBESETCOUNT(3)",
        r#"CUBESETCOUNT("caption")"#,
        "ERROR.TYPE()",
        "ERROR.TYPE(1,2)",
    ] {
        check_error(formula, "#VALUE!", 3.0);
    }
}

#[test]
fn argument_errors_precede_local_validation_and_unavailability() {
    for (formula, literal, code) in [
        (r#"CUBEMEMBER(#NULL!,"m")"#, "#NULL!", 1.0),
        (r#"CUBEMEMBERPROPERTY("c",1/0,#REF!)"#, "#DIV/0!", 2.0),
        (r#"CUBEKPIMEMBER("c","k",1,#VALUE!)"#, "#VALUE!", 3.0),
        (r#"CUBERANKEDMEMBER("c","s",#REF!)"#, "#REF!", 4.0),
        (r#"CUBESET("c","s",,7,#NUM!)"#, "#NUM!", 6.0),
        ("CUBESETCOUNT(#NAME?)", "#NAME?", 5.0),
        (r#"CUBEVALUE("c","m",#N/A)"#, "#N/A", 7.0),
    ] {
        check_error(formula, literal, code);
    }
    check("ERROR.TYPE(42)", error("#N/A"));
    check(r#"CUBEVALUE("c",{"m",#REF!})"#, error("#REF!"));
    check(r#"IFNA(CUBEVALUE("c"),42)"#, CellValue::Number(42.0));
}

#[test]
fn cycles_survive_error_handlers_until_the_reference_is_repaired() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), "IFERROR(CUBEVALUE(A1),42)")
        .expect("self reference");
    book.set_formula(0, a1("B1"), "ERROR.TYPE(CUBESETCOUNT(A1))")
        .expect("dependent");
    let report = book.recalculate().expect("cycle");
    assert_eq!(report.cycle_cells.len(), 2);
    assert_eq!(cached(&book, "A1"), error("#VALUE!"));
    assert_eq!(cached(&book, "B1"), error("#VALUE!"));

    book.set_formula(0, a1("A1"), r#"CUBESET("c","[S]")"#)
        .expect("break cycle");
    let report = book.recalculate_incremental().expect("recover");
    assert!(!report.has_cycles());
    assert_eq!(cached(&book, "A1"), error("#N/A"));
    assert_eq!(cached(&book, "B1"), CellValue::Number(7.0));
}

#[test]
fn member_ranges_propagate_errors_without_treating_blanks_as_members() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), r#"CUBESET("c",A1:A2)"#)
        .expect("set");
    book.set_cell_value(0, a1("A1"), CellValue::Text("[A]".into()))
        .expect("member");
    for (second, result) in [
        (CellValue::Empty, "#VALUE!"),
        (CellValue::Text("[B]".into()), "#N/A"),
        (error("#DIV/0!"), "#DIV/0!"),
    ] {
        book.set_cell_value(0, a1("A2"), second).expect("edit");
        book.recalculate_incremental().expect("recalculate");
        assert_eq!(cached(&book, "B1"), error(result));
    }
}

const FORMULAS: [(&str, &str); 7] = [
    ("B1", r#"CUBEMEMBER(A1,"[A]")"#),
    ("C1", r#"CUBEMEMBERPROPERTY(A1,"[A]","Caption")"#),
    ("D1", r#"CUBEKPIMEMBER(A1,"Sales",2)"#),
    ("E1", r#"CUBERANKEDMEMBER(A1,"[S]",1)"#),
    ("F1", r#"CUBESET(A1,"[S]")"#),
    ("G1", "CUBESETCOUNT(F1)"),
    ("H1", r#"CUBEVALUE(A1,"[A]")"#),
];

fn cached(book: &Workbook, addr: &str) -> CellValue {
    book.cell(0, a1(addr))
        .expect("cell")
        .cached
        .clone()
        .expect("cache")
}

fn assert_results(book: &Workbook, literal: &str, code: f64) {
    for (addr, formula) in FORMULAS {
        let cell = book.cell(0, a1(addr)).expect("formula cell");
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_eq!(cached(book, addr), error(literal), "{addr}");
    }
    assert_eq!(cached(book, "I1"), CellValue::Number(code));
    assert_eq!(cached(book, "J1"), CellValue::Number(42.0));
}

fn poisoned_workbook() -> Workbook {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), CellValue::Text("offline".into()))
        .expect("connection");
    for (addr, formula) in FORMULAS {
        book.set_formula(0, a1(addr), formula)
            .expect("cube formula");
    }
    book.set_formula(0, a1("I1"), "ERROR.TYPE(G1)")
        .expect("dependent");
    book.set_formula(0, a1("J1"), "40+2").expect("unrelated");
    let bytes = book.to_bytes().expect("serialize");
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        let mut xml = xml.to_owned();
        for (addr, formula) in FORMULAS {
            let (kind, poison) = match addr {
                "G1" | "H1" => ("n", "987654"),
                _ => ("str", "untrusted-caption"),
            };
            xml = xml.replace(
                &format!(r#"<c r="{addr}"><f>{formula}</f></c>"#),
                &format!(r#"<c r="{addr}" t="{kind}"><f>{formula}</f><v>{poison}</v></c>"#),
            );
        }
        xml
    });
    Workbook::from_bytes(&poisoned).expect("import")
}

#[test]
fn numeric_and_string_caches_are_replaced_on_recalc_and_save() {
    let mut imported = poisoned_workbook();
    for (addr, _) in FORMULAS {
        let expected = match addr {
            "G1" | "H1" => CellValue::Number(987654.0),
            _ => CellValue::Text("untrusted-caption".into()),
        };
        assert_eq!(cached(&imported, addr), expected);
        assert_eq!(
            imported.evaluate_cell(0, a1(addr)).expect("fresh"),
            error("#N/A")
        );
    }
    let mut full = imported.clone();
    assert_eq!(full.recalculate().expect("full").recalculated, 9);
    assert_results(&full, "#N/A", 7.0);
    assert_eq!(
        imported
            .recalculate_incremental()
            .expect("initial")
            .recalculated,
        9
    );
    assert_results(&imported, "#N/A", 7.0);

    imported
        .set_cell_value(0, a1("A1"), error("#REF!"))
        .expect("edit");
    let report = imported.recalculate_incremental().expect("incremental");
    assert_eq!((report.dirty, report.recalculated), (8, 8));
    assert_results(&imported, "#REF!", 4.0);
    imported
        .set_cell_value(0, a1("A1"), CellValue::Text("other".into()))
        .expect("edit");
    assert_eq!(
        imported
            .recalculate_incremental()
            .expect("recover")
            .recalculated,
        8
    );
    assert_results(&imported, "#N/A", 7.0);

    let saved = imported.to_bytes().expect("save");
    let parts = xlsx_entries(&saved);
    let xml = std::str::from_utf8(&parts["xl/worksheets/sheet1.xml"]).expect("worksheet XML");
    assert_eq!(xml.matches("<v>#N/A</v>").count(), 7);
    assert!(!xml.contains("987654") && !xml.contains("untrusted-caption"));
    let mut reopened = Workbook::from_bytes(&saved).expect("reopen");
    assert_results(&reopened, "#N/A", 7.0);
    reopened.recalculate().expect("recalculate after reopen");
    assert_results(&reopened, "#N/A", 7.0);
}
