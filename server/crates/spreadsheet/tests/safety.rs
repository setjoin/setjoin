//! Failure-boundary tests: corrupt or unsupported objects never overwrite the
//! original, and `save_new` never clobbers an existing destination.

mod support;

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use setjoin_spreadsheet::{CellAddr, CellFormat, CellValue, Error, ExcelDate, Limits, Workbook};
use support::{
    a1, add_part, fixture, flip_stored_byte, forge_uncompressed_size_zero, remove_part,
    replace_part, replace_part_text, xlsx_entries, zip_bytes,
};

fn handcrafted() -> Vec<u8> {
    fs::read(fixture("handcrafted_shared_strings.xlsx")).expect("fixture readable")
}

fn openpyxl() -> Vec<u8> {
    fs::read(fixture("openpyxl_workbook.xlsx")).expect("fixture readable")
}

fn write_input(dir: &tempfile::TempDir, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join("input.xlsx");
    fs::write(&path, bytes).expect("write input");
    path
}

fn assert_unsupported(bytes: &[u8], expected: &str) {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = write_input(&directory, bytes);
    let output = directory.path().join("output.xlsx");

    match Workbook::open(&input) {
        Ok(_) => panic!("expected Unsupported for {expected}, but the package opened"),
        Err(error) => assert!(
            error.is_unsupported(),
            "expected Unsupported for {expected}, got {error:?}"
        ),
    }
    assert_eq!(
        fs::read(&input).expect("input readable"),
        bytes,
        "{expected}: input changed"
    );
    assert!(!output.exists(), "{expected}: nothing may be written");
    match Workbook::from_bytes(bytes) {
        Ok(_) => panic!("expected Unsupported for {expected} from bytes too"),
        Err(error) => assert!(error.is_unsupported(), "{expected}: {error:?}"),
    }
}

fn assert_invalid(bytes: &[u8], expected: &str) {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = write_input(&directory, bytes);
    match Workbook::open(&input) {
        Ok(_) => panic!("expected Invalid for {expected}, but the package opened"),
        Err(error) => assert!(
            error.is_invalid(),
            "expected Invalid for {expected}, got {error:?}"
        ),
    }
    assert_eq!(
        fs::read(&input).expect("input readable"),
        bytes,
        "{expected}: input changed"
    );
    match Workbook::from_bytes(bytes) {
        Ok(_) => panic!("expected Invalid for {expected} from bytes too"),
        Err(error) => assert!(error.is_invalid(), "{expected}: {error:?}"),
    }
}

fn assert_limit(bytes: &[u8], limits: Limits, expected: &str) {
    match Workbook::from_bytes_with_limits(bytes, &limits) {
        Ok(_) => panic!("expected LimitExceeded for {expected}"),
        Err(Error::LimitExceeded(_)) => {}
        Err(other) => panic!("expected LimitExceeded for {expected}, got {other:?}"),
    }
}

#[test]
fn corrupt_packages_are_invalid_and_leave_the_original_untouched() {
    let base = handcrafted();

    // Truncated ZIP container.
    assert_invalid(&base[..base.len() / 2], "truncated zip");
    // Missing required parts.
    assert_invalid(
        &remove_part(&base, "xl/workbook.xml"),
        "missing workbook part",
    );
    assert_invalid(
        &remove_part(&base, "[Content_Types].xml"),
        "missing content types",
    );
    assert_invalid(&remove_part(&base, "_rels/.rels"), "missing root rels");
    assert_invalid(
        &remove_part(&base, "xl/_rels/workbook.xml.rels"),
        "missing workbook rels",
    );
    // Malformed XML.
    assert_invalid(
        &replace_part(&base, "xl/worksheets/sheet1.xml", b"<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>"),
        "truncated worksheet XML",
    );
    assert_invalid(
        &replace_part(&base, "xl/workbook.xml", b"<workbook"),
        "truncated workbook XML",
    );
    // Structurally invalid references and values.
    let bad_shared_index = replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace(
            "<c r=\"E2\" t=\"s\"><v>3</v></c>",
            "<c r=\"E2\" t=\"s\"><v>99</v></c>",
        )
    });
    assert_invalid(&bad_shared_index, "out-of-range shared string index");
    assert_invalid(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace(
                "<c r=\"B1\"><v>42.5</v></c>",
                "<c r=\"B1\"><v>not-a-number</v></c>",
            )
        }),
        "non-numeric number cell",
    );
    assert_invalid(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace("<c r=\"C1\" s=\"1\">", "<c r=\"C1\" s=\"99\">")
        }),
        "style index out of range",
    );
    assert_invalid(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace("activeTab=\"1\"", "activeTab=\"9\"")
        }),
        "activeTab out of range",
    );
    assert_invalid(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace("name=\"Second\"", "name=\"first\"")
        }),
        "case-insensitive duplicate sheet names",
    );
    assert_invalid(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace("<sheetData>", "<sheetPr/><sheetPr/><sheetData>")
        }),
        "duplicate singleton worksheet layout element",
    );
}

#[test]
fn crc_mismatch_is_rejected_before_any_edit() {
    let base = handcrafted();
    let corrupted = flip_stored_byte(&base, b"Alpha");
    assert_ne!(corrupted, base);
    // The flipped byte is still valid shared-string text (`Alph\``); only the
    // ZIP CRC catches it. Reading must fail rather than return altered text.
    let directory = tempfile::tempdir().expect("tempdir");
    let input = write_input(&directory, &corrupted);
    match Workbook::open(&input) {
        Ok(_) => panic!("CRC-mismatched ZIP must be rejected"),
        Err(error) => assert!(error.is_invalid(), "expected Invalid, got {error:?}"),
    }
    assert_eq!(fs::read(&input).expect("readable"), corrupted);
    assert!(!directory.path().join("output.xlsx").exists());
    let base_entries = xlsx_entries(&base);
    let note = std::str::from_utf8(&base_entries["xl/sharedStrings.xml"]).expect("utf8");
    assert!(note.contains("Alpha"));
    // The unflipped package still opens, so the refusal came from corruption.
    assert!(Workbook::from_bytes(&base).is_ok());
}

#[test]
fn imported_table_collections_require_consistent_counts() -> setjoin_spreadsheet::Result<()> {
    let mut book = Workbook::new();
    book.add_table(0, "Sales", a1("A1"), a1("B3"), 1, 0, true)?;
    let base = book.to_bytes()?;
    let table = "xl/tables/table1.xml";
    for (part, tag, count) in [
        (table, "tableColumns", 2),
        ("xl/worksheets/sheet1.xml", "tableParts", 1),
    ] {
        let open = format!(r#"<{tag} count="{count}">"#);
        for invalid in ["0", "3", "bad"] {
            let changed = replace_part_text(&base, part, |xml| {
                xml.replace(&open, &format!(r#"<{tag} count="{invalid}">"#))
            });
            assert_invalid(&changed, tag);
        }
        let bare = format!("<{tag}>");
        let omitted = replace_part_text(&base, part, |xml| xml.replace(&open, &bare));
        assert_eq!(Workbook::from_bytes(&omitted)?.tables(), book.tables());
    }
    let duplicate = replace_part_text(&base, table, |xml| {
        xml.replace("<tableColumns ", "<tableColumns/><tableColumns ")
    });
    assert_invalid(&duplicate, "empty first tableColumns");
    Ok(())
}

#[test]
fn imported_table_formulas_must_be_unique_and_valid() -> setjoin_spreadsheet::Result<()> {
    use setjoin_spreadsheet::TotalsRowFunction;

    let mut book = Workbook::new();
    book.add_table(0, "Sales", a1("A1"), a1("B3"), 1, 1, true)?;
    book.set_table_calculated_column_formula("Sales", "Column2", "A2*2")?;
    book.set_table_totals_function("Sales", "Column2", TotalsRowFunction::Sum)?;
    let base = book.to_bytes()?;
    Workbook::from_bytes(&base)?;
    let part = "xl/tables/table1.xml";
    for tag in ["calculatedColumnFormula", "totalsRowFormula"] {
        let open = format!("<{tag}>");
        let duplicate = replace_part_text(&base, part, |xml| {
            xml.replace(&open, &format!("{open}42</{tag}>{open}"))
        });
        assert_invalid(&duplicate, tag);
        let with_array = |flag: &str| {
            replace_part_text(&base, part, |xml| {
                xml.replace(&open, &format!(r#"<{tag} array="{flag}">"#))
            })
        };
        for flag in ["0", "false"] {
            let reopened = Workbook::from_bytes(&with_array(flag))?;
            assert_eq!(reopened.tables(), book.tables());
        }
        for flag in ["1", "true"] {
            assert_unsupported(&with_array(flag), tag);
        }
        assert_invalid(&with_array("2"), tag);
        for replacement in [
            format!("{open}Missing!A1+"),
            format!("{open}'[Book.xlsx]Data'!A1+"),
            format!(r#"<{tag} xmlns="urn:foreign">"#),
        ] {
            let changed = replace_part_text(&base, part, |xml| xml.replace(&open, &replacement));
            assert_unsupported(&changed, tag);
        }
    }
    let foreign = replace_part_text(&base, part, |xml| {
        xml.replace("<tableColumn ", r#"<tableColumn xmlns="urn:foreign" "#)
    });
    assert_unsupported(&foreign, "foreign table column");
    Ok(())
}

#[test]
fn imported_names_are_unique_within_each_unicode_folded_scope() -> setjoin_spreadsheet::Result<()> {
    let mut book = Workbook::new();
    book.add_sheet("Second")?;
    book.add_sheet("Third")?;
    book.set_defined_name("Résumé", "7")?;
    book.set_scoped_defined_name("RÉSUMÉ", "11", Some(0))?;
    book.set_scoped_defined_name("résumé", "13", Some(1))?;
    for sheet in 0..3 {
        book.set_formula(sheet, a1("A1"), "Résumé")?;
    }
    let bytes = book.to_bytes()?;
    for duplicate in [
        r#"<definedName name="Résumé">19</definedName>"#,
        r#"<definedName name="rÉsumÉ">19</definedName>"#,
        r#"<definedName localSheetId="00" name="résumé">19</definedName>"#,
        r#"<definedName name="R&#xC9;SUM&#201;" localSheetId=" 1 ">19</definedName>"#,
    ] {
        let bad = replace_part_text(&bytes, "xl/workbook.xml", |xml| {
            xml.replace("</definedNames>", &format!("{duplicate}</definedNames>"))
        });
        assert_invalid(&bad, "duplicate defined name in one scope");
        assert!(matches!(Workbook::from_bytes(&bad),
            Err(Error::Invalid(message)) if message.contains("duplicate definedName")));
    }
    let mut imported = Workbook::from_bytes(&bytes)?;
    imported.recalculate_incremental()?;
    for (sheet, expected) in [(0, 11.), (1, 13.), (2, 7.)] {
        let resolved = imported
            .resolve_defined_name("RÉSUMÉ", sheet)?
            .expect("definition");
        assert_eq!(resolved.formula, expected.to_string());
        assert_eq!(
            imported.effective_value(sheet, a1("A1")),
            Some(&CellValue::Number(expected))
        );
    }
    imported.move_sheet(1, 0)?;
    imported.set_scoped_defined_name("Résumé", "17", Some(0))?;
    imported.recalculate_incremental()?;
    let mut reopened = Workbook::from_bytes(&imported.to_bytes()?)?;
    reopened.recalculate()?;
    for candidate in [&imported, &reopened] {
        assert_eq!(candidate.all_defined_names()?.len(), 3);
        assert_eq!(candidate.defined_name("résumé")?.as_deref(), Some("7"));
        for (sheet, expected) in [(0, 17.), (1, 11.), (2, 7.)] {
            assert_eq!(
                candidate.effective_value(sheet, a1("A1")),
                Some(&CellValue::Number(expected))
            );
        }
    }
    Ok(())
}

#[test]
fn reversed_column_merge_cell_ref_is_invalid() {
    let base = handcrafted();
    let reversed = replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace(
            "<mergeCells count=\"1\"><mergeCell ref=\"E1:F1\"/></mergeCells>",
            "<mergeCells count=\"1\"><mergeCell ref=\"F1:B5\"/></mergeCells>",
        )
    });
    assert_invalid(&reversed, "reversed-column mergeCell ref");
}

#[test]
fn xml_dtds_and_external_entities_are_rejected() {
    let base = handcrafted();
    let xxe_sheet = b"<?xml version=\"1.0\"?><!DOCTYPE worksheet [<!ENTITY xxe SYSTEM \"file:///C:/Windows/win.ini\">]><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>&xxe;</t></is></c></row></sheetData></worksheet>";
    assert_invalid(
        &replace_part(&base, "xl/worksheets/sheet1.xml", xxe_sheet),
        "external entity worksheet",
    );
    let dtd_workbook = replace_part_text(&base, "xl/workbook.xml", |xml| {
        xml.replacen(
            "<workbook ",
            "<!DOCTYPE workbook [<!ENTITY internal \"value\">]><workbook ",
            1,
        )
    });
    assert_invalid(&dtd_workbook, "workbook DTD");
}

#[test]
fn changing_the_pivot_date_system_invalidates_formula_caches() -> setjoin_spreadsheet::Result<()> {
    use setjoin_spreadsheet::DateSystem;

    let mut book = Workbook::with_date_system(DateSystem::Excel1904);
    let cell = a1("A1");
    book.set_formula(0, cell, "DATE(1904,1,1)")?;
    book.recalculate()?;
    assert!(book.date_1904());
    assert_eq!(
        book.cell(0, cell).unwrap().cached,
        Some(CellValue::Number(0.0))
    );
    for (enabled, system, serial) in [
        (false, DateSystem::Excel1900, 1462.0),
        (true, DateSystem::Excel1904, 0.0),
    ] {
        book.set_date_1904(enabled)?;
        assert_eq!(book.date_system(), system);
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.date_system(), system);
        assert_eq!(reopened.cell(0, cell).unwrap().cached, None);
        for candidate in [&mut book, &mut reopened] {
            assert_eq!(candidate.recalculate_incremental()?.recalculated, 1);
            assert_eq!(
                candidate.cell(0, cell).unwrap().cached,
                Some(CellValue::Number(serial))
            );
            assert_eq!(candidate.serial_day(serial)?, (1904, 1, 1));
        }
    }
    Ok(())
}

#[test]
fn unsupported_objects_are_refused_and_keep_the_original_bytes() {
    let base = handcrafted();

    // Unknown/unpreservable parts.
    assert_unsupported(
        &add_part(&base, "xl/vbaProject.bin", b"macro bytes"),
        "VBA project part",
    );
    assert_unsupported(
        &add_part(
            &base,
            "xl/calcChain.xml",
            b"<calcChain xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>",
        ),
        "calcChain part",
    );
    assert_unsupported(
        &add_part(
            &base,
            "xl/charts/chart1.xml",
            b"<c:chartSpace xmlns:c=\"urn:example\"/>",
        ),
        "chart part",
    );
    assert_unsupported(
        &replace_part_text(&base, "[Content_Types].xml", |xml| {
            xml.replace(
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
                "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
            )
        }),
        "macro-enabled workbook content type",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/_rels/workbook.xml.rels", |xml| {
            xml.replace(
                "</Relationships>",
                "<Relationship Id=\"rId99\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing\" Target=\"drawings/drawing1.xml\"/></Relationships>",
            )
        }),
        "drawing relationship",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/_rels/workbook.xml.rels", |xml| {
            xml.replace(
                "Target=\"worksheets/sheet1.xml\"",
                "Target=\"worksheets/custom.xml\"",
            )
        }),
        "non-canonical worksheet part name",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace(
                "<calcPr",
                "<externalReferences><externalReference r:id=\"rId9\"/></externalReferences><calcPr",
            )
        }),
        "external workbook references",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace(
                "<calcPr",
                "<definedNames><definedName name=\"x\" localSheetId=\"0\" xmlns:q=\"urn:q\" q:bad=\"1\">First!$A$1</definedName></definedNames><calcPr",
            )
        }),
        "namespaced definedName attribute",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace("<calcPr", "<extLst/><calcPr")
        }),
        "workbook extension list",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace(
                "<workbookPr/>",
                "<workbookPr date1904=\"1\"><ext/></workbookPr>",
            )
        }),
        "unsupported workbook property child in a 1904 workbook",
    );
    let alternate = replace_part_text(&base, "xl/workbook.xml", |xml| {
        xml.replace("<workbookPr/>", "<workbookPr date1904=\"1\"/>")
    });
    let alternate = Workbook::from_bytes(&alternate).expect("1904 workbook");
    assert!(alternate.date_1904());
    assert!(alternate.date1904());
    assert_unsupported(
        &replace_part_text(&base, "xl/workbook.xml", |xml| {
            xml.replace("name=\"First\"", "name=\"First\" state=\"hidden\"")
        }),
        "hidden worksheet",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace("</sheetData>", "</sheetData><sheetProtection sheet=\"1\"/>")
        }),
        "sheet protection",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace(
                "</sheetData>",
                "</sheetData><conditionalFormatting sqref=\"A1\"><cfRule type=\"colorScale\" priority=\"1\"/></conditionalFormatting>",
            )
        }),
        "unsupported cfRule type",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace("<f>B1*2</f>", "<f>SUM(First:Second!B1)</f>")
        }),
        "3D sheet reference",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace(
                "<f>B1*2</f>",
                "<f t=\"shared\" si=\"0\" ref=\"B2\">B1*2</f>",
            )
        }),
        "shared formula",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace("<f>B1*2</f>", "<f>[Book.xlsx]First!B1*2</f>")
        }),
        "external formula reference",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace(
                "<c r=\"B1\"><v>42.5</v></c>",
                "<c r=\"B1\" t=\"d\"><v>2026-12-23</v></c>",
            )
        }),
        "ISO date cell type",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/sharedStrings.xml", |xml| {
            xml.replace("<si><t>Alpha</t></si>", "<si><r><t>Alpha</t></r></si>")
        }),
        "rich-text shared string",
    );
    assert_unsupported(
        &replace_part_text(&base, "xl/worksheets/sheet1.xml", |xml| {
            xml.replace(
                "<c r=\"E2\" t=\"s\"><v>3</v></c>",
                "<c r=\"E2\" t=\"inlineStr\"><is><r><t>x</t></r></is></c>",
            )
        }),
        "rich-text inline string",
    );
}

#[test]
fn sheet_indexed_app_metadata_blocks_structure_edits_but_allows_content_edits() {
    let base = openpyxl();
    let excel_app = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
        "<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\" ",
        "xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\">",
        "<Application>Microsoft Excel</Application>",
        "<HeadingPairs><vt:vector size=\"2\" baseType=\"variant\">",
        "<vt:variant><vt:lpstr>Worksheets</vt:lpstr></vt:variant>",
        "<vt:variant><vt:i4>3</vt:i4></vt:variant></vt:vector></HeadingPairs>",
        "<TitlesOfParts><vt:vector size=\"3\" baseType=\"lpstr\">",
        "<vt:lpstr>Summary</vt:lpstr><vt:lpstr>Data Set</vt:lpstr><vt:lpstr>Lookup's</vt:lpstr>",
        "</vt:vector></TitlesOfParts></Properties>",
    );
    let bytes = replace_part(&base, "docProps/app.xml", excel_app.as_bytes());
    let directory = tempfile::tempdir().expect("tempdir");
    let input = write_input(&directory, &bytes);
    let mut workbook = Workbook::open(&input).expect("Excel-style app metadata is readable");

    // Structural operations would make the preserved titles stale: refuse them.
    let names_before: Vec<String> = workbook
        .sheets()
        .iter()
        .map(|s| s.name().to_owned())
        .collect();
    let error = workbook
        .insert_sheet(0, "Intro")
        .expect_err("insert must be refused");
    assert!(error.is_unsupported(), "{error:?}");
    let error = workbook
        .copy_sheet(0, None)
        .expect_err("copy must be refused");
    assert!(error.is_unsupported(), "{error:?}");
    let error = workbook.move_sheet(0, 1).expect_err("move must be refused");
    assert!(error.is_unsupported(), "{error:?}");
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|s| s.name().to_owned())
            .collect::<Vec<_>>(),
        names_before
    );
    assert_eq!(fs::read(&input).expect("readable"), bytes);

    // Content edits do not invalidate sheet titles and stay allowed.
    workbook
        .set_cell_value(0, a1("B2"), CellValue::Number(2000.0))
        .expect("content edit");
    workbook.set_active_sheet(0).expect("active-tab change");
    let output = directory.path().join("output.xlsx");
    workbook.save_new(&output).expect("save content edit");
    assert_eq!(
        fs::read(&input).expect("readable"),
        bytes,
        "input untouched"
    );
    let saved_entries = xlsx_entries(&fs::read(&output).expect("output readable"));
    assert_eq!(saved_entries["docProps/app.xml"], excel_app.as_bytes());
    let reopened = Workbook::open(&output).expect("reopen");
    assert_eq!(
        reopened.cell(0, a1("B2")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(2000.0))
    );
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Summary")
    );
}

#[test]
fn destination_is_never_overwritten_and_no_temp_file_survives() {
    let directory = tempfile::tempdir().expect("tempdir");
    let destination = directory.path().join("existing.xlsx");
    fs::write(&destination, b"keep me").expect("seed destination");
    let before = fs::read(&destination).expect("readable");

    let mut workbook = Workbook::with_sheet_name("Summary").expect("wb");
    let error = workbook
        .save_new(&destination)
        .expect_err("must refuse existing destination");
    assert!(matches!(error, Error::Conflict(_)), "{error:?}");
    assert_eq!(fs::read(&destination).expect("readable"), before);
    let names: Vec<String> = fs::read_dir(directory.path())
        .expect("readdir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        names,
        vec!["existing.xlsx".to_owned()],
        "no temp files left behind"
    );

    // An existing file is never clobbered even when the model has since changed.
    let fresh = directory.path().join("fresh.xlsx");
    workbook.save_new(&fresh).expect("save_new fresh");
    let first = fs::read(&fresh).expect("readable");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Text("changed".into()))
        .expect("edit");
    let error = workbook
        .save_new(&fresh)
        .expect_err("must not clobber previous save");
    assert!(matches!(error, Error::Conflict(_)), "{error:?}");
    assert_eq!(fs::read(&fresh).expect("readable"), first);
    let names: Vec<String> = fs::read_dir(directory.path())
        .expect("readdir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(names.contains(&"existing.xlsx".to_owned()));
    assert!(names.contains(&"fresh.xlsx".to_owned()));
    assert!(
        !names.iter().any(|name| name.ends_with(".tmp")),
        "no temp files left: {names:?}"
    );
}

#[cfg(unix)]
#[test]
fn save_new_preserves_a_dangling_destination_symlink() -> setjoin_spreadsheet::Result<()> {
    let directory = tempfile::tempdir()?;
    let destination = directory.path().join("output.xlsx");
    let missing = directory.path().join("missing.xlsx");
    std::os::unix::fs::symlink(&missing, &destination)?;

    assert!(matches!(
        Workbook::new().save_new(&destination),
        Err(Error::Conflict(_))
    ));
    assert_eq!(fs::read_link(&destination)?, missing);
    assert_eq!(fs::read_dir(directory.path())?.count(), 1);
    Ok(())
}

#[test]
fn a_supported_input_file_is_never_modified_or_overwritten_by_the_engine() {
    let source = fixture("openpyxl_workbook.xlsx");
    let original = fs::read(&source).expect("fixture readable");

    // Opening, refusing an unsupported edit, and refusing an in-place save all
    // leave the fixture untouched.
    let mut workbook = Workbook::open(&source).expect("open fixture");
    let error = workbook
        .set_formula(0, a1("Z9"), "=SUM('Summary:Data Set'!A1)")
        .expect_err("3D formula");
    assert!(error.is_unsupported(), "{error:?}");
    let error = workbook
        .set_cell_value(0, a1("Z9"), CellValue::Text("bad\u{0}text".into()))
        .expect_err("XML-unsafe text");
    assert!(error.is_unsupported(), "{error:?}");
    assert!(
        workbook.cell(0, a1("Z9")).is_none(),
        "failed edits must not create cells"
    );
    let error = workbook
        .save_new(&source)
        .expect_err("in-place save must be refused");
    assert!(matches!(error, Error::Conflict(_)), "{error:?}");
    assert_eq!(fs::read(&source).expect("fixture readable"), original);

    // A successful save goes to a different, fresh path; the input remains identical.
    let directory = tempfile::tempdir().expect("tempdir");
    let output = directory.path().join("copy.xlsx");
    workbook.save_new(&output).expect("save to a fresh path");
    assert_eq!(fs::read(&source).expect("fixture readable"), original);
    assert_eq!(Workbook::open(&output).expect("reopen").sheets().len(), 3);
}

#[test]
fn failed_edits_do_not_mutate_the_model_or_the_original() {
    let source = fixture("openpyxl_workbook.xlsx");
    let original = fs::read(&source).expect("fixture readable");
    let mut workbook = Workbook::open(&source).expect("open fixture");
    let cell = a1("B2");
    let baseline = workbook.cell(0, cell).cloned().expect("B2 exists");

    let too_long = "x".repeat(32_768);
    let too_long_formula = "A".repeat(8_193);
    let cases: Vec<(&str, Result<(), Error>)> = vec![
        (
            "NaN number",
            workbook.set_cell_value(0, cell, CellValue::Number(f64::NAN)),
        ),
        (
            "infinite number",
            workbook.set_cell_value(0, cell, CellValue::Number(f64::INFINITY)),
        ),
        (
            "unsupported error literal",
            workbook.set_cell_value(0, cell, CellValue::Error("#NOT_REAL!".into())),
        ),
        (
            "XML-unsafe text",
            workbook.set_cell_value(0, cell, CellValue::Text("nul\u{0}".into())),
        ),
        (
            "overlong text",
            workbook.set_cell_value(0, cell, CellValue::Text(too_long)),
        ),
        (
            "unknown sheet reference",
            workbook.set_formula(0, cell, "=MissingSheet!A1"),
        ),
        (
            "3D reference",
            workbook.set_formula(0, cell, "=SUM('Summary:Data Set'!A1)"),
        ),
        (
            "external reference",
            workbook.set_formula(0, cell, "='[Book.xlsx]Summary'!A1"),
        ),
        ("empty formula", workbook.set_formula(0, cell, "   ")),
        (
            "overlong formula",
            workbook.set_formula(0, cell, &too_long_formula),
        ),
        (
            "empty number format",
            workbook.set_number_format(0, cell, ""),
        ),
        (
            "XML-unsafe number format",
            workbook.set_number_format(0, cell, "0.00\u{0}"),
        ),
        (
            "invalid font size",
            workbook.set_cell_format(0, cell, &CellFormat::general().with_font_size(-1.0)),
        ),
        (
            "empty format code",
            workbook.set_cell_format(0, cell, &CellFormat::general().with_number_format("")),
        ),
        (
            "XML-unsafe format code",
            workbook.set_cell_format(
                0,
                cell,
                &CellFormat::general().with_number_format("0.00\u{0}"),
            ),
        ),
        (
            "XML-unsafe font name",
            workbook.set_cell_format(0, cell, &CellFormat::general().with_font_name("Arial\u{0}")),
        ),
    ];
    for (name, result) in cases {
        assert!(result.is_err(), "{name} must be rejected");
    }
    assert_eq!(
        workbook.cell(0, cell).cloned(),
        Some(baseline),
        "failed edits mutated B2"
    );
    assert_eq!(fs::read(&source).expect("fixture readable"), original);
    let directory = tempfile::tempdir().expect("tempdir");
    let output = directory.path().join("after-failed-edits.xlsx");
    workbook.save_new(&output).expect("valid state still saves");
    let reopened = Workbook::open(&output).expect("reopen");
    assert_eq!(
        reopened.cell(0, cell).map(|c| c.value.clone()),
        Some(CellValue::Number(1234.5))
    );
}

#[test]
fn resource_limits_reject_oversized_or_overfull_packages() {
    let bytes = handcrafted();
    assert_limit(
        &bytes,
        Limits {
            max_package_bytes: 100,
            ..Limits::default()
        },
        "compressed package bytes",
    );
    assert_limit(
        &bytes,
        Limits {
            max_entries: 3,
            ..Limits::default()
        },
        "ZIP entry count",
    );
    assert_limit(
        &bytes,
        Limits {
            max_part_bytes: 100,
            ..Limits::default()
        },
        "single part bytes",
    );
    assert_limit(
        &bytes,
        Limits {
            max_uncompressed_bytes: 100,
            ..Limits::default()
        },
        "total uncompressed bytes",
    );
    assert_limit(
        &bytes,
        Limits {
            max_sheets: 1,
            ..Limits::default()
        },
        "sheet count",
    );
    assert_limit(
        &bytes,
        Limits {
            max_cells: 5,
            ..Limits::default()
        },
        "cell count",
    );
    // The defaults accept the fixture.
    assert!(Workbook::from_bytes_with_limits(&bytes, &Limits::default()).is_ok());
}

#[test]
fn forged_uncompressed_size_zip_bomb_is_rejected() {
    let mut entries = xlsx_entries(&handcrafted());
    let previous = entries.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        vec![b'0'; 1024 * 1024],
    );
    assert!(previous.is_some());
    let zipped = zip_bytes(&entries, false);
    let forged = forge_uncompressed_size_zero(&zipped, "xl/worksheets/sheet1.xml");
    assert_ne!(forged, zipped);
    assert!(
        forged.len() < 64 * 1024,
        "the bomb compresses well below the per-part limit"
    );
    let limits = Limits {
        max_part_bytes: 64 * 1024,
        max_uncompressed_bytes: 128 * 1024,
        ..Limits::default()
    };
    match Workbook::from_bytes_with_limits(&forged, &limits) {
        Ok(_) => panic!("forged-size DEFLATE bomb must be rejected"),
        Err(Error::LimitExceeded(_)) => {}
        Err(other) => panic!("expected LimitExceeded for forged-size bomb, got {other:?}"),
    }
}

#[test]
fn zip_entries_are_never_extracted_to_disk() {
    let base = handcrafted();
    let directory = tempfile::tempdir().expect("tempdir");
    let escape_target = directory.path().join("escape.xml");
    let malicious = add_part(&base, "../escape.xml", b"<evil/>");
    let input = write_input(&directory, &malicious);
    let error = Workbook::open(&input).expect_err("path-traversal part must be refused");
    assert!(error.is_unsupported(), "{error:?}");
    assert!(!escape_target.exists(), "no entry may be extracted");
    let names: Vec<String> = fs::read_dir(directory.path())
        .expect("readdir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, vec!["input.xlsx".to_owned()]);
}

#[test]
fn public_value_types_validate_dates_errors_and_addresses() {
    assert!(ExcelDate::from_ymd(1900, 2, 29).is_err());
    assert!(ExcelDate::from_ymd(2023, 2, 29).is_err());
    assert!(ExcelDate::from_ymd(2024, 2, 29).is_ok());
    assert!(ExcelDate::from_serial(f64::NAN).is_err());
    assert!(setjoin_spreadsheet::is_supported_error("#N/A"));
    assert!(!setjoin_spreadsheet::is_supported_error("#CYCLE!"));
    assert!(!setjoin_spreadsheet::is_supported_error("#BOGUS!"));
    assert!(CellAddr::from_a1("A0").is_err());
    assert!(CellAddr::from_a1("XFE1").is_err());
    assert!(setjoin_spreadsheet::validate_sheet_name("bad/name").is_err());
    assert!(setjoin_spreadsheet::validate_sheet_name("'quoted'").is_err());
    assert!(setjoin_spreadsheet::validate_sheet_name(&"x".repeat(32)).is_err());
    assert!(setjoin_spreadsheet::validate_sheet_name("OK name").is_ok());
    let _ = CellValue::Empty;
}

#[test]
fn overlapping_whole_column_formulas_fail_closed_with_limit_exceeded() {
    let mut workbook = Workbook::with_sheet_name("WholeColumnGraph").expect("workbook");
    for row in 1..=1_050u32 {
        workbook
            .set_formula(0, a1(&format!("A{row}")), "=SUM(A:A)")
            .unwrap_or_else(|error| panic!("set formula A{row}: {error}"));
    }
    let before = workbook.to_bytes().expect("serialize before");
    let started = Instant::now();
    let error = workbook
        .recalculate()
        .expect_err("overlapping whole-column graph must fail closed");
    assert!(
        matches!(error, Error::LimitExceeded(_)),
        "unexpected error: {error:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "overlapping whole-column graph took too long: {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after failed recalc"),
        before,
        "failed graph build must not mutate workbook state"
    );
}

#[test]
fn off_column_wide_range_formulas_do_not_scan_other_formula_columns() {
    let mut workbook = Workbook::with_sheet_name("OffColumnRanges").expect("workbook");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("A1");
    for row in 1..=20_000u32 {
        workbook
            .set_formula(0, a1(&format!("B{row}")), "=SUM(A:A)")
            .unwrap_or_else(|error| panic!("set formula B{row}: {error}"));
    }
    let started = Instant::now();
    workbook
        .insert_rows(0, 1, 1)
        .expect("off-column wide-range graph build must stay within budget");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "off-column wide-range graph build took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn many_wide_formulas_fail_closed_during_incremental_graph_parse() {
    let mut workbook = Workbook::with_sheet_name("WideFormulaParsing").expect("workbook");
    workbook
        .set_cell_value(0, a1("Z1"), CellValue::Number(1.0))
        .expect("Z1");
    workbook.set_formula(0, a1("A1"), "=Z1+1").expect("A1");
    workbook.recalculate().expect("initial recalc");

    let literal = "x".repeat(8_000);
    let wide_formula = format!("=\"{literal}\"");
    for row in 1..=800u32 {
        workbook
            .set_formula(0, a1(&format!("B{row}")), &wide_formula)
            .unwrap_or_else(|error| panic!("set formula B{row}: {error}"));
    }
    let before = workbook
        .to_bytes()
        .expect("serialize before failed wide parse");
    let started = Instant::now();
    let error = workbook
        .recalculate_incremental()
        .expect_err("wide formula collection must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(
        error.to_string().contains("dependency graph"),
        "expected incremental graph parsing budget failure, got {error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "wide formula parse budget should fail fast, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook
            .to_bytes()
            .expect("serialize after failed wide parse"),
        before,
        "failed graph parsing must not mutate workbook state"
    );
    assert_eq!(
        workbook
            .cell(0, a1("A1"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(2.0)),
        "existing clean cache must survive the failed graph parse"
    );
    assert!(workbook
        .cell(0, a1("B1"))
        .and_then(|cell| cell.cached.clone())
        .is_none());
}

#[test]
fn failed_grid_edits_leave_workbook_and_calc_state_unchanged() {
    let mut workbook = Workbook::with_sheet_name("GridRollback").expect("workbook");
    workbook
        .set_cell_value(0, a1("B1"), CellValue::Number(10.0))
        .expect("B1");
    workbook.set_formula(0, a1("C1"), "=B1+1").expect("C1");
    workbook.set_formula(0, a1("D1"), "=1+1").expect("D1");
    workbook.recalculate().expect("initial recalc");
    workbook
        .set_cell_value(0, a1("B1"), CellValue::Number(20.0))
        .expect("edit B1");
    for row in 1..=1_050u32 {
        workbook
            .set_formula(0, a1(&format!("A{row}")), "=SUM(A:A)")
            .unwrap_or_else(|error| panic!("set formula A{row}: {error}"));
    }
    let before = workbook.to_bytes().expect("serialize before");

    let error = workbook
        .insert_rows(0, 1, 1)
        .expect_err("insert_rows must fail closed");
    assert!(
        matches!(error, Error::LimitExceeded(_)),
        "unexpected insert_rows error: {error:?}"
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after insert_rows"),
        before,
        "failed insert_rows mutated the workbook"
    );
    let error = workbook
        .delete_rows(0, 1, 1)
        .expect_err("delete_rows must fail closed");
    assert!(
        matches!(error, Error::LimitExceeded(_)),
        "unexpected delete_rows error: {error:?}"
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after delete_rows"),
        before,
        "failed delete_rows mutated the workbook"
    );

    for row in 1..=1_050u32 {
        workbook
            .clear_cell(0, a1(&format!("A{row}")))
            .expect("clear over-limit formula");
    }
    let report = workbook
        .recalculate_incremental()
        .expect("incremental recalc after rollback");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(
        report.dirty, 1,
        "the pending B1 edit seed and clean state must survive failed edits"
    );
    assert_eq!(report.recalculated, 1);
    assert_eq!(
        workbook
            .cell(0, a1("C1"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(21.0))
    );
    assert_eq!(
        workbook
            .cell(0, a1("D1"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(2.0))
    );
}

#[test]
fn defined_name_alias_chain_over_text_range_is_bounded_by_cache_bytes() {
    let mut workbook = Workbook::with_sheet_name("NameCacheBudget").expect("workbook");
    let text = "中".repeat(30_000);
    for row in 1..=12u32 {
        workbook
            .set_cell_value(0, a1(&format!("A{row}")), CellValue::Text(text.clone()))
            .expect("set text cell");
    }
    workbook
        .set_defined_name("HeavyBase", "A1:A12")
        .expect("heavy base name");
    for level in 1..=8 {
        let previous = if level == 1 {
            "HeavyBase".to_owned()
        } else {
            format!("HeavyAlias{}", level - 1)
        };
        workbook
            .set_defined_name(&format!("HeavyAlias{level}"), &previous)
            .unwrap_or_else(|error| panic!("HeavyAlias{level}: {error}"));
    }
    workbook
        .set_defined_name("SmallBase", "A1:A2")
        .expect("small base name");
    workbook
        .set_defined_name("SmallAlias", "SmallBase")
        .expect("small alias name");
    workbook
        .set_formula(0, a1("B1"), "=SUM(HeavyAlias8)")
        .expect("heavy formula");
    workbook
        .set_formula(0, a1("B2"), "=SUM(SmallAlias)")
        .expect("small formula");

    let before = workbook.to_bytes().expect("serialize before failed recalc");
    let started = Instant::now();
    let error = workbook
        .recalculate()
        .expect_err("text-heavy alias chain must fail recalculation closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "bounded name cache should fail fast, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after failed recalc"),
        before,
        "failed cache-byte recalculation must not mutate workbook state"
    );
    for address in ["B1", "B2"] {
        assert!(workbook
            .cell(0, a1(address))
            .and_then(|cell| cell.cached.clone())
            .is_none());
    }

    workbook
        .clear_cell(0, a1("B1"))
        .expect("clear heavy formula");
    let report = workbook
        .recalculate()
        .expect("small alias chain still evaluates after clearing heavy formula");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.recalculated, 1);
    assert_eq!(
        workbook
            .cell(0, a1("B2"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(0.0)),
        "small alias chain still evaluates"
    );
}

#[test]
fn chained_defined_names_with_long_undefined_identifiers_fail_closed() {
    let mut workbook = Workbook::with_sheet_name("LongNameRefs").expect("workbook");
    let mut identifiers = Vec::new();
    for index in 0..(20 * 29) {
        let suffix = format!("{index:05}");
        let identifier = format!("X{}{}", suffix, "z".repeat(255 - 1 - suffix.len()));
        assert_eq!(identifier.len(), 255);
        identifiers.push(identifier);
    }
    let mut previous: Option<String> = None;
    for level in 0..20usize {
        let start = level * 29;
        let mut parts: Vec<String> = identifiers[start..start + 29].to_vec();
        if let Some(previous) = &previous {
            parts.push(previous.clone());
        }
        let formula = parts.join("+");
        assert!(formula.len() <= 8192);
        let name = format!("Chain{level}");
        workbook
            .set_defined_name(&name, &formula)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        previous = Some(name);
    }
    for row in 1..=8_000u32 {
        workbook
            .set_formula(0, a1(&format!("B{row}")), "=Chain19")
            .unwrap_or_else(|error| panic!("B{row}: {error}"));
    }
    let before = workbook.to_bytes().expect("serialize before failed recalc");
    let started = Instant::now();
    let error = workbook
        .recalculate()
        .expect_err("long chained name graph must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(
        error.to_string().contains("dependency graph"),
        "expected dependency-graph budget failure, got {error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "bounded name graph build should fail fast, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after failed recalc"),
        before,
        "failed name graph build must not mutate workbook state"
    );
}

#[test]
fn defined_name_range_expansion_reverse_index_is_capped() {
    let mut workbook = Workbook::with_sheet_name("RangeReverseCap").expect("workbook");
    let mut ranges = Vec::new();
    for (first, second) in [("A", "B"), ("C", "D"), ("E", "F"), ("G", "H")] {
        for index in 0..200u32 {
            let row = index * 2 + 1;
            ranges.push(format!("{first}{row}:{second}{row}"));
        }
    }
    let formula = format!("SUM({})", ranges.join(","));
    assert!(formula.len() <= 8192, "{}", formula.len());
    workbook
        .set_defined_name("R", &formula)
        .expect("range expansion name");
    for row in 1..=1_300u32 {
        workbook
            .set_formula(0, a1(&format!("J{row}")), "=IF(TRUE, 1, R)")
            .unwrap_or_else(|error| panic!("J{row}: {error}"));
    }
    let before = workbook.to_bytes().expect("serialize before failed recalc");
    let mut incremental = workbook.clone();
    let started = Instant::now();
    let error = workbook
        .recalculate()
        .expect_err("reverse range expansion must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(
        error.to_string().contains("reverse index"),
        "expected reverse-index cap, got {error}"
    );
    let incremental_error = incremental
        .recalculate_incremental()
        .expect_err("incremental reverse range expansion must fail closed");
    assert!(
        matches!(incremental_error, Error::LimitExceeded(_)),
        "{incremental_error:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "bounded reverse-index build should fail fast, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after failed recalc"),
        before,
        "failed reverse-index build must not mutate workbook state"
    );
    assert_eq!(
        incremental
            .to_bytes()
            .expect("serialize incremental after failed recalc"),
        before,
        "failed incremental reverse-index build must not mutate workbook state"
    );
}

#[test]
fn cached_result_text_budget_fails_closed_atomically() {
    let mut workbook = Workbook::with_sheet_name("CachedResultBudget").expect("workbook");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Text("x".to_owned()))
        .expect("A1");
    for row in 2..=15u32 {
        let formula = format!("=A{}&A{}", row - 1, row - 1);
        workbook
            .set_formula(0, a1(&format!("A{row}")), &formula)
            .unwrap_or_else(|error| panic!("set formula A{row}: {error}"));
    }
    // A15 holds 16,384 chars. A chain makes every intermediate result an
    // active overlay value charged twice (assignment + overlay); ~2,042 chain
    // nodes push the cumulative payload bytes past the 64 MiB budget while
    // staying well under the overall work budget.
    workbook.set_formula(0, a1("B1"), "=A15").expect("B1");
    for row in 2..=2_200u32 {
        workbook
            .set_formula(0, a1(&format!("B{row}")), &format!("=B{}", row - 1))
            .unwrap_or_else(|error| panic!("set formula B{row}: {error}"));
    }
    let before = workbook.to_bytes().expect("serialize before");
    let started = Instant::now();
    let error = workbook
        .recalculate()
        .expect_err("default cached result budget must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(
        error.to_string().contains("cached result budget"),
        "expected cached result budget failure, got {error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "cached result budget should fail fast without OOM, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook.to_bytes().expect("serialize after failed recalc"),
        before,
        "failed cache-budget recalculation must not mutate workbook state"
    );
    for row in 2..=15u32 {
        assert!(
            workbook
                .cell(0, a1(&format!("A{row}")))
                .and_then(|cell| cell.cached.clone())
                .is_none(),
            "formula cache A{row} must stay untouched after failure"
        );
    }
    for row in 1..=2_200u32 {
        assert!(
            workbook
                .cell(0, a1(&format!("B{row}")))
                .and_then(|cell| cell.cached.clone())
                .is_none(),
            "formula cache B{row} must stay untouched after failure"
        );
    }
}
