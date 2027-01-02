#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::collab::*;
use setjoin_spreadsheet::{CellAddr, CellValue, Error, Result, Workbook};
use support::{a1, remove_part, replace_part_text, xlsx_entries, zip_bytes};

const DAY: &str = "2024-06-15";
const SHEET: &str = "xl/worksheets/sheet1.xml";
const RELS: &str = "xl/worksheets/_rels/sheet1.xml.rels";
const THREADS: &str = "xl/threadedComments/threadedComment1.xml";
const NOTES: &str = "xl/comments1.xml";
const PEOPLE: &str = "xl/persons/person.xml";
const VML: &str = "xl/drawings/vmlDrawing1.vml";

fn msg(author: &str, text: &str) -> Message {
    Message {
        author: author.into(),
        text: text.into(),
        timestamp: DAY.into(),
    }
}

fn thread(text: &str) -> ThreadedComment {
    ThreadedComment {
        root: msg("Ana & \"Co\"", text),
        replies: vec![msg("李", " 一 \r\n二 <&> "), msg("Ana & \"Co\"", "ok")],
        resolved: false,
    }
}

fn note(text: &str) -> LegacyNote {
    LegacyNote {
        body: msg("李", text),
    }
}

fn annotated() -> Result<Workbook> {
    let mut w = Workbook::with_sheet_name("FY '24")?;
    w.add_sheet("Inputs")?;
    w.set_legacy_note(0, a1("C2"), Some(note(" legacy & \r\n ")))?;
    w.set_legacy_note(0, a1("XFD1048576"), Some(note("last")))?;
    w.set_threaded_comment(0, a1("C2"), Some(thread("检查 <data>")))?;
    w.set_threaded_comment(
        1,
        a1("C2"),
        Some(ThreadedComment {
            resolved: true,
            ..thread("other")
        }),
    )?;
    Ok(w)
}

fn classify(base: &Workbook, left: &Workbook, right: &Workbook) -> Result<Comparison> {
    let bytes = base.to_bytes()?;
    compare(
        &bytes,
        &Revision::new("Ana", &bytes, &left.to_bytes()?)?,
        &Revision::new("Bo", &bytes, &right.to_bytes()?)?,
    )
}

fn put(w: &mut Workbook, sheet: usize, at: &str, number: f64) -> Result<()> {
    w.set_cell_value(sheet, a1(at), CellValue::Number(number))
}

fn is_limit<T>(result: Result<T>) {
    assert!(matches!(result, Err(Error::LimitExceeded(_))));
}

#[test]
fn xlsx_distinguishes_threads_notes_authors_and_sheet_anchors() -> Result<()> {
    let w = annotated()?;
    let bytes = w.to_bytes()?;
    let parts = xlsx_entries(&bytes);
    for (part, needle) in [
        (THREADS, "parentId="),
        (THREADS, "done=\"0\""),
        (PEOPLE, "displayName="),
        (NOTES, "sj:date=\"2024-06-15\""),
        (VML, "<x:Column>16383</x:Column>"),
        (RELS, "../comments1.xml"),
        (RELS, "../threadedComments/threadedComment1.xml"),
        (SHEET, "legacyDrawing"),
        ("[Content_Types].xml", "threadedcomments+xml"),
        ("xl/_rels/workbook.xml.rels", "persons/person.xml"),
    ] {
        assert!(
            std::str::from_utf8(&parts[part]).unwrap().contains(needle),
            "{part}: {needle}"
        );
    }
    let reopened = Workbook::from_bytes(&bytes)?;
    for (old, new) in w.sheets().iter().zip(reopened.sheets()) {
        assert_eq!(old.name(), new.name());
        assert_eq!(old.threaded_comments(), new.threaded_comments());
        assert_eq!(old.legacy_notes(), new.legacy_notes());
        assert_eq!(new.cell_count(), 0);
    }
    assert_eq!(bytes, reopened.to_bytes()?);
    Ok(())
}

#[test]
fn structural_edits_shift_or_refuse_without_losing_annotations() -> Result<()> {
    let mut w = annotated()?;
    let before = w.to_bytes()?;
    assert!(matches!(w.insert_rows(0, 1, 1), Err(Error::Conflict(_))));
    assert!(matches!(w.delete_columns(0, 3, 1), Err(Error::Conflict(_))));
    assert_eq!(w.to_bytes()?, before);
    w.set_legacy_note(0, a1("XFD1048576"), None)?;
    w.insert_rows(0, 2, 5)?;
    w.delete_columns(0, 1, 2)?;
    w.copy_sheet(0, Some("Copy"))?;
    w.move_sheet(1, 2)?;
    let reopened = Workbook::from_bytes(&w.to_bytes()?)?;
    for index in [0, 2] {
        let sheet = &reopened.sheets()[index];
        assert_eq!(sheet.legacy_notes()[&a1("A7")], note(" legacy & \r\n "));
        assert_eq!(sheet.threaded_comments()[&a1("A7")], thread("检查 <data>"));
    }
    Ok(())
}

#[test]
fn invalid_anchor_metadata_and_utf8_byte_limits_are_atomic() -> Result<()> {
    let mut w = annotated()?;
    let at = a1("C2");
    let before = w.to_bytes()?;
    assert!(w.set_threaded_comment(2, at, Some(thread("x"))).is_err());
    for bad in ["A0", "XFE1", "A1048577", "A1:A2", "!A1", "$A$1"] {
        assert!(CellAddr::from_a1(bad).is_err());
    }
    for (author, date, text) in [
        (" ", DAY, "x"),
        ("A\nB", DAY, "x"),
        ("Ana", "2024-02-30", "x"),
        ("Ana", "2024-06-15T00:00:00", "x"),
        ("Ana", DAY, " "),
        ("Ana", DAY, "\0"),
    ] {
        let mut item = thread(text);
        item.root.author = author.into();
        item.root.timestamp = date.into();
        assert!(w.set_threaded_comment(0, at, Some(item)).is_err());
    }
    is_limit(w.set_legacy_note(0, at, Some(note(&"é".repeat(MAX_TEXT_BYTES / 2 + 1)))));
    let mut t = thread("root");
    t.replies = vec![msg("B", "r"); MAX_REPLIES + 1];
    is_limit(w.set_threaded_comment(0, at, Some(t.clone())));
    assert_eq!(w.to_bytes()?, before);
    t.replies.pop();
    t.root.text = "é".repeat(MAX_TEXT_BYTES / 2);
    w.set_threaded_comment(0, at, Some(t.clone()))?;
    assert_eq!(
        Workbook::from_bytes(&w.to_bytes()?)?.sheets()[0].threaded_comments()[&at],
        t
    );
    Ok(())
}

#[test]
fn worksheet_counts_and_aggregate_message_budgets() -> Result<()> {
    let mut w = Workbook::new();
    let mut t = thread("x");
    t.replies.clear();
    for row in 1..=MAX_THREADS {
        w.set_threaded_comment(0, CellAddr::new(row as u32, 1)?, Some(t.clone()))?;
    }
    is_limit(w.set_threaded_comment(0, a1("B1"), Some(t.clone())));
    for row in 1..=MAX_NOTES {
        w.set_legacy_note(0, CellAddr::new(row as u32, 1)?, Some(note("n")))?;
    }
    is_limit(w.set_legacy_note(0, a1("B1"), Some(note("n"))));
    let mut many = Workbook::new();
    t.replies = vec![msg("R", "x"); MAX_REPLIES - 1];
    for row in 1..=MAX_MESSAGES / MAX_REPLIES {
        many.set_threaded_comment(0, CellAddr::new(row as u32, 1)?, Some(t.clone()))?;
    }
    is_limit(many.set_legacy_note(0, a1("B3"), Some(note("extra"))));
    t.replies = vec![msg("R", &"X".repeat(MAX_TEXT_BYTES)); MAX_PAYLOAD_BYTES / MAX_TEXT_BYTES];
    is_limit(Workbook::new().set_threaded_comment(0, a1("A1"), Some(t)));
    for book in [w, many] {
        let bytes = book.to_bytes()?;
        assert_eq!(Workbook::from_bytes(&bytes)?.to_bytes()?, bytes);
    }
    Ok(())
}

#[test]
fn malformed_or_noncanonical_parts_cannot_be_silently_rewritten() -> Result<()> {
    let bytes = annotated()?.to_bytes()?;
    for part in [THREADS, NOTES, PEOPLE, VML] {
        assert!(Workbook::from_bytes(&remove_part(&bytes, part)).is_err());
    }
    for (part, from, to) in [
        (THREADS, "ref=\"C2\"", "ref=\"XFE1\""),
        (THREADS, "ref=\"C2\"", "ref=\"A00000000001\""),
        (THREADS, "parentId=\"{", "parentId=\"{9"),
        (THREADS, "parentId=", "unlinked="),
        (THREADS, "done=", "parentId="),
        (THREADS, "personId=\"{", "personId=\"{7"),
        (THREADS, "<text>", "<text><x><x><x><x/></x></x></x>"),
        (THREADS, "done=\"0\"", "done=\"true\""),
        (THREADS, "2024-06-15", "2024-04-31"),
        (NOTES, "XFD1048576", "C2"),
        (NOTES, "authorId=\"0\"", "authorId=\"4\""),
        (NOTES, "sj:date=", "date="),
        (VML, "Note", "Button"),
        (SHEET, "<legacyDrawing r:id=\"sjNotesDrawing\"/>", ""),
        (RELS, "../comments1.xml", "../comments2.xml"),
        (RELS, "sjThreads", "wrong"),
        ("[Content_Types].xml", "threadedcomments+xml", "other+xml"),
        ("[Content_Types].xml", "/xl/comments1.xml", "/xl/wrong.xml"),
        (PEOPLE, "displayName=", "unknown="),
    ] {
        let bad = replace_part_text(&bytes, part, |xml| {
            assert!(xml.contains(from));
            xml.replace(from, to)
        });
        assert!(
            Workbook::from_bytes(&bad).is_err(),
            "{part}: {from} -> {to}"
        );
    }
    Ok(())
}

#[test]
fn mixed_conflict_notice_and_exact_immutable_copies() -> Result<()> {
    let base = annotated()?;
    let mut a = base.clone();
    let mut b = base.clone();
    put(&mut a, 1, "D4", 10.)?;
    put(&mut b, 1, "D4", 20.)?;
    let at = a1("C2");
    let mut resolved = base.sheets()[0].threaded_comments()[&at].clone();
    resolved.resolved = true;
    a.set_threaded_comment(0, at, Some(resolved))?;
    let mut replied = base.sheets()[0].threaded_comments()[&at].clone();
    replied.replies.push(msg("Bo", "hold"));
    b.set_threaded_comment(0, at, Some(replied))?;
    a.set_legacy_note(0, a1("XFD1048576"), None)?;
    b.set_legacy_note(0, a1("XFD1048576"), Some(note("updated")))?;
    let original = base.to_bytes()?;
    let mut input = zip_bytes(&xlsx_entries(&a.to_bytes()?), true);
    let copy = input.clone();
    let left = Revision::new("Ana", &original, &input)?;
    let right = Revision::new("Bo", &original, &b.to_bytes()?)?;
    input[3] ^= 1;
    assert!(!left.verify_original(&input));
    let result = compare(&original, &left, &right)?;
    assert_eq!(result.classification(), Classification::Conflict);
    assert_eq!(result.conflicts().len(), 3);
    let notice = result.conflict_notice().unwrap();
    for part in [
        "Conflict",
        "Ana",
        "Bo",
        "'FY ''24'!C2",
        "'Inputs'!D4",
        "XFD1048576",
        "Thread",
        "Note",
        "Cell",
        "Both versions preserved",
    ] {
        assert!(notice.contains(part), "{notice}");
    }
    assert_eq!(notice, compare(&original, &left, &right)?.to_string());
    let [one, two] = result.versions();
    assert!(one.verify_original(&copy));
    assert!(two.verify_original(&b.to_bytes()?));
    assert_eq!(one.bytes(), copy);
    assert_eq!(
        one.sha256(),
        Revision::new("Ana", &original, &copy)?.sha256()
    );
    assert_ne!(one.sha256(), two.sha256());
    assert_eq!(one.base_sha256(), two.base_sha256());
    assert_eq!(original, base.to_bytes()?);
    for (version, book) in [(one, a), (two, b)] {
        let reopened = Workbook::from_bytes(version.bytes())?;
        assert_eq!(reopened.to_bytes()?, book.to_bytes()?);
    }
    Ok(())
}

#[test]
fn disjoint_edits_use_three_way_diff_and_ignore_recalculated_cache() -> Result<()> {
    let mut base = annotated()?;
    put(&mut base, 0, "A1", 9.)?;
    base.set_formula(0, a1("F1"), "A1+2")?;
    let mut a = base.clone();
    let mut b = base.clone();
    put(&mut a, 0, "A1", 8.)?;
    put(&mut b, 1, "A1", 7.)?;
    a.set_threaded_comment(0, a1("C2"), None)?;
    b.set_legacy_note(1, a1("C2"), Some(note("different sheet")))?;
    a.set_formula(0, a1("B6"), "SUM(Inputs!H1:H5)")?;
    b.set_formula(0, a1("B7"), "SUM(Inputs!H6:H10)")?;
    b.recalculate()?;
    let result = classify(&base, &a, &b)?;
    assert_eq!(result.classification(), Classification::Disjoint);
    assert_eq!(result.conflict_notice(), None);
    assert!(result.conflicts().is_empty());
    assert!(result.to_string().contains("No merge performed"));
    assert_eq!(result.versions()[1].bytes(), b.to_bytes()?);
    assert_eq!(
        classify(&base, &base, &a)?.classification(),
        Classification::Disjoint
    );
    b.set_threaded_comment(0, a1("C2"), Some(thread("replace")))?;
    assert_eq!(
        classify(&base, &a, &b)?.classification(),
        Classification::Conflict
    );
    Ok(())
}

#[test]
fn shared_formula_ranges_names_transitive_and_previous_dependencies() -> Result<()> {
    let mut base = Workbook::new();
    base.add_sheet("Source")?;
    base.set_defined_name("Totals", "Source!$B$2:$B$9")?;
    base.set_formula(0, a1("D2"), "SUM(Totals)")?;
    base.set_formula(0, a1("E2"), "D2+1")?;
    let mut a = base.clone();
    let mut b = base.clone();
    a.set_formula(0, a1("F2"), "E2+1")?;
    b.set_formula(1, a1("G2"), "SUM(B9:C10)")?;
    let result = classify(&base, &a, &b)?;
    assert_eq!(result.classification(), Classification::Conflict);
    for range in [
        "'Sheet1'!F2",
        "'Source'!G2",
        "'Source'!B2:B9",
        "'Source'!B9:C10",
    ] {
        assert!(result.to_string().contains(range), "{result}");
    }
    a.clear_cell(0, a1("E2"))?;
    a.clear_cell(0, a1("F2"))?;
    b.clear_cell(1, a1("G2"))?;
    put(&mut b, 1, "B3", 42.)?;
    assert_eq!(
        classify(&base, &a, &b)?.classification(),
        Classification::Conflict
    );
    a.set_formula(0, a1("E2"), "1")?;
    b.set_formula(0, a1("E2"), "1")?;
    assert!(classify(&base, &a, &b)?.to_string().contains("'Sheet1'!E2"));
    Ok(())
}

fn with_merge(book: &Workbook, range: &str) -> Result<Workbook> {
    Workbook::from_bytes(&replace_part_text(&book.to_bytes()?, SHEET, |xml| {
        xml.replace(
            "</worksheet>",
            &format!(
                r#"<mergeCells count="1"><mergeCell ref="{range}"/></mergeCells></worksheet>"#
            ),
        )
    }))
}

#[test]
fn upstream_change_creates_a_spill_conflicting_with_writes_and_reads() -> Result<()> {
    let mut base = Workbook::new();
    let at = a1("A1");
    // Keep the explicit array flag stable so the spill itself must be diffed.
    base.set_array_formula(0, at, "IFERROR(1/C1+{1,2;3,4},0)")?;
    base.recalculate()?;
    assert!(base.spill_range(0, at).is_none());
    let mut left = base.clone();
    put(&mut left, 0, "C1", 2.)?;
    let mut writer = base.clone();
    put(&mut writer, 0, "B2", 99.)?;
    let mut reader = base.clone();
    reader.set_formula(0, a1("D1"), "B2+1")?;
    for right in [writer, reader] {
        let result = classify(&base, &left, &right)?;
        assert_eq!(result.classification(), Classification::Conflict);
        assert!(result.conflicts().iter().any(|pair| {
            pair.left.kind == EditKind::Formula
                && pair.left.target.start == at
                && pair.left.target.end == at
                && pair.left.affected.start == at
                && pair.left.affected.end == a1("B2")
                && pair.right.affected.start == a1("B2")
        }));
    }
    Ok(())
}

#[test]
fn separate_merges_intersect_the_same_active_spill() -> Result<()> {
    let mut base = Workbook::new();
    base.set_array_formula(0, a1("A1"), "{1,2;3,4}")?;
    base.recalculate()?;
    assert_eq!(base.spill_range(0, a1("A1")).unwrap().end, a1("B2"));
    let left = with_merge(&base, "A2:A3")?;
    let right = with_merge(&base, "B2:C2")?;
    let result = classify(&base, &left, &right)?;
    assert_eq!(result.classification(), Classification::Conflict);
    assert!(result.conflicts().iter().any(|pair| {
        pair.left.kind == EditKind::Merge
            && pair.right.kind == EditKind::Merge
            && pair.left.target.to_string() == "'Sheet1'!A2:A3"
            && pair.right.target.to_string() == "'Sheet1'!B2:C2"
            && pair.left.affected == pair.right.affected
            && pair.left.affected.to_string() == "'Sheet1'!A1:B2"
    }));
    Ok(())
}

#[test]
fn recalculating_an_unchanged_array_does_not_create_a_shared_edit() -> Result<()> {
    for explicit in [true, false] {
        let mut book = Workbook::new();
        if explicit {
            book.set_array_formula(0, a1("A1"), "{1,2;3,4}")?;
        } else {
            book.set_formula(0, a1("A1"), "{1,2;3,4}")?;
        }
        let base = Workbook::from_bytes(&book.to_bytes()?)?;
        let mut left = base.clone();
        let mut right = base.clone();
        put(&mut left, 0, "D5", 1.)?;
        put(&mut right, 0, "E6", 2.)?;
        left.recalculate()?;
        right.recalculate()?;
        let result = classify(&base, &left, &right)?;
        assert_eq!(
            result.classification(),
            Classification::Disjoint,
            "{result}"
        );
    }
    Ok(())
}

#[test]
fn stale_xml_extent_cannot_conflict_outside_the_live_spill() -> Result<()> {
    let mut base = Workbook::new();
    base.set_array_formula(0, a1("A1"), "{1,2;3,4}")?;
    base.recalculate()?;
    let bytes = base.to_bytes()?;
    let stale = replace_part_text(&bytes, SHEET, |xml| {
        assert!(xml.contains(r#"ref="A1:B2""#));
        xml.replace(r#"ref="A1:B2""#, r#"ref="A1:C3""#)
    });
    let mut right = base.clone();
    put(&mut right, 0, "C3", 3.)?;
    let result = compare(
        &bytes,
        &Revision::new("Ana", &bytes, &stale)?,
        &Revision::new("Bo", &bytes, &right.to_bytes()?)?,
    )?;
    assert_eq!(result.classification(), Classification::Disjoint);
    assert!(result.versions()[0].verify_original(&stale));
    Ok(())
}

#[test]
fn people_relationship_requires_the_canonical_id() -> Result<()> {
    let bytes = annotated()?.to_bytes()?;
    let bad = replace_part_text(&bytes, "xl/_rels/workbook.xml.rels", |xml| {
        assert!(xml.contains(r#"Id="sjPeople""#));
        xml.replace(r#"Id="sjPeople""#, r#"Id="rId99""#)
    });
    assert!(matches!(
        Workbook::from_bytes(&bad),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn author_padding_cannot_create_a_second_identity() -> Result<()> {
    let bytes = Workbook::new().to_bytes()?;
    for padded in [" Ana ", " Ana", "Ana ", "\u{2003}Ana"] {
        assert!(matches!(
            Revision::new(padded, &bytes, &bytes),
            Err(Error::Invalid(_))
        ));
    }
    assert_eq!(
        Revision::new("Ana Lee", &bytes, &bytes)?.author(),
        "Ana Lee"
    );
    Ok(())
}

#[test]
fn undo_and_redo_restore_both_annotation_kinds_at_one_anchor() -> Result<()> {
    let mut book = annotated()?;
    let at = a1("C2");
    let before = book.to_bytes()?;
    book.save_undo_point("Review");
    let mut updated = thread("revised");
    updated.resolved = true;
    book.set_threaded_comment(0, at, Some(updated.clone()))?;
    book.set_legacy_note(0, at, None)?;
    let after = book.to_bytes()?;
    assert_eq!(book.undo().as_deref(), Some("Review"));
    assert_eq!(book.to_bytes()?, before);
    assert_eq!(book.redo().as_deref(), Some("Review"));
    assert_eq!(book.to_bytes()?, after);
    assert_eq!(book.sheets()[0].threaded_comments()[&at], updated);
    assert!(!book.sheets()[0].legacy_notes().contains_key(&at));
    Ok(())
}

#[test]
fn merged_regions_inherit_worksheet_prefixes_during_comparison() -> Result<()> {
    let bytes = replace_part_text(&Workbook::new().to_bytes()?, SHEET, |xml| {
        xml.replace(
            "<worksheet ",
            r#"<worksheet xmlns:m="http://schemas.openxmlformats.org/spreadsheetml/2006/main" "#,
        )
        .replace(
            "</worksheet>",
            r#"<m:mergeCells><m:mergeCell ref="A2:D4"/></m:mergeCells></worksheet>"#,
        )
    });
    let base = Workbook::from_bytes(&bytes)?;
    let mut left = base.clone();
    let mut right = base.clone();
    put(&mut left, 0, "A2", 1.)?;
    put(&mut right, 0, "D4", 2.)?;
    let result = classify(&base, &left, &right)?;
    assert_eq!(result.classification(), Classification::Conflict);
    assert!(result.to_string().contains("A2:D4"));
    Ok(())
}

#[test]
fn merged_regions_and_dynamic_output_ranges_are_not_just_anchors() -> Result<()> {
    let empty = Workbook::new();
    let merged = with_merge(&empty, "A2:D4")?;
    let mut a = merged.clone();
    let mut b = merged.clone();
    put(&mut a, 0, "A2", 1.)?;
    put(&mut b, 0, "D4", 2.)?;
    assert!(classify(&merged, &a, &b)?.to_string().contains("A2:D4"));
    assert!(classify(&empty, &merged, &b)?.to_string().contains("Merge"));
    let mut a = empty.clone();
    let mut b = empty.clone();
    a.set_array_formula(0, a1("B2"), "{1,2;3,4}")?;
    put(&mut b, 0, "C3", 3.)?;
    assert!(classify(&empty, &a, &b)?.to_string().contains("B2:C3"));
    a.recalculate()?;
    assert!(classify(&empty, &a, &b)?.to_string().contains("B2:C3"));
    put(&mut a, 0, "C2", 7.)?;
    a.recalculate()?;
    assert!(classify(&empty, &a, &b)?.to_string().contains("B2:C3"));
    Ok(())
}

#[test]
fn receipts_and_comparison_preconditions_fail_closed() -> Result<()> {
    let vector = Revision::new("Ana", b"", b"abc")?;
    assert_eq!(
        vector.sha256(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        vector.base_sha256(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(Revision::new("", b"", b"").is_err());
    is_limit(Revision::new(&"a".repeat(MAX_AUTHOR_BYTES + 1), b"", b""));
    is_limit(Revision::new("Ana", b"", &vec![0; 16 * 1024 * 1024 + 1]));
    let base = Workbook::new();
    let bytes = base.to_bytes()?;
    let a = Revision::new("Ana", &bytes, &bytes)?;
    let b = Revision::new("Bo", &bytes, &bytes)?;
    assert!(compare(&bytes, &a, &a).is_err());
    assert!(compare(b"wrong", &a, &b).is_err());
    assert!(compare(&bytes, &vector, &b).is_err());
    assert!(compare(&bytes, &a, &Revision::new("Bo", &bytes, b"bad")?).is_err());
    let mut changed = base.clone();
    changed.add_sheet("other")?;
    assert!(matches!(
        classify(&base, &changed, &base),
        Err(Error::Unsupported(_))
    ));
    assert!(classify(&base, &Workbook::with_sheet_name("Other")?, &base).is_err());
    let mut unsupported = base.clone();
    unsupported.set_formula(0, a1("A1"), "1+")?;
    assert!(matches!(
        classify(&base, &unsupported, &base),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn excessive_depth_and_changed_cells_never_report_disjoint() -> Result<()> {
    let base = Workbook::new();
    let mut deep = base.clone();
    for row in 1..=66 {
        deep.set_formula(0, CellAddr::new(row, 1)?, &format!("A{}+1", row + 1))?;
    }
    is_limit(classify(&base, &deep, &base));
    let mut wide = base.clone();
    for row in 1..=2049 {
        wide.set_cell_value(0, CellAddr::new(row, 1)?, CellValue::Boolean(true))?;
    }
    is_limit(classify(&base, &base, &wide));
    Ok(())
}

#[test]
fn spill_follower_and_whole_column_inputs_reach_their_sources() -> Result<()> {
    let mut base = Workbook::new();
    base.set_array_formula(0, a1("C1"), "A1:A3")?;
    let mut a = base.clone();
    let mut b = base.clone();
    a.set_formula(0, a1("F1"), "-C3")?;
    put(&mut b, 0, "A2", 3.)?;
    assert!(classify(&base, &a, &b)?.to_string().contains("A1:A3"));
    a.set_formula(0, a1("F1"), "SUM(A:A)")?;
    assert!(classify(&base, &a, &b)?.to_string().contains("A1:A1048576"));
    a.set_formula(0, a1("F1"), "SUM(INDIRECT(\"A2\"))")?;
    assert!(matches!(
        classify(&base, &a, &b),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn reserved_relationships_and_drawing_prefix_cannot_collide() -> Result<()> {
    let plain = Workbook::new().to_bytes()?;
    let xml = replace_part_text(&plain, "xl/_rels/workbook.xml.rels", |s| {
        s.replace("rId1", "sjPeople")
    });
    let xml = replace_part_text(&xml, "xl/workbook.xml", |s| s.replace("rId1", "sjPeople"));
    let mut w = Workbook::from_bytes(&xml)?;
    w.set_threaded_comment(0, a1("A1"), Some(thread("x")))?;
    assert!(matches!(w.to_bytes(), Err(Error::Conflict(_))));

    let mut w = Workbook::new();
    w.add_table(0, "Ledger", a1("A1"), a1("B4"), 1, 0, false)?;
    let xml = replace_part_text(&w.to_bytes()?, SHEET, |s| s.replace("rId1", "sjNotes"));
    let xml = replace_part_text(&xml, RELS, |s| s.replace("rId1", "sjNotes"));
    let mut w = Workbook::from_bytes(&xml)?;
    w.set_legacy_note(0, a1("A1"), Some(note("x")))?;
    assert!(matches!(w.to_bytes(), Err(Error::Conflict(_))));

    let xml = replace_part_text(&plain, SHEET, |s| {
        s.replace("<worksheet ", "<worksheet xmlns:r=\"urn:other\" ")
    });
    let mut w = Workbook::from_bytes(&xml)?;
    w.set_legacy_note(0, a1("A1"), Some(note("x")))?;
    assert!(matches!(w.to_bytes(), Err(Error::Unsupported(_))));
    Ok(())
}

#[test]
fn too_many_conflicts_or_annotation_parts_fail_without_truncation() -> Result<()> {
    let base = Workbook::new();
    let mut w = base.clone();
    for row in 1..=91 {
        w.set_formula(0, CellAddr::new(row, 2)?, "SUM(A1:A2)")?;
    }
    is_limit(classify(&base, &w, &w));
    let mut w = base;
    w.set_legacy_note(0, a1("A1"), Some(note("x")))?;
    w.set_threaded_comment(0, a1("A1"), Some(thread("x")))?;
    for i in 1..103 {
        w.copy_sheet(0, Some(&format!("Copy {i}")))?;
    }
    is_limit(w.to_bytes());
    Ok(())
}
