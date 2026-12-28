//! Exercise the part guards against the same DOCX copies the editors save and reopen.

mod support;

use setjoin_office_docx::flow::{FlowDocument, FlowError};
use setjoin_office_docx::numbering_depth_cap as numbering;
use setjoin_office_docx::style_inheritance_cap as inheritance;
use setjoin_office_docx::table_cell_merge::{
    CellLayout, Error as GridError, TableGrid, VerticalMerge,
};
use setjoin_office_docx::templates::{Change, Error as TemplateError, TemplateDocument};
use support::WML;

const STYLES: &str = "word/styles.xml";
const NUMBERING: &str = "word/numbering.xml";
const LIST_PROPERTIES: &str = "<w:pPr><w:numPr><w:numId w:val='7'/></w:numPr></w:pPr>";

// S0 is the leaf. Only the last definition supplies the list ID.
fn styles(depth: usize) -> String {
    let mut xml = format!("<w:styles xmlns:w='{WML}'>");
    for i in 0..depth {
        let parent = i + 1;
        xml.push_str(&format!("<w:style w:type='paragraph' w:styleId='S{i}'>"));
        if parent == depth {
            xml.push_str(LIST_PROPERTIES);
        } else {
            xml.push_str(&format!("<w:basedOn w:val='S{parent}'/>"));
        }
        xml.push_str("</w:style>");
    }
    xml + "</w:styles>"
}

fn list(level: usize, formatting: &str, changes: &str) -> String {
    format!(
        "<w:numbering xmlns:w='{WML}'>
           <w:abstractNum w:abstractNumId='0'>
             <w:lvl w:ilvl='0'><w:start w:val='1'/></w:lvl>
             <w:lvl w:ilvl='{level}'><w:start w:val='3'/><w:pStyle w:val='S0'/>{formatting}</w:lvl>
           </w:abstractNum>
           <w:num w:numId='7'><w:abstractNumId w:val='0'/>{changes}</w:num>
         </w:numbering>"
    )
}

fn table(rows: &str) -> String {
    let columns = "<w:gridCol w:w='720'/>".repeat(4);
    format!("<w:tbl xmlns:w='{WML}'><w:tblGrid>{columns}</w:tblGrid>{rows}</w:tbl>")
}

fn package(sheet: &str, lists: &str) -> Vec<u8> {
    let types = support::content_types().replace(
        "</Types>",
        "<Override PartName='/word/numbering.xml' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml'/></Types>",
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        "<Relationship Id='rId3' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering' Target='numbering.xml'/></Relationships>",
    );
    let item = |text: &str| {
        format!(
            "<w:tc><w:p><w:pPr><w:pStyle w:val='S0'/></w:pPr>
             <w:r><w:t>{text}</w:t></w:r></w:p></w:tc>"
        )
    };
    // Grid column two has a different physical index in each row.
    let body = table(&format!(
        "<w:tr><w:tc><w:tcPr><w:gridSpan w:val='2'/></w:tcPr><w:p/></w:tc>{}{}</w:tr>
         <w:tr><w:tc><w:p/></w:tc><w:tc><w:p/></w:tc>{}{}</w:tr>",
        item("A"),
        item("B"),
        item("C"),
        item("D")
    ));
    support::package_with_parts(
        &body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            (STYLES, sheet.as_bytes()),
            (NUMBERING, lists.as_bytes()),
        ],
    )
}

fn assert_items(doc: &TemplateDocument, start: u32) {
    let counters: Vec<_> = doc
        .structure()
        .paragraphs
        .iter()
        .filter_map(|p| p.list.as_ref())
        .map(|item| {
            assert_eq!(item.num_id, 7);
            assert_eq!(usize::from(item.level), numbering::MAX_LEVEL);
            item.counters[numbering::MAX_LEVEL].expect("active counter")
        })
        .collect();
    assert_eq!(counters, [start, start + 1, start + 2, start + 3]);
}

#[test]
fn deepest_inherited_list_survives_override_reopen_and_undo() -> Result<(), TemplateError> {
    let sheet = styles(inheritance::MAX_DEPTH);
    let lists = list(numbering::MAX_LEVEL, "", "");
    let original = package(&sheet, &lists);
    let mut doc = TemplateDocument::open(&original)?;
    assert_items(&doc, 3);
    doc.apply(Change::ListStart {
        num_id: 7,
        level: 8,
        start: 12,
    })?;
    let saved = doc.save();
    let parts = support::unzip(&saved);
    assert_eq!(parts[STYLES], sheet.as_bytes());
    assert_eq!(
        parts["word/document.xml"],
        support::unzip(&original)["word/document.xml"]
    );
    assert_eq!(
        inheritance::validate(std::str::from_utf8(&parts[STYLES]).unwrap()),
        Ok(inheritance::Report {
            styles: inheritance::MAX_DEPTH,
            max_depth: inheritance::MAX_DEPTH,
            expanded_property_bytes: inheritance::MAX_DEPTH * LIST_PROPERTIES.len(),
        })
    );
    assert_eq!(
        numbering::validate(std::str::from_utf8(&parts[NUMBERING]).unwrap()),
        Ok(numbering::Report {
            lists: 1,
            levels: 2,
            overrides: 1,
            max_level: Some(8),
        })
    );
    assert_items(&TemplateDocument::open(&saved)?, 12);
    assert_eq!(
        doc.apply(Change::ListStart {
            num_id: 7,
            level: 9,
            start: 1
        }),
        Err(TemplateError::Invalid("ilvl"))
    );
    assert_eq!(doc.save(), saved);
    assert!(doc.undo()?);
    assert_eq!(doc.save(), original);
    Ok(())
}

#[test]
fn excess_depth_is_rejected_in_both_the_part_and_the_package() {
    let sheet = styles(inheritance::MAX_DEPTH + 1);
    let lists = list(numbering::MAX_LEVEL, "", "");
    assert_eq!(
        inheritance::validate(&sheet),
        Err(inheritance::Error::DepthLimit)
    );
    assert_eq!(
        TemplateDocument::open(&package(&sheet, &lists)).unwrap_err(),
        TemplateError::Limit("basedOn")
    );

    let lists = list(numbering::MAX_LEVEL + 1, "", "");
    assert_eq!(
        numbering::validate(&lists),
        Err(numbering::Error::InvalidLevel)
    );
    assert_eq!(
        TemplateDocument::open(&package(&styles(2), &lists)).unwrap_err(),
        TemplateError::Invalid("ilvl")
    );
}

#[test]
fn unused_styles_cannot_hide_broken_inheritance() {
    let sheet = styles(2);
    for (parent, error) in [
        ("Extra", inheritance::Error::Cycle),
        ("Absent", inheritance::Error::MissingTarget),
        ("S0", inheritance::Error::KindMismatch),
    ] {
        let extra = format!(
            "<w:style w:type='character' w:styleId='Extra'>
               <w:basedOn w:val='{parent}'/>
             </w:style></w:styles>"
        );
        let invalid = sheet.replace("</w:styles>", &extra);
        assert_eq!(inheritance::validate(&invalid), Err(error));
    }
}

#[test]
fn shared_defaults_charge_every_style_against_the_expansion_cap() {
    let count = 256;
    let budget = inheritance::MAX_EXPANDED_PROPERTY_BYTES;
    let defaults = "<w:docDefaults><w:rPrDefault><w:rPr/></w:rPrDefault></w:docDefaults>";
    let padding = " ".repeat(budget / count - defaults.len());
    let padded = defaults.replace("<w:rPr/>", &format!("<w:rPr/>{padding}"));
    let mut sheet = format!("<w:styles xmlns:w='{WML}'>{padded}");
    for i in 0..count {
        sheet.push_str(&format!("<w:style w:styleId='S{i}'/>"));
    }
    sheet.push_str("</w:styles>");
    assert_eq!(
        inheritance::validate(&sheet),
        Ok(inheritance::Report {
            styles: count,
            max_depth: 1,
            expanded_property_bytes: budget
        })
    );
    let over = sheet.replace("</w:docDefaults>", " </w:docDefaults>");
    assert_eq!(
        inheritance::validate(&over),
        Err(inheritance::Error::ExpansionLimit)
    );
}

#[test]
fn numbering_checks_formatting_depth_and_sparse_override_targets_separately() {
    // The numbering root, definition, level and empty leaf consume four levels.
    let nested = |n| {
        let properties = format!("{}<w:b/>{}", "<w:rPr>".repeat(n), "</w:rPr>".repeat(n));
        list(8, &properties, "")
    };
    let depth = numbering::MAX_XML_DEPTH - 4;
    assert_eq!(
        numbering::validate(&nested(depth)).unwrap().max_level,
        Some(8)
    );
    assert_eq!(
        numbering::validate(&nested(depth + 1)),
        Err(numbering::Error::Limit)
    );
    for (index, expected) in [
        (7, numbering::Error::InvalidOverride),
        (9, numbering::Error::InvalidLevel),
    ] {
        let change =
            format!("<w:lvlOverride w:ilvl='{index}'><w:startOverride w:val='5'/></w:lvlOverride>");
        assert_eq!(numbering::validate(&list(8, "", &change)), Err(expected));
    }
}

fn grid(doc: &FlowDocument) -> Result<TableGrid, GridError> {
    let xml = roxmltree::Document::parse(doc.xml()).expect("saved document XML");
    let node = xml
        .descendants()
        .find(|n| n.has_tag_name((WML, "tbl")))
        .expect("table");
    TableGrid::parse(&doc.xml()[node.range()])
}

fn reopen_with_collected_items(bytes: &[u8]) -> Result<FlowDocument, FlowError> {
    let flow = FlowDocument::open(bytes)?;
    let rows = &flow.table(0)?.rows;
    let anchor = &rows[0].cells[1];
    let texts: Vec<_> = anchor
        .paragraphs
        .iter()
        .map(|p| {
            assert_eq!(p.runs.len(), 1);
            p.runs[0].text.as_str()
        })
        .collect();
    assert_eq!(texts, ["A", "B", "C", "D"]);
    let runs = rows
        .iter()
        .flat_map(|row| &row.cells)
        .flat_map(|cell| &cell.paragraphs)
        .flat_map(|p| &p.runs)
        .count();
    assert_eq!(runs, 4);
    assert_items(&TemplateDocument::open(bytes).expect("numbered table"), 3);
    Ok(flow)
}

#[test]
fn merge_and_split_preserve_numbered_paragraphs() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = package(&styles(2), &list(8, "", ""));
    let mut doc = FlowDocument::open(&bytes)?;
    let original = grid(&doc)?;
    let merge = original.plan_merge(0..2, 2..4)?;
    assert_eq!(merge.content_sources, [(0, 1), (0, 2), (1, 2), (1, 3)]);
    assert_eq!(merge.edits.len(), 2);
    for (edit, marker) in merge
        .edits
        .iter()
        .zip([VerticalMerge::Restart, VerticalMerge::Continue])
    {
        assert_eq!(
            edit.insert,
            [CellLayout {
                grid_span: 2,
                v_merge: Some(marker)
            }]
        );
        doc.merge_cells(0, edit.row, edit.replace.clone())?;
    }
    doc.merge_vertical(0, 0..2, 2)?;
    let mut reopened = reopen_with_collected_items(&doc.save()?)?;
    let merged = grid(&reopened)?;
    assert_eq!(merged.rectangle_at(1, 3)?, &merge.area);
    assert_eq!(merged.plan_merge(0..2, 2..3), Err(GridError::PartialMerge));
    assert_eq!(merged.plan_split(1, 3), Err(GridError::CoveredCell));
    let split = merged.plan_split(0, 2)?;
    assert_eq!(split.content_sources, [(0, 1)]);
    assert_eq!(split.edits.len(), 2);
    assert_eq!(split.edits[0].replace, 1..2);
    assert_eq!(split.edits[1].replace, 2..3);
    reopened.split_vertical(0, 0, 2)?;
    for edit in split.edits {
        reopened.split_cell(0, edit.row, edit.replace.start)?;
    }
    let restored = reopen_with_collected_items(&reopened.save()?)?;
    let final_grid = grid(&restored)?;
    assert_eq!(final_grid.rectangles(), original.rectangles());
    assert_eq!(final_grid.column_widths(), original.column_widths());
    Ok(())
}

#[test]
fn continuations_must_match_both_edges_and_preserve_content() -> Result<(), GridError> {
    let unit = "<w:tc><w:p/></w:tc>";
    let row = |marker: &str, span: usize, paragraph: &str| {
        let trailing = unit.repeat(3 - span);
        format!(
            "<w:tr>{unit}<w:tc><w:tcPr><w:gridSpan w:val='{span}'/>{marker}</w:tcPr>
             {paragraph}</w:tc>{trailing}</w:tr>"
        )
    };
    let top = row("<w:vMerge w:val='restart'/>", 2, "<w:p/>");
    let bottom = row("<w:vMerge/>", 2, "<w:p/>");
    assert_eq!(
        TableGrid::parse(&table(&bottom)).unwrap_err(),
        GridError::OrphanContinuation { row: 0, column: 1 }
    );
    assert_eq!(
        TableGrid::parse(&table(&top)).unwrap_err(),
        GridError::UncontinuedRestart { row: 0, column: 1 }
    );
    for span in [1, 3] {
        let shifted = row("<w:vMerge/>", span, "<w:p/>");
        assert_eq!(
            TableGrid::parse(&table(&format!("{top}{shifted}"))).unwrap_err(),
            GridError::MisalignedContinuation { row: 1, column: 1 }
        );
    }

    let clean = TableGrid::parse(&table(&format!("{top}{bottom}")))?;
    assert_eq!(clean.plan_split(0, 1)?.content_sources, [(0, 1)]);
    assert_eq!(
        clean.plan_merge(0..2, 0..3)?.content_sources,
        [(0, 0), (0, 1), (1, 0)]
    );
    let filled = row("<w:vMerge/>", 2, "<w:p><w:r><w:t>Keep</w:t></w:r></w:p>");
    let occupied = TableGrid::parse(&table(&format!("{top}{filled}")))?;
    assert_eq!(occupied.rectangles(), clean.rectangles());
    assert!(occupied.plan_split(0, 1).is_err());
    assert!(occupied.plan_merge(0..2, 0..3).is_err());
    Ok(())
}
