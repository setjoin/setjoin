//! In-memory synthetic B14 packages. No native application is invoked.
mod support;

use setjoin_office_docx::templates::{Change, Error, Formatting, Kind, Target, TemplateDocument};
use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
};
use support::{unzip, WML};
use zip::{write::SimpleFileOptions, DateTime, ZipWriter};

const DOC: &str = "word/document.xml";
const STYLE: &str = "word/styles.xml";
const NUM: &str = "word/numbering.xml";
const TYPES: &str = "[Content_Types].xml";
const RELS: &str = "word/_rels/document.xml.rels";
const SETTINGS: &str = "word/settings.xml";
const THEME: &str = "word/theme/theme1.xml";
const DRAWING: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

const STYLES: &str = r#"
<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="20"/><w:rFonts w:ascii="Book"/></w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:before="80" w:after="40"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:styleId="Body" w:default="1"><w:pPr><w:jc w:val="left"/></w:pPr><w:rPr><w:b/><w:color w:val="001122"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:basedOn w:val="Body"/><w:next w:val="Body"/><w:link w:val="Em"/>
<w:pPr><w:spacing w:after="120"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>
<w:style w:type="character" w:styleId="Em"><w:link w:val="Title"/><w:rPr><w:i/><w:color w:val="332211"/></w:rPr></w:style>
<w:style w:type="character" w:default="true" w:styleId="Default"/>
<w:style w:type="table" w:default="on" w:styleId="Grid"><w:tblPr><w:tblW w:w="2000" w:type="dxa"/></w:tblPr></w:style>
<w:style w:type="numbering" w:default="1" w:styleId="List"><w:pPr><w:numPr><w:numId w:val="7"/></w:numPr></w:pPr></w:style>"#;

const LEVELS: &str = r#"<w:abstractNum w:abstractNumId="2">
<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:pPr><w:ind w:left="360"/></w:pPr></w:lvl>
<w:lvl w:ilvl="1"><w:start w:val="1"/><w:lvlRestart w:val="1"/><w:lvlText w:val="%1.%2"/></w:lvl></w:abstractNum>
<w:num w:numId="7"><w:abstractNumId w:val="2"/><w:lvlOverride w:ilvl="1"><w:startOverride w:val="4"/>
<w:lvl w:ilvl="1"><w:start w:val="2"/><w:numFmt w:val="lowerLetter"/><w:pStyle w:val="Title"/></w:lvl></w:lvlOverride></w:num>
<w:num w:numId="8"><w:abstractNumId w:val="2"/></w:num>"#;

const BODY: &str = r#"<w:p><w:pPr><w:pStyle w:val="Title"/><w:jc w:val="center"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="7"/></w:numPr></w:pPr>
<w:r><w:rPr><w:rStyle w:val="Em"/><w:color w:val="000000"/></w:rPr><w:t>Report</w:t></w:r><w:r><w:t>2024-06-15</w:t></w:r></w:p>
<w:p><w:pPr><w:pStyle w:val="Title"/><w:numPr><w:numId w:val="7"/></w:numPr>
<w:sectPr><w:headerReference w:type="default" r:id="header"/><w:type w:val="continuous"/><w:pgMar w:left="600" w:top="-10"/><w:cols w:num="2" w:equalWidth="0" w:sep="1"><w:col w:w="500" w:space="60"/><w:col w:w="400"/></w:cols></w:sectPr></w:pPr>
<w:sdt><w:sdtPr><w:alias w:val="Account"/><w:lock w:val="contentLocked"/><w:id w:val="-33"/><w:tag w:val="Dept"/></w:sdtPr><w:sdtContent><w:r><w:t>Locked</w:t></w:r></w:sdtContent></w:sdt></w:p>
<w:p><w:pPr><w:numPr><w:ilvl w:val="1"/><w:numId w:val="7"/></w:numPr></w:pPr></w:p>
<w:p><w:pPr><w:numPr><w:numId w:val="8"/></w:numPr></w:pPr></w:p>
<w:p><w:pPr><w:numPr><w:numId w:val="7"/></w:numPr></w:pPr></w:p>
<w:p><w:pPr><w:numPr><w:ilvl w:val="1"/><w:numId w:val="7"/></w:numPr></w:pPr></w:p>
<w:tbl><w:tr><w:tc><w:p><w:r/></w:p></w:tc></w:tr></w:tbl>
<w:sectPr><w:footerReference w:type="first" r:id="footer"/><w:cols w:num="1" w:space="40"/></w:sectPr>"#;

type Parts = BTreeMap<String, String>;

fn parts() -> Parts {
    let mut files: Parts = support::base_parts()
        .into_iter()
        .map(|(k, v)| (k, String::from_utf8(v).unwrap()))
        .collect();
    files.insert(DOC.into(), support::wrap_document(BODY));
    files.insert(
        STYLE.into(),
        format!(r#"<w:styles xmlns:w="{WML}">{STYLES}</w:styles>"#),
    );
    files.insert(NUM.into(),format!(r#"<w:numbering xmlns:w="{WML}" xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">{LEVELS}</w:numbering>"#));
    for (part, kind, root) in [
        ("header1", "header", "hdr"),
        ("footer1", "footer", "ftr"),
        ("numbering", "numbering", ""),
    ] {
        if !root.is_empty() {
            files.insert(
                format!("word/{part}.xml"),
                format!(r#"<w:{root} xmlns:w="{WML}"><w:p/></w:{root}>"#),
            );
        }
        replace(
            &mut files,
            TYPES,
            "</Types>",
            &format!(
                r#"<Override PartName="/word/{part}.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.{kind}+xml"/></Types>"#
            ),
        );
        replace(
            &mut files,
            RELS,
            "</Relationships>",
            &format!(
                r#"<Relationship Id="{kind}" Type="{REL}/{kind}" Target="{part}.xml"/></Relationships>"#
            ),
        );
    }
    files
}

fn replace(files: &mut Parts, key: &str, from: &str, to: &str) {
    let value = files.get_mut(key).unwrap();
    assert!(value.contains(from), "{from}");
    *value = value.replacen(from, to, 1);
}

fn package(files: Parts) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .last_modified_time(DateTime::from_date_and_time(2024, 6, 15, 0, 0, 0).unwrap());
    for (path, xml) in files {
        zip.start_file(path, opts).unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn changed(key: &str, from: &str, to: &str) -> Vec<u8> {
    let mut files = parts();
    replace(&mut files, key, from, to);
    package(files)
}

fn counters(doc: &TemplateDocument) -> Vec<u32> {
    doc.structure()
        .paragraphs
        .iter()
        .filter_map(|p| p.list.as_ref())
        .map(|l| l.counters[l.level as usize].unwrap())
        .collect()
}

#[test]
fn three_level_restart_thresholds_clear_snapshots_before_the_next_item() {
    for (restart, levels, expected, after_root) in [
        (None, &[0, 1, 2, 2, 0, 2][..], &[1, 1, 6, 7, 2, 6][..], None),
        (
            Some(0),
            &[0, 1, 2, 1, 2, 0, 2],
            &[1, 1, 6, 2, 7, 2, 8],
            Some(7),
        ),
        (
            Some(1),
            &[0, 1, 2, 1, 2, 0, 2],
            &[1, 1, 6, 2, 7, 2, 6],
            None,
        ),
    ] {
        let restart = restart
            .map(|v| format!("<w:lvlRestart w:val='{v}'/>"))
            .unwrap_or_default();
        let mut files = parts();
        replace(
            &mut files,
            NUM,
            "</w:abstractNum>",
            &format!("<w:lvl w:ilvl='2'><w:start w:val='6'/>{restart}</w:lvl></w:abstractNum>"),
        );
        let body = levels
            .iter()
            .map(|level| {
                format!(
                    "<w:p><w:pPr><w:numPr><w:ilvl w:val='{level}'/>\
                     <w:numId w:val='8'/></w:numPr></w:pPr></w:p>"
                )
            })
            .collect::<String>();
        files.insert(DOC.into(), support::wrap_document(&body));
        let doc = TemplateDocument::open(&package(files)).unwrap();
        let snapshot = doc.structure().paragraphs[levels.len() - 2]
            .list
            .as_ref()
            .unwrap();
        assert_eq!(snapshot.level, 0);
        assert_eq!(snapshot.counters[2], after_root, "{restart}");
        assert_eq!(counters(&doc), expected, "{restart}");
    }
}

#[test]
fn template_import_rejects_ambiguous_package_bindings_atomically() {
    let original = package(parts());
    let mut doc = TemplateDocument::open(&original).unwrap();
    let duplicate = format!(
        r#"<Relationship Id="second" Type="{REL}/officeDocument" Target="/word/document.xml"/></Relationships>"#
    );
    for (part, from, to) in [
        ("_rels/.rels", "</Relationships>", duplicate.as_str()),
        ("_rels/.rels", "rId1", "main id"),
        (
            RELS,
            "Target=",
            "xmlns:x='urn:other' x:Target='styles.xml' Target=",
        ),
        (
            TYPES,
            "PartName=",
            "xmlns:x='urn:other' x:PartName='/word/document.xml' PartName=",
        ),
    ] {
        let donor = changed(part, from, to);
        assert!(doc.apply(Change::Template(&donor)).is_err(), "{to}");
        assert_eq!(doc.save(), original);
        assert!(!doc.undo().unwrap());
    }
}

#[test]
fn every_relationship_attribute_requires_a_word_reference() {
    for (from, to) in [
        ("r:id=\"header\"", "r:id='header' r:embed='lost'"),
        ("r:id=\"footer\"", "r:id='footer' r:link='lost'"),
        (
            "<w:headerReference",
            "<x:headerReference xmlns:x='urn:other'",
        ),
        (
            "<w:footerReference",
            "<x:footerReference xmlns:x='urn:other'",
        ),
    ] {
        assert!(
            matches!(
                TemplateDocument::open(&changed(DOC, from, to)),
                Err(Error::Missing {
                    kind: "relationship",
                    ..
                })
            ),
            "{to}"
        );
    }
}

#[test]
fn text_does_not_consume_xml_header_limits() {
    let input = changed(DOC, "Report", &"xmlns=value ".repeat(300));
    assert_eq!(TemplateDocument::open(&input).unwrap().save(), input);
    let attrs = (0..129).map(|i| format!(" a{i}='0'")).collect::<String>();
    let declarations = (0..257)
        .map(|i| format!("<w:t xmlns:p{i}='urn:test'/>"))
        .collect::<String>();
    for markup in [
        format!("<w:t{attrs}/>"),
        format!("<w:t marker='>'{attrs}/>"),
        declarations,
    ] {
        assert_eq!(
            TemplateDocument::open(&changed(DOC, "<w:t>Report</w:t>", &markup)).unwrap_err(),
            Error::Limit("XML attributes")
        );
    }
}

#[test]
fn foreign_attributes_do_not_mask_word_toggles() {
    let input = changed(
        DOC,
        "<w:rStyle w:val=\"Em\"/>",
        "<w:b w14:foo='1'/><w:i w14:foo='1' w:val='0'/>",
    );
    let doc = TemplateDocument::open(&input).unwrap();
    let run = doc.effective(0, Some(0)).unwrap();
    assert_eq!(run["rPr.b"], "1");
    assert_eq!(run["rPr.i"], "0");
}

#[test]
fn cascade_and_switch_are_previewable_and_reversible() {
    let original = package(parts());
    let mut doc = TemplateDocument::open(&original).unwrap();
    assert_eq!(doc.save(), original);
    assert!(!doc.undo().unwrap());
    let styles = doc.styles();
    assert_eq!(
        styles.chain(Kind::Paragraph, Some("Title")).unwrap(),
        ["Body", "Title"]
    );
    assert_eq!(styles.definitions["Title"].next.as_deref(), Some("Body"));
    assert_eq!(styles.definitions["Em"].link.as_deref(), Some("Title"));
    assert_eq!(
        styles
            .resolve(Kind::Numbering, None, &Formatting::new())
            .unwrap()["numPr.numId"],
        "7"
    );
    assert_eq!(doc.effective(6, None).unwrap()["tblPr.tblW.w"], "2000");
    let formatted = doc.effective(0, Some(0)).unwrap();
    for (key, val) in [
        ("rPr.sz", "36"),
        ("rPr.b", "0"),
        ("rPr.i", "1"),
        ("rPr.color", "000000"),
        ("rPr.rFonts.ascii", "Book"),
        ("pPr.spacing.before", "80"),
        ("pPr.spacing.after", "120"),
        ("pPr.jc", "center"),
        ("pPr.ind.left", "360"),
    ] {
        assert_eq!(formatted[key], val);
    }
    assert!(doc.effective(99, None).is_err());
    assert!(doc.effective(0, Some(5)).is_err());
    let mut donor = parts();
    replace(&mut donor, TYPES, "document.main+xml", "template.main+xml");
    replace(&mut donor, STYLE, "001122", "123456");
    replace(&mut donor, DOC, "Report", "Never transfer");
    let template = package(donor);
    let candidate = doc.preview(Change::Template(&template)).unwrap();
    assert_eq!(
        candidate.effective(0, Some(1)).unwrap()["rPr.color"],
        "123456"
    );
    assert_eq!(doc.effective(0, Some(1)).unwrap()["rPr.color"], "001122");
    doc.apply(Change::Template(&template)).unwrap();
    assert_eq!(candidate.save(), doc.save());
    let mut expected = unzip(&original);
    expected.insert(STYLE.into(), unzip(&template)[STYLE].clone());
    assert_eq!(unzip(&doc.save()), expected);
    assert_eq!(doc.effective(0, Some(0)).unwrap(), formatted);
    assert!(doc.undo().unwrap());
    assert_eq!(doc.save(), original);
}

#[test]
fn overrides_preserve_siblings_locks_and_undo_history() {
    let original = package(parts());
    let mut doc = TemplateDocument::open(&original).unwrap();
    let run = Target::Run {
        paragraph: 0,
        run: 0,
    };
    let plain = Target::Run {
        paragraph: 0,
        run: 1,
    };
    for change in [
        Change::FontSize {
            target: Target::Style("Title"),
            half_points: 42,
        },
        Change::Bold {
            target: run,
            value: true,
        },
        Change::FontSize {
            target: run,
            half_points: 22,
        },
        Change::Bold {
            target: plain,
            value: false,
        },
        Change::Bold {
            target: Target::Style("Default"),
            value: true,
        },
        Change::Bold {
            target: Target::Style("Grid"),
            value: true,
        },
        Change::Bold {
            target: Target::Run {
                paragraph: 6,
                run: 0,
            },
            value: true,
        },
    ] {
        doc.apply(change).unwrap();
    }
    let saved = doc.save();
    let reopened = TemplateDocument::open(&saved).unwrap();
    assert_eq!(reopened.effective(0, Some(0)).unwrap()["rPr.sz"], "22");
    assert_eq!(reopened.effective(0, Some(0)).unwrap()["rPr.b"], "1");
    assert_eq!(reopened.effective(0, Some(1)).unwrap()["rPr.sz"], "42");
    assert_eq!(reopened.effective(0, Some(1)).unwrap()["rPr.b"], "0");
    assert_eq!(reopened.effective(6, Some(0)).unwrap()["rPr.b"], "1");
    assert_eq!(
        doc.apply(Change::Bold {
            target: Target::Run {
                paragraph: 1,
                run: 0
            },
            value: true
        }),
        Err(Error::Locked)
    );
    for change in [
        Change::FontSize {
            target: run,
            half_points: 0,
        },
        Change::Bold {
            target: Target::Style("absent"),
            value: true,
        },
        Change::Bold {
            target: Target::Run {
                paragraph: 0,
                run: 55,
            },
            value: false,
        },
        Change::SectionBreak {
            section: 0,
            kind: "bad",
        },
        Change::EqualColumns {
            section: 0,
            count: 3,
            space: 1,
        },
        Change::EqualColumns {
            section: 1,
            count: 0,
            space: 1,
        },
        Change::ListStart {
            num_id: 8,
            level: 9,
            start: 1,
        },
    ] {
        assert!(doc.apply(change).is_err());
        assert_eq!(doc.save(), saved);
    }
    for _ in 0..7 {
        assert!(doc.undo().unwrap());
    }
    assert_eq!(doc.save(), original);
}

#[test]
fn sections_lists_and_controls_survive_edits_and_reopen() {
    let mut doc = TemplateDocument::open(&package(parts())).unwrap();
    let s = doc.structure();
    assert_eq!(s.sections[0].paragraphs, 0..2);
    assert_eq!(s.sections[1].paragraphs, 2..7);
    assert_eq!(s.sections[0].headers["default"], "header");
    assert_eq!(s.sections[1].footers["first"], "footer");
    assert_eq!(s.sections[0].margins["top"], -10);
    let c = s.sections[0].columns.as_ref().unwrap();
    assert!(c.separator);
    assert_eq!(c.widths, [(500, Some(60)), (400, None)]);
    let control = &s.controls[0];
    assert_eq!((control.id, control.section), (-33, 0));
    assert_eq!(control.tag.as_deref(), Some("Dept"));
    assert_eq!(control.alias.as_deref(), Some("Account"));
    assert_eq!(control.lock.as_deref(), Some("contentLocked"));
    assert_eq!(
        doc.numbering().level(7, 1).unwrap().format.as_deref(),
        Some("lowerLetter")
    );
    assert_eq!(counters(&doc), [1, 4, 5, 1, 2, 4]);
    for change in [
        Change::ListStart {
            num_id: 7,
            level: 1,
            start: 20,
        },
        Change::ListStart {
            num_id: 8,
            level: 0,
            start: 3,
        },
        Change::SectionBreak {
            section: 1,
            kind: "evenPage",
        },
        Change::SectionBreak {
            section: 0,
            kind: "nextColumn",
        },
        Change::EqualColumns {
            section: 1,
            count: 3,
            space: 120,
        },
    ] {
        doc.apply(change).unwrap();
    }
    let reopened = TemplateDocument::open(&doc.save()).unwrap();
    assert_eq!(doc.structure(), reopened.structure());
    assert_eq!(doc.numbering(), reopened.numbering());
    assert_eq!(counters(&reopened), [1, 20, 21, 3, 2, 20]);
    let sections = &reopened.structure().sections;
    assert_eq!(sections[1].columns.as_ref().unwrap().count, 3);
    assert_eq!(sections[0].break_type.as_deref(), Some("nextColumn"));
    assert_eq!(sections[1].break_type.as_deref(), Some("evenPage"));
    let restarted = changed(
        NUM,
        "<w:abstractNum ",
        r#"<w:abstractNum w15:restartNumberingAfterBreak="1" "#,
    );
    assert_eq!(
        counters(&TemplateDocument::open(&restarted).unwrap()),
        [1, 4, 4, 1, 1, 4]
    );
}

#[test]
fn untrusted_packages_are_inert_even_off_the_import_path() {
    let original = package(parts());
    let mut doc = TemplateDocument::open(&original).unwrap();
    for (key, from, to) in [
        (TYPES, "document.main+xml", "macroEnabled.main+xml"),
        (TYPES, "application/xml", "application/javascript"),
        (RELS, "Target=", "TargetMode='External' Target="),
        (RELS, "styles.xml", "https://invalid.example/styles.xml"),
        (
            RELS,
            "relationships/styles",
            "relationships/attachedTemplate",
        ),
        (RELS, "rId2", "rId1"),
        (
            SETTINGS,
            "</w:settings>",
            "<w:attachedTemplate/></w:settings>",
        ),
        (
            SETTINGS,
            "</w:settings>",
            "<w:writeProtection/></w:settings>",
        ),
        (DOC, "Report", "<w:instrText>DDE</w:instrText>"),
        (DOC, "Report", "<w:object/>"),
        (STYLE, "<w:b/>", "<w:b onclick='x'/>"),
        (STYLE, "<w:b/>", "<w:b w:val='javascript:run()'/>"),
        (
            "word/footer1.xml",
            "<w:p/>",
            "<x:ScRIpt xmlns:x='urn:foreign'/>",
        ),
        (
            "word/header1.xml",
            "<w:p/>",
            "<?xml-stylesheet href='file:///never'?>",
        ),
        (
            STYLE,
            "<w:styles",
            "<!DOCTYPE x [<!ENTITY x 'abc'>]><w:styles",
        ),
        (DOC, "Report", "<w:binData/>"),
    ] {
        let input = changed(key, from, to);
        assert!(doc.apply(Change::Template(&input)).is_err(), "{to}");
        assert_eq!(doc.save(), original);
    }
    for extra in [
        "word/vbaProject.bin",
        "word/activeX/activeX1.xml",
        "word/_rels/settings.xml.rels",
        "word/embeddings/a.js",
        "word/stylesWithEffects.xml",
        "word/unknown.xml",
        "../escape",
    ] {
        let mut files = parts();
        files.insert(extra.into(), "<opaque/>".into());
        let donor = package(files);
        assert!(doc.apply(Change::Template(&donor)).is_err(), "{extra}");
        assert_eq!(doc.save(), original);
        assert_eq!(unzip(&donor)[extra], b"<opaque/>");
    }
    assert!(!doc.undo().unwrap());
}

#[test]
fn missing_dependencies_leave_both_inputs_available_for_recovery() {
    let original = package(parts());
    let mut doc = TemplateDocument::open(&original).unwrap();
    for (key, from, to, kind, id) in [
        (
            STYLE,
            "basedOn w:val=\"Body\"",
            "basedOn w:val=\"Gone\"",
            "style",
            "Gone",
        ),
        (
            STYLE,
            "link w:val=\"Em\"",
            "link w:val=\"Gone\"",
            "style",
            "Gone",
        ),
        (
            DOC,
            "r:id=\"footer\"",
            "r:id=\"gone\"",
            "header/footer",
            "gone",
        ),
        (
            DOC,
            "numId w:val=\"7\"",
            "numId w:val=\"999\"",
            "numId",
            "999",
        ),
        (DOC, "ilvl w:val=\"0\"", "ilvl w:val=\"5\"", "level", "5"),
        (
            NUM,
            "abstractNumId w:val=\"2\"",
            "abstractNumId w:val=\"3\"",
            "abstractNum",
            "3",
        ),
        (
            STYLE,
            "001122\"",
            "001122\" w:themeColor=\"accent1\"",
            "part",
            "word/theme/theme1.xml",
        ),
    ] {
        let donor = changed(key, from, to);
        assert_eq!(
            doc.apply(Change::Template(&donor)),
            Err(Error::Missing {
                kind,
                id: id.into()
            })
        );
        assert_eq!(doc.save(), original);
    }
    for file in [STYLE, NUM, "word/footer1.xml"] {
        let mut files = parts();
        files.remove(file);
        assert_eq!(
            doc.apply(Change::Template(&package(files))),
            Err(Error::Missing {
                kind: "part",
                id: file.into()
            })
        );
    }
    let mismatch = changed(NUM, "decimal", "upperRoman");
    assert_eq!(
        doc.apply(Change::Template(&mismatch)),
        Err(Error::Invalid("numbering mismatch"))
    );
    // Valid donor in isolation, but replacing definitions would orphan a target run.
    let mut files = parts();
    for path in [DOC, STYLE] {
        let text = files.get_mut(path).unwrap();
        *text = text.replace("\"Em\"", "\"Other\"");
    }
    let donor = package(files);
    assert!(TemplateDocument::open(&donor).is_ok());
    assert_eq!(
        doc.apply(Change::Template(&donor)),
        Err(Error::Missing {
            kind: "style",
            id: "Em".into()
        })
    );
    assert_eq!(doc.save(), original);
}

#[test]
fn template_switch_cannot_orphan_abstract_numbering_style_links() -> Result<(), Error> {
    let original = changed(NUM, "<w:lvl ", "<w:styleLink w:val='List'/><w:lvl ");
    let mut doc = TemplateDocument::open(&original)?;
    let mut donor = parts();
    replace(&mut donor, STYLE, r#"w:styleId="List""#, "w:styleId='Alt'");
    replace(
        &mut donor,
        STYLE,
        r#"<w:numPr><w:numId w:val="7"/></w:numPr>"#,
        "",
    );
    let donor = package(donor);
    TemplateDocument::open(&donor)?;
    assert_eq!(
        doc.apply(Change::Template(&donor)),
        Err(Error::Missing {
            kind: "style",
            id: "List".into()
        })
    );
    assert_eq!(doc.save(), original);
    assert!(!doc.undo()?);
    Ok(())
}

#[test]
fn template_switch_cannot_orphan_settings_styles() -> Result<(), Error> {
    let donor = package(parts());
    TemplateDocument::open(&donor)?;
    for (setting, kind) in [
        ("defaultTableStyle", "table"),
        ("clickAndTypeStyle", "paragraph"),
    ] {
        let mut files = parts();
        files.insert(
            SETTINGS.into(),
            support::settings_xml(&format!("<w:{setting} w:val='Custom'/>")),
        );
        replace(
            &mut files,
            STYLE,
            "</w:styles>",
            &format!("<w:style w:type='{kind}' w:styleId='Custom'/></w:styles>"),
        );
        let original = package(files);
        let mut doc = TemplateDocument::open(&original)?;
        assert_eq!(
            doc.apply(Change::Template(&donor)),
            Err(Error::Missing {
                kind: "style",
                id: "Custom".into()
            })
        );
        assert_eq!(doc.save(), original);
        assert!(!doc.undo()?);
    }
    Ok(())
}

#[test]
fn template_switch_cannot_orphan_control_character_styles() -> Result<(), Error> {
    let mut files = parts();
    replace(
        &mut files,
        STYLE,
        "</w:styles>",
        "<w:style w:type='character' w:styleId='Placeholder'/></w:styles>",
    );
    replace(
        &mut files,
        DOC,
        "<w:sdtPr>",
        "<w:sdtPr><w:rPr><w:rStyle w:val='Placeholder'/></w:rPr>",
    );
    let original = package(files);
    let mut doc = TemplateDocument::open(&original)?;
    let donor = package(parts());
    TemplateDocument::open(&donor)?;
    assert_eq!(
        doc.apply(Change::Template(&donor)),
        Err(Error::Missing {
            kind: "style",
            id: "Placeholder".into()
        })
    );
    assert_eq!(doc.save(), original);
    assert!(!doc.undo()?);
    Ok(())
}

#[test]
fn template_switch_cannot_orphan_numbering_character_styles() -> Result<(), Error> {
    let mut files = parts();
    replace(
        &mut files,
        STYLE,
        "</w:styles>",
        "<w:style w:type='character' w:styleId='Bullet'/></w:styles>",
    );
    replace(
        &mut files,
        NUM,
        "</w:lvl>",
        "<w:rPr><w:rStyle w:val='Bullet'/></w:rPr></w:lvl>",
    );
    let original = package(files);
    let mut doc = TemplateDocument::open(&original)?;
    let donor = changed(STYLE, r#"<w:numPr><w:numId w:val="7"/></w:numPr>"#, "");
    TemplateDocument::open(&donor)?;
    assert_eq!(
        doc.apply(Change::Template(&donor)),
        Err(Error::Missing {
            kind: "style",
            id: "Bullet".into()
        })
    );
    assert_eq!(doc.save(), original);
    assert!(!doc.undo()?);
    Ok(())
}

#[test]
fn corrupt_or_excessive_inputs_are_refused() {
    let cycle = changed(
        STYLE,
        "<w:pPr><w:jc",
        "<w:basedOn w:val='Title'/><w:pPr><w:jc",
    );
    assert!(matches!(
        TemplateDocument::open(&cycle),
        Err(Error::InheritanceCycle(_))
    ));
    let chain = (1..=32)
        .map(|i| {
            format!(
                "<w:style w:type='paragraph' w:styleId='S{i}'><w:basedOn w:val='S{}'/></w:style>",
                i - 1
            )
        })
        .collect::<String>();
    let deep = changed(
        STYLE,
        "</w:styles>",
        &format!("<w:style w:type='paragraph' w:styleId='S0'/>{chain}</w:styles>"),
    );
    assert_eq!(
        TemplateDocument::open(&deep).unwrap_err(),
        Error::Limit("basedOn")
    );
    for (key, from, to) in [
        (STYLE, "<w:b/>", "<w:b/><w:b/>"),
        (STYLE, "<w:b/>", "<w:b/><w:b w:val='1'/>"),
        (STYLE, "<w:b/>", "<w:rPr/><w:rPr/> <w:b/><w:b/>"),
        (STYLE, "styleId=\"Em\"", "styleId=\"Title\""),
        (STYLE, "type=\"numbering\"", "type='invalid'"),
        (STYLE, "styleId=\"Title\"", "w:bad='0'"),
        (STYLE, "styleId=\"Title\"", "styleId='Title' w:default='1'"),
        (STYLE, "w:default=\"1\"", "w:default='bogus'"),
        (STYLE, "<w:tblPr>", "<w:link w:val='Body'/><w:tblPr>"),
        (STYLE, "basedOn w:val=\"Body\"", "basedOn w:val='Em'"),
        (STYLE, "<w:next", "<w:next w:val='Body'/><w:next"),
        (NUM, "<w:lvl ", "<w:numStyleLink w:val='List'/><w:lvl "),
        (NUM, "<w:lvl ", "<w:lvl w:ilvl='0'/><w:lvl "),
        (NUM, "w:ilvl=\"0\"", "w:ilvl='9'"),
        (NUM, "<w:lvlRestart w:val=\"1\"", "<w:lvlRestart w:val='2'"),
        (NUM, "numId=\"8\"", "numId='7'"),
        (
            NUM,
            "<w:lvlOverride ",
            "<w:lvlOverride w:ilvl='2'/><w:lvlOverride ",
        ),
        (
            NUM,
            "<w:abstractNum ",
            "<w:abstractNum w:abstractNumId='0'/><w:abstractNum ",
        ),
        (
            NUM,
            "<w:startOverride w:val=\"4\"",
            "<w:startOverride w:val='4294967295'",
        ),
        (DOC, "<w:p>", "<w:p><w:p/>"),
        (DOC, "<w:p>", "<w:r/><w:p>"),
        (DOC, "<w:p>", "<w:sectPr/><w:p>"),
        (DOC, "<w:p>", "<w:p><w:sectPr/>"),
        (DOC, "<w:p>", "<w:p><w:r><w:pPr><w:sectPr/></w:pPr></w:r>"),
        (DOC, "continuous", "unknown"),
        (DOC, "w:left=\"600\"", "w:left='-1'"),
        (DOC, "w:num=\"2\"", "w:num='3'"),
        (DOC, "w:w=\"500\"", "w:w='0'"),
        (DOC, "contentLocked", "bad"),
        (
            DOC,
            "<w:sdt>",
            "<w:sdt><w:sdtPr><w:id w:val='-33'/></w:sdtPr><w:sdtContent/></w:sdt><w:sdt>",
        ),
        (DOC, "r:id=\"header\"", "r:id='footer'"),
        (DOC, "w:val=\"7\"", "w:val='-1'"),
        ("word/header1.xml", "w:hdr", "w:bogus"),
        (
            TYPES,
            "</Types>",
            "<Default Extension='rels' ContentType='application/xml'/></Types>",
        ),
        (
            TYPES,
            "</Types>",
            "<Override PartName='/word/styles.xml' ContentType='a'/></Types>",
        ),
    ] {
        assert!(
            TemplateDocument::open(&changed(key, from, to)).is_err(),
            "{from} -> {to}"
        );
    }
    let deep_xml = format!("{}{}", "<w:x>".repeat(65), "</w:x>".repeat(65));
    for data in [deep_xml, "x".repeat(8 * 1024 * 1024)] {
        assert!(TemplateDocument::open(&changed(DOC, "Report", &data)).is_err());
    }
    let huge =
        support::raw_stored_zip_with_uncompressed_sizes(&[(DOC.into(), vec![], 80 * 1024 * 1024)]);
    assert!(TemplateDocument::open(&huge).is_err());
    let entries = vec![(DOC.into(), vec![]); 513];
    for bytes in [
        support::raw_stored_zip(&entries),
        support::raw_stored_zip(&entries[..2]),
        vec![0; 33 * 1024 * 1024],
        vec![],
    ] {
        assert!(matches!(
            TemplateDocument::open(&bytes),
            Err(Error::Open(_))
        ));
    }
}

#[test]
fn implicit_sections_bounded_undo_and_nonstandard_prefixes() {
    let mut files = parts();
    files.insert(DOC.into(),support::wrap_document("<w:sdt><w:sdtPr><w:id w:val='2'/></w:sdtPr><w:sdtContent><w:p><w:r><w:rPr/><w:t>Text</w:t></w:r></w:p></w:sdtContent></w:sdt>").replace("w:","other:").replace("xmlns:w=","xmlns:other="));
    let mut doc = TemplateDocument::open(&package(files)).unwrap();
    assert_eq!(doc.structure().sections[0].paragraphs, 0..1);
    doc.apply(Change::EqualColumns {
        section: 0,
        count: 2,
        space: 80,
    })
    .unwrap();
    assert_eq!(
        doc.structure().sections[0].columns.as_ref().unwrap().count,
        2
    );
    assert!(doc
        .apply(Change::EqualColumns {
            section: 1,
            count: 2,
            space: 80
        })
        .is_err());
    for i in 1..=10 {
        doc.apply(Change::FontSize {
            target: Target::Run {
                paragraph: 0,
                run: 0,
            },
            half_points: i,
        })
        .unwrap();
        assert_eq!(doc.effective(0, Some(0)).unwrap()["rPr.sz"], i.to_string());
    }
    for _ in 0..8 {
        assert!(doc.undo().unwrap());
    }
    assert!(!doc.undo().unwrap());
    assert_eq!(doc.effective(0, Some(0)).unwrap()["rPr.sz"], "2");
}

#[test]
fn table_overrides_and_header_only_dependencies() {
    let mut files = parts();
    replace(&mut files,DOC,"<w:tbl>","<w:tbl><w:tblPr><w:tblStyle w:val='Grid'/><w:tblW w:w='700'/><w:tblBorders><w:top/></w:tblBorders></w:tblPr>");
    replace(
        &mut files,
        STYLE,
        "</w:styles>",
        "<w:style w:type='character' w:styleId='Heading'/></w:styles>",
    );
    replace(&mut files,"word/header1.xml","<w:p/>","<w:tbl><w:tblPr><w:tblStyle w:val='Grid'/></w:tblPr><w:tr><w:tc><w:p><w:pPr><w:pStyle w:val='Body'/></w:pPr><w:r><w:rPr><w:rStyle w:val='Heading'/></w:rPr></w:r></w:p></w:tc></w:tr></w:tbl>");
    let original = package(files);
    let mut doc = TemplateDocument::open(&original).unwrap();
    let table = doc.effective(6, None).unwrap();
    assert_eq!(table["tblPr.tblW.w"], "700");
    assert_eq!(table["tblPr.tblW.type"], "dxa");
    assert_eq!(
        doc.apply(Change::Template(&package(parts()))),
        Err(Error::Missing {
            kind: "style",
            id: "Heading".into()
        })
    );
    assert_eq!(doc.save(), original);
}

#[test]
fn missing_bindings_and_malformed_manifests_are_diagnostic() {
    for (key,from,to) in [
        (DOC,"<w:sdtPr>","<w:sdtPr><w:dataBinding w:storeItemID='abc'/>"),
        (STYLE,"<w:b/>","<w:b w:val='invalid'/>"),
        (STYLE,"<w:b/>","<w:b/><w:b/>"),
        (STYLE,"<w:b/>","<w:foreign xmlns:r='http://schemas.openxmlformats.org/officeDocument/2006/relationships' r:id='lost'/>"),
        (DOC,"<w:ilvl w:val=\"0\"","<w:ilvl w:val='9'"),
        (DOC,"</w:body>","<w:p/></w:body>"),
        (DOC,"<w:p>","<w:p><w:pPr><w:numPr/><w:numPr/></w:pPr>"),
        (TYPES,"content-types","unexpected"),
        (RELS,"package/2006/relationships","package/2006/other"),
    ] {
        assert!(TemplateDocument::open(&changed(key,from,to)).is_err(),"{to}");
    }
    for key in [DOC, NUM, STYLE, "word/header1.xml"] {
        let mut files = parts();
        files.insert(key.into(), "<wrong/>".into());
        assert!(TemplateDocument::open(&package(files)).is_err());
    }
    for name in ["styles", "numbering"] {
        let mut files = parts();
        let rels = files.get_mut(RELS).unwrap();
        let loc = rels.find(&format!("Target=\"{name}.xml\"")).unwrap();
        let start = rels[..loc].rfind("<Relationship ").unwrap();
        let end = loc + rels[loc..].find("/>").unwrap() + 2;
        rels.replace_range(start..end, "");
        assert!(matches!(
            TemplateDocument::open(&package(files)),
            Err(Error::Missing {
                kind: "relationship",
                ..
            })
        ));
    }
    let mut files = parts();
    files.insert(
        "word/header2.xml".into(),
        format!(r#"<w:hdr xmlns:w="{WML}"/>"#),
    );
    assert!(matches!(
        TemplateDocument::open(&package(files)),
        Err(Error::Missing {
            kind: "content type",
            ..
        })
    ));
}

fn themed_parts(fonts: &str) -> Parts {
    let mut files = parts();
    files.insert(
        THEME.into(),
        format!("<a:theme xmlns:a='{DRAWING}' name='Synthetic'>{fonts}</a:theme>"),
    );
    replace(&mut files,RELS,"</Relationships>",&format!("<Relationship Id='theme' Type='{REL}/theme' Target='/word/theme/theme1.xml'/></Relationships>"));
    replace(&mut files,TYPES,"</Types>","<Override PartName='/word/theme/theme1.xml' ContentType='application/vnd.openxmlformats-officedocument.theme+xml'/></Types>");
    files
}

#[test]
fn script_is_only_a_font_tag_in_a_drawingml_theme() {
    let fonts =
        "<a:font script='Hans' typeface='SimSun'/><a:font script='Jpan' typeface='Meiryo'/>";
    let original = package(themed_parts(fonts));
    let mut doc = TemplateDocument::open(&original).unwrap();
    for invalid in [
        "<a:font script='Han'/>",
        "<a:font script='Hans1'/>",
        "<a:font script='Ha12'/>",
        "<a:font script='Hän'/>",
        "<a:font a:script='Hans'/>",
        "<a:font Script='Hans'/>",
        "<font script='Hans'/>",
        "<a:latin script='Hans'/>",
        "<a:font script='Hans' onclick='x'/>",
    ] {
        assert!(
            matches!(
                doc.apply(Change::Template(&package(themed_parts(invalid)))),
                Err(Error::UnsafePart(_))
            ),
            "{invalid}"
        );
    }
    let other = changed(
        STYLE,
        "<w:b/>",
        &format!("<a:font xmlns:a='{DRAWING}' script='Hans'/>"),
    );
    assert!(matches!(
        doc.apply(Change::Template(&other)),
        Err(Error::UnsafePart(_))
    ));
    assert_eq!(doc.save(), original);
}

#[test]
fn compatible_theme_and_inherited_numbering() {
    let mut files = themed_parts("<a:font script='Hans' typeface='SimSun'/>");
    let mut doc = TemplateDocument::open(&package(files.clone())).unwrap();
    replace(
        &mut files,
        STYLE,
        "<w:color ",
        "<w:color w:themeColor='accent1' ",
    );
    replace(
        &mut files,
        STYLE,
        "<w:pPr><w:jc",
        "<w:pPr><w:numPr><w:ilvl w:val='0'/><w:numId w:val='8'/></w:numPr><w:jc",
    );
    doc.apply(Change::Template(&package(files.clone())))
        .unwrap();
    // Direct list 7 uses its Title level. Only the last paragraph acquires
    // inherited list 8, continuing the earlier independent instance.
    assert_eq!(counters(&doc), [1, 4, 5, 1, 2, 4, 2]);
    assert_eq!(doc.effective(1, None).unwrap()["numPr.ilvl"], "1");
    assert_eq!(doc.effective(6, None).unwrap()["numPr.numId"], "8");
    replace(&mut files, "word/theme/theme1.xml", "Synthetic", "Other");
    let before = doc.save();
    assert_eq!(
        doc.apply(Change::Template(&package(files))),
        Err(Error::Invalid("theme mismatch"))
    );
    assert_eq!(doc.save(), before);
}
