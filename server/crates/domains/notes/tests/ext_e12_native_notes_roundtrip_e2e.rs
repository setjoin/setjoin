//! E12 (#1149) verifies the decoded Setjoin XML projection in memory.
//! Native binary writes and desktop reopen remain unverified.

use setjoin_notes::{
    canonical::TITLE_MAX,
    notebook_import_preflight::{Fallback, Scope},
    onenote_import::{
        self, Classification, ImportLedger, Notebook, Origin, Outcome, Permissions, Reason,
        SourceContent, SourceItem, SourceState,
    },
    onenote_preflight::{preflight, Disposition, Failure, ImportGrant, ImportScope, Quarantine},
    onenote_roundtrip::{
        import_xml, verify_roundtrip, Attachments, Block, Error, Format, Run, MAX_NOTEBOOK_BYTES,
        MAX_PAGE_BYTES,
    },
};
use std::collections::BTreeMap;

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn files() -> Attachments<'static> {
    Attachments::from([
        ("draft".into(), b"abc".as_slice()),
        ("final".into(), b"hello".as_slice()),
    ])
}

fn projection(second_digest: &str) -> String {
    format!(
        concat!(
            "<notebook><title>R&amp;D</title><section><title>Today</title>",
            "<page><title>Log</title>",
            r#"<p style="heading-2"><run style="bold italic">  A&amp;B </run>"#,
            "<run style=\"code_1\">\t東京&#13;\n</run></p>",
            r#"<check checked="false"><run style="">Review</run></check>"#,
            "<table><row><cell>Key</cell><cell>Value</cell></row>",
            "<row><cell>a</cell><cell></cell></row></table>",
            "<attachment><id>draft</id><sha256>{}</sha256></attachment></page>",
            "<page><title>Next</title></page></section>",
            "<section><title>Archive</title><page><title>Log</title>",
            "<attachment><id>draft</id><sha256>{}</sha256></attachment>",
            "</page></section></notebook>"
        ),
        ABC, second_digest
    )
}

#[test]
fn editing_one_log_preserves_run_boundaries_empty_cells_and_the_other_log() -> Result<(), Error> {
    let source = projection(ABC);
    let attachments = files();
    let output = verify_roundtrip(
        source.as_bytes(),
        &attachments,
        Format::SetjoinXml,
        |book| {
            assert_eq!(book.title, "R&D");
            let blocks = &mut book.sections[0].pages[0].blocks;
            let Block::Paragraph { style, runs } = &mut blocks[0] else {
                panic!("missing heading");
            };
            assert_eq!(style.as_str(), "heading-2");
            assert_eq!(runs[0].text, "  A&B ");
            assert_eq!(runs[1].text, "\t東京\r\n");
            runs[0].text.push_str("<v2> & ");
            let Block::Checklist { checked, .. } = &mut blocks[1] else {
                panic!("missing checklist");
            };
            assert!(!*checked);
            *checked = true;
            let Block::Table(rows) = &mut blocks[2] else {
                panic!("missing table");
            };
            assert_eq!(rows[1][1], "");
            rows[1][0] = "x & y".into();
            Ok(())
        },
    )?;
    let expected = source
        .replace("A&amp;B ", "A&amp;B &lt;v2&gt; &amp; ")
        .replace("checked=\"false\"", "checked=\"true\"")
        .replace("<cell>a</cell>", "<cell>x &amp; y</cell>");
    assert_eq!(output, expected.as_bytes());

    let reopened = import_xml(&output, &attachments)?;
    assert_eq!(
        reopened.sections[0].pages[0].blocks[0],
        Block::Paragraph {
            style: "heading-2".into(),
            runs: vec![
                Run {
                    style: "bold italic".into(),
                    text: "  A&B <v2> & ".into()
                },
                Run {
                    style: "code_1".into(),
                    text: "\t東京\r\n".into()
                },
            ],
        }
    );
    assert_eq!(
        verify_roundtrip(&output, &attachments, Format::SetjoinXml, |_| Ok(()))?,
        output
    );
    Ok(())
}

#[test]
fn native_write_is_refused_even_for_a_verified_projection() -> Result<(), Error> {
    let source = projection(ABC);
    let xml = verify_roundtrip(source.as_bytes(), &files(), Format::SetjoinXml, |_| Ok(()))?;
    assert_eq!(xml, source.as_bytes());
    assert_eq!(
        verify_roundtrip(&xml, &files(), Format::NativeOne, |_| panic!("edit ran")),
        Err(Error::UnsupportedNativeOneWrite)
    );
    Ok(())
}

#[test]
fn each_reference_must_match_even_after_the_first_digest_was_cached() {
    let mut corrupted = files();
    corrupted.insert("draft".into(), b"abd".as_slice());
    for (source, attachments, error) in [
        (
            projection(ABC),
            Attachments::new(),
            Error::DanglingAttachment,
        ),
        (projection(ABC), corrupted, Error::DigestMismatch),
        (projection(HELLO), files(), Error::DigestMismatch),
        (
            projection(&ABC.to_uppercase()),
            files(),
            Error::DigestMismatch,
        ),
        (projection(""), files(), Error::DigestMismatch),
    ] {
        assert_eq!(
            verify_roundtrip(source.as_bytes(), &attachments, Format::SetjoinXml, |_| {
                panic!("edit ran before all references were verified")
            }),
            Err(error)
        );
    }
}

#[test]
fn replacing_an_attachment_requires_both_the_new_id_and_its_checksum() -> Result<(), Error> {
    let source = projection(ABC);
    let attachments = files();
    let replace = |key: &str, digest: &str| {
        verify_roundtrip(
            source.as_bytes(),
            &attachments,
            Format::SetjoinXml,
            |book| {
                book.sections[1].pages[0].blocks[0] = Block::Attachment {
                    id: key.into(),
                    sha256: digest.into(),
                };
                Ok(())
            },
        )
    };
    assert_eq!(replace("absent", HELLO), Err(Error::DanglingAttachment));
    assert_eq!(replace("final", ABC), Err(Error::DigestMismatch));
    assert_eq!(replace("draft", HELLO), Err(Error::DigestMismatch));
    let output = replace("final", HELLO)?;
    let reopened = import_xml(&output, &attachments)?;
    for (block, key, digest) in [
        (&reopened.sections[0].pages[0].blocks[3], "draft", ABC),
        (&reopened.sections[1].pages[0].blocks[0], "final", HELLO),
    ] {
        assert_eq!(
            block,
            &Block::Attachment {
                id: key.into(),
                sha256: digest.into()
            }
        );
    }
    Ok(())
}

#[test]
fn unsupported_content_and_ragged_edits_cannot_be_silently_dropped() {
    let source = projection(ABC);
    let extended = source.replacen("</page>", "<ink></ink></page>", 1);
    assert_eq!(
        verify_roundtrip(extended.as_bytes(), &files(), Format::SetjoinXml, |_| {
            panic!("unknown block reached the editor")
        }),
        Err(Error::InvalidXml)
    );
    let edited = verify_roundtrip(source.as_bytes(), &files(), Format::SetjoinXml, |book| {
        let Block::Table(rows) = &mut book.sections[0].pages[0].blocks[2] else {
            panic!("missing table");
        };
        rows.push(vec!["short".into()]);
        Ok(())
    });
    assert_eq!(edited, Err(Error::InvalidTable));
}

#[test]
fn edited_titles_count_characters_and_reject_blank_or_overlong_values() -> Result<(), Error> {
    let source = projection(ABC);
    let rename = |title: &str| {
        verify_roundtrip(source.as_bytes(), &files(), Format::SetjoinXml, |book| {
            book.sections[0].pages[0].title = title.into();
            Ok(())
        })
    };
    let title = "書".repeat(TITLE_MAX);
    let reopened = import_xml(&rename(&title)?, &files())?;
    assert_eq!(reopened.sections[0].pages[0].title, title);
    assert_eq!(reopened.sections[1].pages[0].title, "Log");
    assert_eq!(rename(&format!("{title}!")), Err(Error::InvalidTitle));
    assert_eq!(rename(" \t\n"), Err(Error::InvalidTitle));
    Ok(())
}

#[test]
fn page_and_notebook_limits_include_markup_and_escaped_bytes() -> Result<(), Error> {
    let source = projection(ABC);
    let start = source.find("<page>").unwrap();
    let end = source.find("</page>").unwrap() + "</page>".len();
    let room = MAX_PAGE_BYTES - (end - start);
    let fill = "x".repeat(room - "&amp;".len());
    let exact = source.replacen("Review", &format!("Review{fill}&amp;"), 1);
    let attachments = files();
    let output = verify_roundtrip(exact.as_bytes(), &attachments, Format::SetjoinXml, |_| {
        Ok(())
    })?;
    assert_eq!(output, exact.as_bytes());
    let oversized = exact.replacen("Review", "Review!", 1);
    assert_eq!(
        import_xml(oversized.as_bytes(), &attachments),
        Err(Error::PageTooLarge)
    );
    let over = verify_roundtrip(exact.as_bytes(), &attachments, Format::SetjoinXml, |book| {
        book.sections[0].pages[0].title.push('!');
        Ok(())
    });
    assert_eq!(over, Err(Error::PageTooLarge));
    let mut padded = source.into_bytes();
    padded.resize(MAX_NOTEBOOK_BYTES, b' ');
    assert_eq!(import_xml(&padded, &attachments)?.title, "R&D");
    padded.push(b' ');
    assert_eq!(
        import_xml(&padded, &attachments),
        Err(Error::NotebookTooLarge)
    );
    Ok(())
}

fn item(id: &str, parent: &str, content: SourceContent) -> SourceItem {
    SourceItem {
        id: id.into(),
        parent_id: parent.into(),
        state: SourceState::Readable,
        content,
    }
}

fn projected_inventory() -> Result<Notebook, Error> {
    let xml = concat!(
        "<notebook><title>Lab</title><section><title>Notes</title>",
        r#"<page><title>Log</title><p style=""><run style="">Result</run></p>"#,
        "</page></section></notebook>"
    );
    let files = Attachments::new();
    let output = verify_roundtrip(xml.as_bytes(), &files, Format::SetjoinXml, |_| Ok(()))?;
    assert_eq!(output, xml.as_bytes());
    let reopened = import_xml(&output, &files)?;
    let section = &reopened.sections[0];
    let page = &section.pages[0];
    let Block::Paragraph { runs, .. } = &page.blocks[0] else {
        panic!("missing authored text");
    };
    Ok(Notebook {
        id: "lab".into(),
        origin: Origin::PrivateOriginal,
        title: reopened.title,
        state: SourceState::Readable,
        items: vec![
            item(
                "section",
                "lab",
                SourceContent::Section {
                    title: section.title.clone(),
                },
            ),
            item(
                "page",
                "section",
                SourceContent::Page {
                    title: page.title.clone(),
                    text: runs[0].text.clone(),
                },
            ),
        ],
    })
}

#[test]
fn stable_xml_does_not_clear_losses_in_the_source_inventory() -> Result<(), Error> {
    let mut book = projected_inventory()?;
    let mut sources = Permissions::default();
    sources.private_originals.insert(book.id.clone());
    sources.email_references.insert("message".into());
    let check = |book: &Notebook, batch_id| {
        let scope = ImportScope {
            destination: Scope {
                tenant_id: 7,
                notebook_id: [1; 16],
            },
            owner: 9,
            generation: 1,
            batch_id,
        };
        let grant = ImportGrant {
            scope,
            actor: scope.owner,
            sources: &sources,
            max_item_bytes: 1024,
        };
        preflight(scope, Some(&grant), book, &BTreeMap::new())
    };
    assert_eq!(check(&book, [1; 16]), Ok(()));

    // A granted reference can be planned even though its quotation stays behind.
    book.items.push(item(
        "mail",
        "page",
        SourceContent::EmailReference {
            message_id: "message".into(),
            quoted_text: "Original quotation".into(),
        },
    ));
    let ledger = ImportLedger::default();
    let plan = onenote_import::preflight(&book, &sources, &ledger);
    assert_eq!(plan.outcome, Outcome::Complete);
    assert_eq!(plan.left_at_source().count(), 0);
    let receipt = check(&book, [2; 16]).unwrap_err();
    assert_eq!(receipt.reason(), Failure::Incomplete);
    assert_eq!(
        receipt.items().collect::<Vec<_>>(),
        [
            (1, Disposition::Held),
            (2, Disposition::Held),
            (3, Disposition::Lossy(Fallback::MailReferenceOnly)),
        ]
    );

    book.items
        .push(item("history", "page", SourceContent::RevisionHistory));
    let plan = onenote_import::preflight(&book, &sources, &ledger);
    assert_eq!(plan.outcome, Outcome::Partial);
    assert_eq!(
        plan.left_at_source()
            .map(|d| (d.source_id, d.classification))
            .collect::<Vec<_>>(),
        [(
            "history",
            Classification::PreserveOnly(Reason::HistoryUnsupported)
        )]
    );
    let receipt = check(&book, [3; 16]).unwrap_err();
    assert_eq!(receipt.reason(), Failure::Incomplete);
    assert_eq!(receipt.retained(), book.items.len());
    assert_eq!(receipt.quarantine(), Quarantine::default());
    assert_eq!(
        receipt.items().collect::<Vec<_>>(),
        [
            (1, Disposition::Held),
            (2, Disposition::Lossy(Fallback::PageWithoutUnsupportedItems)),
            (3, Disposition::Lossy(Fallback::MailReferenceOnly)),
            (4, Disposition::Unsupported(Reason::HistoryUnsupported)),
        ]
    );
    Ok(())
}
