#![forbid(unsafe_code)]

use serde_json::json;
use setjoin_notes::{
    audio_marks::{self, AudioError, MediaId, MediaState, NoteAnchor, Recording},
    canonical::NotesError,
    canvas::{self, Content, Layout, Rect, Source},
    export_md_sanitizer as md,
    onenote_import::{
        preflight, Classification, ImportLedger, Notebook, Origin, Outcome, Permissions,
        PlannedContent, Reason, SourceContent, SourceItem, SourceState,
    },
    onenote_roundtrip::{import_xml, verify_roundtrip, Attachments, Block, Error, Format},
    recovery::{
        LiveAccess, PageHistory, PageId, PageKey, Policy, Protection, RecoveryError, Revision,
    },
};
use std::collections::{BTreeMap, HashMap};

const MEDIA: MediaId = [7; 16];

struct Listener {
    notes: BTreeMap<NoteAnchor, String>,
    state: MediaState,
    recording: bool,
}

impl audio_marks::Access for Listener {
    fn visible_text(&self, anchor: NoteAnchor) -> Option<&str> {
        self.notes.get(&anchor).map(String::as_str)
    }

    fn media_state(&self, media: MediaId) -> MediaState {
        if media == MEDIA {
            self.state
        } else {
            MediaState::Missing
        }
    }

    fn has_recording_consent(&self, media: MediaId) -> bool {
        media == MEDIA && self.recording
    }
}

#[test]
fn retroactive_marks_keep_their_offsets_when_access_changes() -> Result<(), AudioError> {
    let copy = NoteAnchor::SharedCopy([1; 16]);
    let mail = NoteAnchor::EmailReference([1; 16]);
    let mut listener = Listener {
        notes: BTreeMap::from([(copy, "Draft".into()), (mail, "Agenda".into())]),
        state: MediaState::Playable,
        recording: true,
    };
    let mut tape = Recording::start(MEDIA, &listener)?;
    tape.capture(2_500, &listener)?;
    tape.mark(copy, &listener)?;
    tape.seek(375, &listener)?;
    tape.mark(mail, &listener)?;
    assert_eq!(tape.mark(copy, &listener), Err(AudioError::AlreadyMarked));
    tape.resume(&listener)?;
    listener.recording = false;
    assert_eq!(
        tape.capture(500, &listener),
        Err(AudioError::RecordingConsentRequired)
    );
    listener.recording = true;
    assert_eq!(tape.capture(500, &listener), Err(AudioError::Paused));
    tape.resume(&listener)?;
    tape.capture(500, &listener)?;

    let mut tape = tape.close().reopen();
    assert_eq!((tape.position_ms(), tape.duration_ms()), (0, 3_000));
    assert_eq!(
        tape.visible_marks(&listener)
            .iter()
            .map(|m| (m.anchor, m.offset_ms))
            .collect::<Vec<_>>(),
        [(mail, 375), (copy, 2_500)]
    );
    listener.notes.remove(&mail);
    listener.notes.insert(copy, "Reviewed".into());
    listener.state = MediaState::Revoked;
    assert_eq!(
        tape.visible_marks(&listener),
        [audio_marks::VisibleMark {
            anchor: copy,
            text: "Reviewed",
            offset_ms: 2_500,
            playback: MediaState::Revoked,
        }]
    );
    assert_eq!(
        tape.seek_to_note(copy, &listener),
        Err(AudioError::MediaRevoked)
    );
    listener.state = MediaState::Playable;
    assert_eq!(
        tape.seek_to_note(mail, &listener),
        Err(AudioError::NoteUnavailable)
    );
    assert_eq!(tape.position_ms(), 0);
    assert_eq!(tape.seek_to_note(copy, &listener)?, 2_500);
    Ok(())
}

#[test]
fn another_actors_unlock_cannot_restore_or_read_a_cached_revision() -> Result<(), RecoveryError> {
    let key = PageKey {
        owner: 1,
        section: [2; 16],
        page: PageId::PrivateOriginal([3; 16]),
    };
    let mut access = LiveAccess {
        key,
        actor: 1,
        protection: Protection::UnlockedFor(1),
        grants: Default::default(),
        policy: Policy::Clear,
        readable_mail: Default::default(),
    };
    let revisions = (1..=2)
        .map(|number| Revision {
            number,
            deleted: false,
            grants: Default::default(),
            policy: Policy::Clear,
            title: format!("Draft {number}"),
            body: json!({
                "type": "doc",
                "content": [{
                    "type": "paragraph",
                    "content": [{"type": "text", "text": "Minutes"}]
                }]
            }),
            attachments: vec![],
            mail_refs: vec![],
        })
        .collect();
    let mut history = PageHistory::load(key, revisions)?;
    assert_eq!(history.cached(&access, 2)?.title, "Draft 2");
    for protection in [Protection::Locked, Protection::UnlockedFor(2)] {
        access.protection = protection;
        assert_eq!(
            history.cached(&access, 2).unwrap_err(),
            RecoveryError::Unavailable
        );
        assert_eq!(
            history.restore(&access, 2, 1),
            Err(RecoveryError::Unavailable)
        );
    }
    access.protection = Protection::UnlockedFor(1);
    assert_eq!(history.restore(&access, 2, 1)?, 3);
    assert_eq!(history.current(&access)?.title, "Draft 1");
    Ok(())
}

fn inventory() -> (Notebook, Permissions) {
    let item = |id: &str, parent: &str, content| SourceItem {
        id: id.into(),
        parent_id: parent.into(),
        state: SourceState::Readable,
        content,
    };
    let book = Notebook {
        id: "book".into(),
        origin: Origin::PrivateOriginal,
        title: "Minutes".into(),
        state: SourceState::Readable,
        items: vec![
            item(
                "section",
                "book",
                SourceContent::Section {
                    title: "Review".into(),
                },
            ),
            item(
                "page",
                "section",
                SourceContent::Page {
                    title: "Decisions".into(),
                    text: " Agreed & signed ".into(),
                },
            ),
            item(
                "file",
                "page",
                SourceContent::Attachment {
                    name: "draft.txt".into(),
                    bytes: b"abc".to_vec(),
                },
            ),
        ],
    };
    let mut grants = Permissions::default();
    grants.private_originals.insert(book.id.clone());
    (book, grants)
}

#[test]
fn committed_section_does_not_authorize_descendants_after_relock() {
    let (mut book, grants) = inventory();
    let mut ledger = ImportLedger::default();
    let initial = preflight(&book, &grants, &ledger);
    assert_eq!(initial.outcome, Outcome::Complete);
    assert_eq!(initial.pending[1].source_id, "section");
    for item in &initial.pending[..2] {
        ledger.record_committed(item);
    }
    for (state, reason) in [
        (SourceState::DrmProtected, Reason::Drm),
        (SourceState::UnknownProtection, Reason::UnknownProtection),
    ] {
        book.items[0].state = state;
        let plan = preflight(&book, &grants, &ledger);
        assert_eq!(plan.outcome, Outcome::Partial);
        assert!(plan.pending.is_empty() && plan.blobs.is_empty());
        let unavailable = Classification::PreserveOnly(Reason::ParentUnavailable);
        assert_eq!(
            plan.left_at_source()
                .map(|d| (d.source_id, d.classification))
                .collect::<Vec<_>>(),
            [
                ("section", Classification::Protected(reason)),
                ("page", unavailable),
                ("file", unavailable)
            ]
        );
    }
    book.state = SourceState::DrmProtected;
    let blocked = preflight(&book, &grants, &ledger);
    assert_eq!(blocked.outcome, Outcome::Blocked);
    assert!(blocked.pending.is_empty() && blocked.blobs.is_empty());
}

const XML: &str = concat!(
    "<notebook><title>Minutes</title><section><title>Review</title>",
    "<page><title>Decisions</title>",
    r#"<p style="body"><run style="bold"> Agreed &amp; signed </run></p>"#,
    r#"<check checked="false"><run style="">Publish</run></check>"#,
    "<table><row><cell>Owner</cell><cell></cell></row></table>",
    "<attachment><id>file</id><sha256>",
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "</sha256></attachment></page><page><title>Next</title></page></section></notebook>",
);

#[test]
fn planned_attachment_and_styled_text_survive_an_xml_edit() -> Result<(), Error> {
    let (book, grants) = inventory();
    let plan = preflight(&book, &grants, &ImportLedger::default());
    assert_eq!(plan.outcome, Outcome::Complete);
    assert_eq!(
        plan.pending[2].content,
        PlannedContent::Page {
            title: "Decisions",
            text: " Agreed & signed "
        }
    );
    let file = &plan.pending[3];
    assert_eq!(file.parent_id.as_ref(), Some(&plan.pending[2].target_id));
    let PlannedContent::Attachment { name, sha256 } = &file.content else {
        panic!("expected a planned attachment");
    };
    assert_eq!(*name, "draft.txt");
    let files = Attachments::from([(file.source_id.to_owned(), plan.blobs[sha256])]);
    let edited = verify_roundtrip(XML.as_bytes(), &files, Format::SetjoinXml, |book| {
        let page = &mut book.sections[0].pages[0];
        let Block::Paragraph { style, runs } = &page.blocks[0] else {
            panic!("expected a paragraph");
        };
        assert_eq!(style, "body");
        assert_eq!(runs[0].style, "bold");
        assert_eq!(runs[0].text, " Agreed & signed ");
        page.title = "Decisions <final> & notes".into();
        Ok(())
    })?;
    assert_eq!(
        edited,
        XML.replace("Decisions", "Decisions &lt;final&gt; &amp; notes")
            .as_bytes()
    );
    let reopened = import_xml(&edited, &files)?;
    assert_eq!(
        reopened.sections[0].pages[0].title,
        "Decisions <final> & notes"
    );
    assert_eq!(
        verify_roundtrip(&edited, &files, Format::SetjoinXml, |_| Ok(()))?,
        edited
    );
    Ok(())
}

#[test]
fn xml_verification_checks_attachment_identity_on_both_sides_of_edit() {
    let files = Attachments::from([
        ("file".into(), b"abc".as_slice()),
        ("other".into(), b"xyz".as_slice()),
    ]);
    assert_eq!(
        verify_roundtrip(XML.as_bytes(), &files, Format::NativeOne, |_| panic!(
            "unexpected edit"
        )),
        Err(Error::UnsupportedNativeOneWrite)
    );
    assert_eq!(
        verify_roundtrip(
            XML.as_bytes(),
            &Attachments::new(),
            Format::SetjoinXml,
            |_| panic!("unexpected edit")
        ),
        Err(Error::DanglingAttachment)
    );
    let changed = verify_roundtrip(XML.as_bytes(), &files, Format::SetjoinXml, |book| {
        let Block::Attachment { id, .. } = &mut book.sections[0].pages[0].blocks[3] else {
            panic!("expected an attachment");
        };
        *id = "other".into();
        Ok(())
    });
    assert_eq!(changed, Err(Error::DigestMismatch));
}

const PAGE: Source = Source::PrivateOriginal([1; 16]);
const BODY: Source = Source::PrivateOriginal([2; 16]);
const MAIL: Source = Source::EmailReference([2; 16]);

struct Documents(HashMap<Source, Content>);

impl canvas::Access for Documents {
    fn can_read_page(&self, page: Source) -> bool {
        page == PAGE
    }

    fn resolve(&self, source: Source) -> Option<&Content> {
        assert_ne!(source, MAIL, "mail must never be resolved for export");
        self.0.get(&source)
    }
}

fn markdown(text: &str, protection: Protection) -> Result<String, NotesError> {
    let documents = Documents(HashMap::from([(BODY, Content::Text(text.into()))]));
    let block = |id, source| canvas::Block {
        id,
        source,
        bounds: Rect {
            x: 0,
            y: 0,
            width: 100,
            height: 20,
        },
        layer: 0,
        link: None,
    };
    let page = Layout {
        page: PAGE,
        viewport: Default::default(),
        blocks: vec![
            block(1, BODY),
            block(2, MAIL),
            canvas::Block {
                link: Some(canvas::Link::Page(MAIL)),
                ..block(3, BODY)
            },
        ],
    };
    md::sanitize_export(
        1,
        &[md::Section {
            protection,
            pages: &[page],
        }],
        &documents,
        md::Format::Markdown,
    )
}

#[test]
fn markdown_keeps_safe_links_escapes_markup_and_omits_mail_labels() {
    let text = concat!(
        "<b>A & B</b>\r\n[minutes](https://example.org/notes) ",
        "[unsafe](javascript:alert(1)) ![photo](data:image/png) ",
        "[private subject](https://example.org/mail-refs/42)",
        "[contact](mailto:team@example.org)",
    );
    assert_eq!(
        markdown(text, Protection::UnlockedFor(1)).unwrap(),
        concat!(
            "&lt;b&gt;A &amp; B&lt;/b&gt;\n[minutes](https://example.org/notes) ",
            "unsafe photo [contact](mailto:team@example.org)"
        )
    );
}

#[test]
fn protected_sections_are_excluded_before_parsing_markdown() {
    let broken = "Visible prefix [unfinished](https://example.org";
    assert_eq!(
        markdown(broken, Protection::Open),
        Err(NotesError::InvalidDocument)
    );
    for protection in [Protection::Locked, Protection::UnlockedFor(2)] {
        assert_eq!(markdown(broken, protection).unwrap(), "");
        assert_eq!(markdown("Restricted", protection).unwrap(), "");
    }
}
