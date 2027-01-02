//! D14/D15. Set SETJOIN_EXPORT_LTSC_PPTX to the destination file for native checks.
#![forbid(unsafe_code)]

use std::io::{Cursor, Read};

use fixture::{
    Fixture, APP_PART, CONTENT_TYPES_PART, PRESENTATION_PART, PRESENTATION_RELS_PART, SLIDE_IDS,
};
use setjoin_presentation_format::{
    deck_playback_facade::DeckPlayback,
    ltsc_2024_transitions::preflight_pptx,
    open,
    presenter_notes_isolator::{project_audience, ProjectionRole},
    CardinalDirection, SlideId, SlideTransition, SlideshowDeck, TransitionEffect,
};

// Reuse the synthetic slide and part graph from the unit tests. The integration
// target supplies its own ZIP writer because the library archive module is private.
#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

mod archive {
    use std::io::{Cursor, Write};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(name.as_str(), zip::write::SimpleFileOptions::default())?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

const NOTES: [&str; 4] = [
    "Private cue one: welcome the group.",
    "Private cue two: ask for agenda changes.",
    "Private cue three: explain the variance.",
    "Private cue four: confirm the deadline.",
];
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const PKG: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const XML_DECL: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;
const NS: &str = r#"xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;

fn notes_tree(text: &str) -> String {
    format!(
        r#"<p:cSld><p:spTree>
<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>
<p:sp><p:nvSpPr><p:cNvPr id="2" name="Slide Image"/><p:cNvSpPr/><p:nvPr><p:ph type="sldImg"/></p:nvPr></p:nvSpPr>
<p:spPr><a:xfrm><a:off x="685800" y="685800"/><a:ext cx="5486400" cy="3086100"/></a:xfrm></p:spPr></p:sp>
<p:sp><p:nvSpPr><p:cNvPr id="3" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr>
<p:spPr><a:xfrm><a:off x="685800" y="4114800"/><a:ext cx="5486400" cy="4343400"/></a:xfrm></p:spPr>
<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>
</p:spTree></p:cSld>"#
    )
}

fn add_notes(deck: &mut Fixture) {
    deck.replace(APP_PART, "<Notes>0</Notes>", "<Notes>4</Notes>");
    deck.replace(
        PRESENTATION_PART,
        "</p:sldIdLst>",
        r#"</p:sldIdLst><p:notesMasterIdLst><p:notesMasterId r:id="rId9"/></p:notesMasterIdLst>"#,
    );
    deck.replace(PRESENTATION_RELS_PART, "</Relationships>",
        &format!(r#"<Relationship Id="rId9" Type="{REL}/notesMaster" Target="notesMasters/notesMaster1.xml"/></Relationships>"#));
    let notes_master = format!(
        r#"{XML_DECL}
<p:notesMaster {NS}>{}
<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>
</p:notesMaster>"#,
        notes_tree("")
    );
    assert!(notes_master.starts_with(XML_DECL));
    assert!(notes_master.contains(
        r#"xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#
    ));
    deck.set("ppt/notesMasters/notesMaster1.xml", notes_master);
    deck.set(
        "ppt/notesMasters/_rels/notesMaster1.xml.rels",
        format!(
            r#"{XML_DECL}
<Relationships xmlns="{PKG}">
<Relationship Id="rId1" Type="{REL}/theme" Target="../theme/theme1.xml"/></Relationships>"#
        ),
    );
    let mut types = String::from(
        r#"<Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/>"#,
    );
    for (i, note) in NOTES.iter().enumerate() {
        let n = i + 1;
        let page = format!("notesSlides/notesSlide{n}.xml");
        types.push_str(&format!(r#"<Override PartName="/ppt/{page}" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>"#));
        deck.replace(&format!("ppt/slides/_rels/slide{n}.xml.rels"), "</Relationships>",
            &format!(r#"<Relationship Id="rId2" Type="{REL}/notesSlide" Target="../{page}"/></Relationships>"#));
        deck.set(
            &format!("ppt/{page}"),
            format!(
                r#"{XML_DECL}
<p:notes {NS}>{}<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:notes>"#,
                notes_tree(note)
            ),
        );
        deck.set(
            &format!("ppt/notesSlides/_rels/notesSlide{n}.xml.rels"),
            format!(
                r#"{XML_DECL}
<Relationships xmlns="{PKG}">
<Relationship Id="rId1" Type="{REL}/notesMaster" Target="../notesMasters/notesMaster1.xml"/>
<Relationship Id="rId2" Type="{REL}/slide" Target="../slides/slide{n}.xml"/></Relationships>"#
            ),
        );
    }
    types.push_str("</Types>");
    deck.replace(CONTENT_TYPES_PART, "</Types>", &types);
}

#[test]
fn ltsc_2024_export() {
    let fixture = Fixture::without_sections();
    let original = fixture.text(APP_PART);
    assert_eq!(
        original.matches("<HiddenSlides>1</HiddenSlides>").count(),
        1
    );
    let mut doc = open(fixture.bytes()).into_editable().unwrap();
    assert_eq!(
        doc.snapshot()
            .slides
            .iter()
            .filter(|slide| slide.hidden)
            .map(|slide| slide.id)
            .collect::<Vec<_>>(),
        [SlideId(257)]
    );
    doc.set_slide_hidden(SlideId(257), false).unwrap();
    let effects = [
        TransitionEffect::Fade { thru_blk: false },
        TransitionEffect::Push {
            dir: CardinalDirection::Left,
        },
        TransitionEffect::Wipe {
            dir: CardinalDirection::Up,
        },
        TransitionEffect::Dissolve,
    ];
    for (id, effect) in SLIDE_IDS.map(SlideId).into_iter().zip(&effects) {
        doc.set_slide_transition(id, SlideTransition::new(effect.clone()))
            .unwrap();
    }
    // Notes are outside the editable subset. Reopen the saved transitions
    // before attaching the native notes parts to that same archive.
    let saved = doc.to_bytes().unwrap();
    let reopened = open(saved.clone()).into_editable().unwrap();
    let mut show = SlideshowDeck::from_snapshot(&reopened.snapshot());
    let mut zip = zip::ZipArchive::new(Cursor::new(saved)).unwrap();
    let mut deck = Fixture {
        entries: Default::default(),
    };
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).unwrap();
        let mut data = Vec::new();
        file.read_to_end(&mut data).unwrap();
        deck.set(&file.name().unwrap(), data);
    }
    // Unhiding the slide must update the saved extended properties before
    // the native notes fixture touches them. Only the notes count changes next.
    let shown = original.replace(
        "<HiddenSlides>1</HiddenSlides>",
        "<HiddenSlides>0</HiddenSlides>",
    );
    assert_eq!(deck.text(APP_PART), shown);
    assert!(show.slides().iter().all(|slide| !slide.hidden));
    add_notes(&mut deck);
    assert_eq!(
        deck.text(APP_PART),
        shown.replace("<Notes>0</Notes>", "<Notes>4</Notes>")
    );
    let bytes = deck.bytes();
    preflight_pptx(&bytes).unwrap();
    let playback = DeckPlayback::from_pptx(&bytes).unwrap();
    assert_eq!(playback.visible_slides(), SLIDE_IDS.map(SlideId));
    for (i, &id) in playback.visible_slides().iter().enumerate() {
        assert_eq!(
            reopened.slide_transition(id).unwrap().unwrap().effect,
            effects[i]
        );
        let notes = playback.presenter_notes(id).unwrap();
        assert_eq!(notes.as_str(), NOTES[i]);
        show.set_speaker_notes(i, notes.clone()).unwrap();
    }
    let audience =
        project_audience(ProjectionRole::Audience, &show, &Default::default(), 65536).unwrap();
    assert_eq!(audience.len(), NOTES.len());
    for (slide, source) in audience.iter().zip(show.slides()) {
        assert_eq!(slide.slide_id, source.id);
        assert_eq!(slide.lines, source.lines);
        assert!(!slide.lines.is_empty());
        assert!(!slide.lines.concat().contains("Private cue"));
    }
    if let Some(path) = std::env::var_os("SETJOIN_EXPORT_LTSC_PPTX") {
        std::fs::write(path, bytes).expect("write LTSC presentation");
    }
}
