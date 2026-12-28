//! Deterministic tests over synthetic fixtures only (no user files, no DB).
use std::collections::BTreeMap;
use std::io::Read;

use crate::{open, OpenOutcome, PresentationDocument, PresentationSnapshot};

mod coverage;
pub(crate) mod fixture;
mod placeholders;
mod read_only;
mod slice;
mod slideshow;
mod terminal;
mod transition_patterns;
mod transition_variants;
mod transitions;
mod undo_redo;

#[allow(dead_code)]
pub(crate) fn fixture_bytes() -> Vec<u8> {
    fixture::Fixture::standard().bytes()
}

#[allow(dead_code)]
pub(crate) fn editable(bytes: Vec<u8>) -> PresentationDocument {
    match open(bytes) {
        OpenOutcome::Editable(document) => document,
        OpenOutcome::ReadOnly(read_only) => panic!(
            "synthetic fixture must be editable; read-only reasons: {:?}",
            read_only.reasons()
        ),
    }
}

#[allow(dead_code)]
pub(crate) fn standard_deck() -> PresentationDocument {
    editable(fixture_bytes())
}

/// Normalize history metadata so a reopened document can be compared with the
/// edited document it was saved from.
#[allow(dead_code)]
pub(crate) fn stable(mut snapshot: PresentationSnapshot) -> PresentationSnapshot {
    snapshot.revision = 0;
    snapshot.can_undo = false;
    snapshot.can_redo = false;
    snapshot
}

#[allow(dead_code)]
pub(crate) fn unzip(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("valid ZIP output");
    let mut entries = BTreeMap::new();
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).expect("ZIP entry");
        let name = file.name().expect("ZIP entry name").into_owned();
        let mut data = Vec::new();
        file.read_to_end(&mut data).expect("ZIP entry readable");
        entries.insert(name, data);
    }
    entries
}

#[allow(dead_code)]
pub(crate) fn entries_of(document: &PresentationDocument) -> BTreeMap<String, Vec<u8>> {
    unzip(&document.to_bytes().expect("document must serialize"))
}

#[allow(dead_code)]
pub(crate) fn sha256(bytes: &[u8]) -> String {
    crate::model::sha256_hex(bytes)
}

/// Check the expanded element and attribute names, and the complete link
/// from the presentation list to the new slide's content-type override.
fn assert_slide_link(entries: &BTreeMap<String, Vec<u8>>, id: &str, rid: &str, filename: &str) {
    use crate::ooxml::{CT_NS, P14_NS, PKG_REL_NS, PM_NS, R_NS};
    use fixture::{CONTENT_TYPES_PART, PRESENTATION_PART, PRESENTATION_RELS_PART};
    let parse = |part: &str| {
        let raw = std::str::from_utf8(&entries[part]).expect("UTF-8");
        roxmltree::Document::parse(raw).expect("well-formed part")
    };
    let presentation = parse(PRESENTATION_PART);
    let links: Vec<_> = presentation
        .descendants()
        .filter(|node| node.has_tag_name((PM_NS, "sldId")) && node.attribute("id") == Some(id))
        .collect();
    assert_eq!(links.len(), 1);
    assert!(links[0]
        .parent_element()
        .unwrap()
        .has_tag_name((PM_NS, "sldIdLst")));
    assert_eq!(links[0].attribute((R_NS, "id")), Some(rid));
    assert_eq!(
        presentation
            .descendants()
            .filter(|node| {
                node.has_tag_name((P14_NS, "sldId")) && node.attribute("id") == Some(id)
            })
            .count(),
        1
    );

    let rels = parse(PRESENTATION_RELS_PART);
    let target = format!("slides/{filename}");
    let link = rels
        .root_element()
        .children()
        .find(|node| {
            node.has_tag_name((PKG_REL_NS, "Relationship")) && node.attribute("Id") == Some(rid)
        })
        .expect("slide relationship");
    assert_eq!(link.attribute("Target"), Some(target.as_str()));
    assert_eq!(link.attribute("Type"), Some(crate::model::RT_SLIDE));
    let types = parse(CONTENT_TYPES_PART);
    let part_name = format!("/ppt/{target}");
    let entry = types
        .root_element()
        .children()
        .find(|node| {
            node.has_tag_name((CT_NS, "Override"))
                && node.attribute("PartName") == Some(part_name.as_str())
        })
        .expect("content type override");
    assert_eq!(
        entry.attribute("ContentType"),
        Some("application/vnd.openxmlformats-officedocument.presentationml.slide+xml")
    );
}
