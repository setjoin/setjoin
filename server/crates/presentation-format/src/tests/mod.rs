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
