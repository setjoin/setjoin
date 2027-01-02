//! Extend the package allowlist only for the two note parts and a Word source store.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

use super::xml::{append, parse, patch, MAX_XML};
use super::{ReferenceError as Error, Result};
use crate::package::{inspect, CONTENT_TYPES_PART, DOCUMENT_PART, DOCUMENT_RELS_PART};
use crate::{Limits, ReadOnlyReason};

pub(super) const FOOT: &str = "word/footnotes.xml";
pub(super) const END: &str = "word/endnotes.xml";
pub(super) const SOURCES: &str = "customXml/item1.xml";
const PROPS: &str = "customXml/itemProps1.xml";
const ITEM_RELS: &str = "customXml/_rels/item1.xml.rels";
const TYPES: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const RELS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const OFFICE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const LINKS: [(&str, &str, &str); 3] = [
    (FOOT, "footnotes", "footnotes.xml"),
    (END, "endnotes", "endnotes.xml"),
    (SOURCES, "customXml", "../customXml/item1.xml"),
];

pub(super) type Parts = BTreeMap<String, Arc<str>>;

pub(super) fn get<'a>(parts: &'a Parts, name: &str) -> Result<&'a str> {
    parts
        .get(name)
        .map(AsRef::as_ref)
        .ok_or(Error::Invalid("missing part"))
}

pub(super) fn put(parts: &mut Parts, name: &str, xml: String) {
    if parts.get(name).is_none_or(|prior| **prior != xml) {
        parts.insert(name.to_owned(), xml.into());
    }
}

pub(super) fn open(input: &[u8]) -> Result<Parts> {
    let limits = Limits::default();
    let inspection =
        inspect(input, &limits, crate::package::InspectionMode::Body).map_err(Error::Open)?;
    // B01 caps its reason list. A truncated list could hide a protected document.
    if inspection.reasons.len() >= crate::error::MAX_REASONS {
        return Err(Error::Limit);
    }
    for reason in inspection.reasons {
        match reason {
            ReadOnlyReason::UnsupportedPart(name)
                if matches!(
                    name.as_str(),
                    FOOT | END | SOURCES | PROPS | ITEM_RELS | "customXml/" | "customXml/_rels/"
                ) => {}
            ReadOnlyReason::UnsupportedRelationship(detail)
                if LINKS.iter().any(|(_, kind, target)| {
                    detail == format!("{DOCUMENT_RELS_PART}: {OFFICE}/{kind} -> {target}")
                }) => {}
            _ => return Err(Error::Unsupported("package or editing restrictions")),
        }
    }
    let mut archive = ZipArchive::new(Cursor::new(input))?;
    let mut parts = Parts::new();
    let mut remaining = limits.max_total_uncompressed_bytes;
    // A raw-copy save must also be bounded before writing, even if several
    // directory entries point into the same compressed byte range.
    let mut compressed = input.len() as u64;
    for index in 0..archive.len() {
        let file = archive.by_index(index)?;
        compressed = compressed
            .checked_sub(file.compressed_size())
            .ok_or(Error::Limit)?;
        let name = file.name()?.into_owned();
        let size = file.size();
        let allowed = remaining.min(MAX_XML);
        if size > allowed as u64 {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::new();
        file.take(allowed as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size {
            return Err(Error::Invalid("ZIP size"));
        }
        remaining -= bytes.len();
        if matches!(
            name.as_str(),
            DOCUMENT_PART
                | DOCUMENT_RELS_PART
                | CONTENT_TYPES_PART
                | FOOT
                | END
                | SOURCES
                | ITEM_RELS
        ) {
            parts.insert(
                name,
                std::str::from_utf8(&bytes)
                    .map_err(|_| Error::Invalid("UTF-8"))?
                    .into(),
            );
        }
    }
    if let Some(xml) = parts.get(ITEM_RELS) {
        let doc = parse(xml, RELS, "Relationships")?;
        let mut ids = BTreeSet::new();
        for link in doc
            .root_element()
            .children()
            .filter(roxmltree::Node::is_element)
        {
            let id = link.attribute("Id").unwrap_or_default();
            if !link.has_tag_name((RELS, "Relationship"))
                || crate::package::qualified_binding(link, &["Id", "Type", "Target", "TargetMode"])
                || id.is_empty()
                || id.contains(char::is_whitespace)
                || !ids.insert(id)
                || link.attribute("Type") != Some(&format!("{OFFICE}/customXmlProps"))
                || link.attribute("Target") != Some("itemProps1.xml")
                || archive.index_for_name_raw(PROPS.as_bytes()).is_none()
                || link
                    .attribute("TargetMode")
                    .is_some_and(|m| m != "Internal")
            {
                return Err(Error::Unsupported("source relationships"));
            }
        }
    }
    // Validate existing links now. Missing links on imported parts are added on edit.
    relationships(&parts)?;
    Ok(parts)
}

fn relationships(parts: &Parts) -> Result<String> {
    let fallback = format!(r#"<Relationships xmlns="{RELS}"/>"#);
    let xml = parts
        .get(DOCUMENT_RELS_PART)
        .map_or(fallback.as_str(), AsRef::as_ref);
    let doc = parse(xml, RELS, "Relationships")?;
    let root = doc.root_element();
    let mut ids = BTreeSet::new();
    let mut linked = BTreeSet::new();
    for link in root.children().filter(roxmltree::Node::is_element) {
        let id = link
            .attribute("Id")
            .ok_or(Error::Invalid("relationship Id"))?;
        if !ids.insert(id.to_owned()) {
            return Err(Error::Invalid("duplicate relationship Id"));
        }
        for (name, kind, target) in LINKS {
            if link.attribute("Type") == Some(&format!("{OFFICE}/{kind}"))
                && (link.attribute("Target") != Some(target)
                    || (name != SOURCES && !parts.contains_key(name))
                    || !linked.insert(name))
            {
                return Err(Error::Invalid("reference relationship"));
            }
        }
    }
    let mut additions = String::new();
    let mut next = 1;
    for (name, kind, target) in LINKS {
        if parts.contains_key(name) && !linked.contains(name) {
            while !ids.insert(format!("rId{next}")) {
                next += 1;
            }
            additions.push_str(&format!(r#"<Relationship xmlns="{RELS}" Id="rId{next}" Type="{OFFICE}/{kind}" Target="{target}"/>"#));
        }
    }
    if additions.is_empty() {
        return Ok(xml.to_owned());
    }
    patch(xml, vec![append(xml, root, additions)?])
}

fn metadata(parts: &mut Parts) -> Result<()> {
    // A missing source part is repairable. Its citations remain individually
    // addressable and the existing relationship must resolve in an edited copy.
    if !parts.contains_key(SOURCES) {
        if let Some(xml) = parts.get(DOCUMENT_RELS_PART) {
            let doc = parse(xml, RELS, "Relationships")?;
            if doc
                .root_element()
                .children()
                .any(|n| n.attribute("Type") == Some(&format!("{OFFICE}/customXml")))
            {
                put(parts, SOURCES, super::sources::empty());
            }
        }
    }
    if !LINKS.iter().any(|(name, _, _)| parts.contains_key(*name)) {
        return Ok(());
    }
    put(parts, DOCUMENT_RELS_PART, relationships(parts)?);
    let xml = get(parts, CONTENT_TYPES_PART)?;
    let doc = parse(xml, TYPES, "Types")?;
    let root = doc.root_element();
    let mut additions = String::new();
    for (name, kind, _) in LINKS {
        if !parts.contains_key(name) {
            continue;
        }
        let path = format!("/{name}");
        let mime = if name == SOURCES {
            "application/xml".to_owned()
        } else {
            format!("application/vnd.openxmlformats-officedocument.wordprocessingml.{kind}+xml")
        };
        let mut found = false;
        for n in root.children().filter(|n| {
            n.has_tag_name((TYPES, "Override"))
                && n.attribute("PartName")
                    .is_some_and(|part| part.eq_ignore_ascii_case(&path))
        }) {
            if found || n.attribute("ContentType") != Some(&mime) {
                return Err(Error::Invalid("part content type"));
            }
            found = true;
        }
        if !found {
            additions.push_str(&format!(
                r#"<Override xmlns="{TYPES}" PartName="{path}" ContentType="{mime}"/>"#
            ));
        }
    }
    if !additions.is_empty() {
        let new_xml = patch(xml, vec![append(xml, root, additions)?])?;
        put(parts, CONTENT_TYPES_PART, new_xml);
    }
    Ok(())
}

pub(super) fn save(input: &[u8], initial: &Parts, mut parts: Parts) -> Result<Vec<u8>> {
    if parts == *initial {
        return Ok(input.to_vec());
    }
    metadata(&mut parts)?;
    let limits = Limits::default();
    let mut archive = ZipArchive::new(Cursor::new(input))?;
    if archive.len() + parts.len() - initial.len() > limits.max_entries {
        return Err(Error::Limit);
    }
    let mut remaining = limits.max_total_uncompressed_bytes;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.set_raw_comment(archive.comment().to_vec().into_boxed_slice())?;
    for i in 0..archive.len() {
        let file = archive.by_index_raw(i)?;
        let name = file.name()?.into_owned();
        if let Some(xml) = parts
            .remove(&name)
            .filter(|s| initial.get(&name) != Some(s))
        {
            remaining = remaining.checked_sub(xml.len()).ok_or(Error::Limit)?;
            writer.start_file(name, file.options())?;
            writer.write_all(xml.as_bytes())?;
        } else {
            remaining = remaining
                .checked_sub(file.size() as usize)
                .ok_or(Error::Limit)?;
            writer.raw_copy_file(file)?;
        }
    }
    for (name, xml) in parts {
        remaining = remaining.checked_sub(xml.len()).ok_or(Error::Limit)?;
        writer.start_file(name, SimpleFileOptions::default())?;
        writer.write_all(xml.as_bytes())?;
    }
    let bytes = writer.finish()?.into_inner();
    if bytes.len() > limits.max_package_bytes {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
