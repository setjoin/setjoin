use std::collections::BTreeSet;

use roxmltree::{Document, Node, ParsingOptions};

use super::*;
use crate::package::{
    self, CONTENT_TYPES_PART, DOCUMENT_PART, PACKAGE_RELS_NS, PACKAGE_RELS_PART, SETTINGS_PART,
};

const MAX_RELATIONSHIPS: usize = 8192;

#[derive(Default)]
pub(super) struct Context {
    pub blocked: Option<Reason>,
    // Only package-local keys are retained. No external target is returned.
    links: BTreeMap<String, BTreeMap<String, Option<String>>>,
    external_sources: BTreeSet<String>,
    relations: usize,
}

impl Context {
    pub fn link_reason(&self, source: &str, id: &str) -> Option<Reason> {
        match self
            .links
            .get(&source.to_ascii_lowercase())
            .and_then(|map| map.get(id))
        {
            None => Some(Reason::MissingRelationship),
            Some(None) => Some(Reason::LinkedResource),
            Some(Some(part)) if self.external_sources.contains(part) => {
                Some(Reason::LinkedResource)
            }
            Some(Some(_)) => None,
        }
    }

    fn relationships(
        &mut self,
        part: &str,
        doc: &Document<'_>,
        names: &BTreeSet<String>,
        inventory: &mut Inventory,
    ) -> Result<()> {
        let root = doc.root_element();
        if !root.has_tag_name((PACKAGE_RELS_NS, "Relationships")) {
            return Err(Invalid("relationships root"));
        }
        let (dir, name) =
            package::relationship_source(part).ok_or(Invalid("relationship part path"))?;
        let source = if dir.is_empty() {
            name.to_ascii_lowercase()
        } else {
            format!("{dir}/{name}").to_ascii_lowercase()
        };
        let mut main = false;
        let mut links = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for rel in root.children().filter(Node::is_element) {
            self.relations += 1;
            if self.relations > MAX_RELATIONSHIPS {
                return Err(Limit("relationships"));
            }
            let id = rel.attribute("Id").unwrap_or_default();
            let ty = rel.attribute("Type").unwrap_or_default();
            let target = rel.attribute("Target").unwrap_or_default();
            if !rel.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
                || package::qualified_binding(rel, &["Id", "Type", "Target", "TargetMode"])
                || id.is_empty()
                || id.contains(char::is_whitespace)
                || id.len() > 256
                || ty.is_empty()
                || target.is_empty()
            {
                return Err(Invalid("relationship"));
            }
            if !ids.insert(id) {
                return Err(Invalid("duplicate relationship"));
            }
            let internal = rel
                .attribute("TargetMode")
                .is_none_or(|m| m.eq_ignore_ascii_case("Internal"))
                && !target.trim().starts_with("//");
            let local = internal
                .then(|| package::resolve_relationship_target(part, target))
                .flatten()
                .map(|target| target.to_ascii_lowercase());
            if part == PACKAGE_RELS_PART && ty == package::OFFICE_DOCUMENT_REL {
                if main || local.as_deref() != Some(DOCUMENT_PART) {
                    return Err(Invalid("main relationship"));
                }
                main = true;
            }
            // Target mode and active content are independent quarantine signals.
            let mut record = |kind, reason| {
                let mut object = Object::new(part, kind, Editability::NativeOnly, reason);
                object.relationship_id = Some(id.to_owned());
                inventory.push(object)
            };
            let lower = ty.to_ascii_lowercase();
            if lower.contains("vba") || lower.contains("macro") {
                self.blocked = Some(Reason::Macro);
                record(ObjectKind::Macro, Reason::Macro)?;
            }
            if lower.contains("activex") || lower.ends_with("/control") {
                record(ObjectKind::ActiveX, Reason::ActiveX)?;
            }
            if local.is_none() {
                self.external_sources.insert(source.clone());
                record(ObjectKind::ExternalRelationship, Reason::LinkedResource)?;
            }
            if let Some(target) = local.as_ref() {
                if !names.contains(target) {
                    // A dangling reference is not usable as a local resource.
                    continue;
                }
            }
            links.insert(id.to_owned(), local);
        }
        if part == PACKAGE_RELS_PART && !main {
            return Err(Invalid("missing main relationship"));
        }
        if self.links.insert(source, links).is_some() {
            return Err(Invalid("ambiguous relationship source"));
        }
        Ok(())
    }
}

fn parse<'a>(part: &str, xml: &'a str) -> Result<Document<'a>> {
    // Bound per-element attribute work and namespace expansion before DOM construction.
    let mut namespaces = 0;
    for fragment in xml.split('<').skip(1) {
        // A quoted '>' does not terminate a tag.
        let mut quote = None;
        let end = fragment
            .bytes()
            .position(|b| {
                match quote {
                    Some(q) if q == b => quote = None,
                    None if matches!(b, b'\'' | b'"') => quote = Some(b),
                    None if b == b'>' => return true,
                    _ => {}
                }
                false
            })
            .unwrap_or(fragment.len());
        let tag = &fragment[..end];
        namespaces += tag.matches("xmlns").count();
        if namespaces > 256 || tag.matches('=').count() > 128 || tag.len() > 65536 {
            return Err(Limit("XML declarations or attributes"));
        }
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 262_144,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(xml, options).map_err(|e| {
        ObjectError::Open(OpenError::InvalidXml {
            part: part.to_owned(),
            detail: e.to_string(),
        })
    })?;
    if doc
        .descendants()
        .any(|n| n.ancestors().nth(MAX_DEPTH + 1).is_some())
    {
        return Err(Limit("XML depth"));
    }
    Ok(doc)
}

pub(super) fn read(bytes: &[u8]) -> Result<(String, Inventory)> {
    let limits = Limits::default();
    let (mut archive, names) =
        package::checked_archive(bytes, &limits).map_err(ObjectError::Open)?;
    if archive
        .has_overlapping_entries()
        .map_err(|_| Invalid("ZIP ranges"))?
    {
        return Err(Invalid("overlapping entries"));
    }
    let mut budget = package::DecompressionBudget::new(limits.max_total_uncompressed_bytes);
    let mut context = Context::default();
    let mut inventory = Inventory::default();
    let mut stories = BTreeMap::new();
    // Resolve against the complete set, including targets sorted after their links.
    let unique: BTreeSet<_> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
    if unique.len() != names.len() {
        return Err(Invalid("ambiguous part names"));
    }
    for part in &names {
        let lower = part.to_ascii_lowercase();
        if lower == SETTINGS_PART && part != SETTINGS_PART {
            return Err(Invalid("noncanonical settings name"));
        }
        let story = part == DOCUMENT_PART
            || (lower.starts_with("word/")
                && lower.ends_with(".xml")
                && !lower[5..].contains('/')
                && (lower.starts_with("word/header")
                    || lower.starts_with("word/footer")
                    || matches!(
                        lower.as_str(),
                        "word/footnotes.xml" | "word/endnotes.xml" | "word/comments.xml"
                    )));
        let inspect = story
            || lower.ends_with(".rels")
            || matches!(part.as_str(), CONTENT_TYPES_PART | SETTINGS_PART);
        let cap = if inspect {
            limits.max_document_xml_bytes
        } else {
            limits.max_total_uncompressed_bytes
        };
        let data = budget
            .read_part(&mut archive, part, cap)
            .map_err(ObjectError::Open)?
            .ok_or(Invalid("missing entry"))?;
        if !part.ends_with('/') {
            let marker = if package::vba_part(&lower) {
                context.blocked = Some(Reason::Macro);
                Some((ObjectKind::Macro, Reason::Macro))
            } else if lower.contains("activex") {
                Some((ObjectKind::ActiveX, Reason::ActiveX))
            } else if lower.starts_with("word/embeddings/") {
                Some((ObjectKind::EmbeddedObject, Reason::EmbeddedContent))
            } else {
                None
            };
            if let Some((kind, reason)) = marker {
                inventory.push(Object::new(part, kind, Editability::NativeOnly, reason))?;
            }
        }
        if !inspect {
            if lower.starts_with("_xmlsignatures/") {
                context.blocked.get_or_insert(Reason::ProtectedContext);
            }
            continue;
        }
        let xml = String::from_utf8(data).map_err(|_| Invalid("XML encoding"))?;
        if story {
            stories.insert(part.as_str(), xml);
            continue;
        }
        let doc = parse(part, &xml)?;
        let mut reasons = Vec::new();
        match part.as_str() {
            CONTENT_TYPES_PART => {
                package::inspect_content_types(&doc, &mut reasons).map_err(ObjectError::Open)?;
                let mut macros = false;
                let mut active_x = false;
                for ty in doc
                    .root_element()
                    .children()
                    .filter_map(|n| n.attribute("ContentType"))
                {
                    let ty = ty.to_ascii_lowercase();
                    macros |= ty.contains("macroenabled") || ty.contains("vba");
                    active_x |= ty.contains("activex");
                }
                if active_x {
                    inventory.push(Object::new(
                        part,
                        ObjectKind::ActiveX,
                        Editability::NativeOnly,
                        Reason::ActiveX,
                    ))?;
                }
                // The shared policy includes ActiveX in MacroEnabled. Preserve
                // its specific reason unless a VBA declaration is also present.
                if macros
                    || (!active_x
                        && reasons
                            .iter()
                            .any(|r| matches!(r, crate::ReadOnlyReason::MacroEnabled(_))))
                {
                    context.blocked = Some(Reason::Macro);
                    inventory.push(Object::new(
                        part,
                        ObjectKind::Macro,
                        Editability::NativeOnly,
                        Reason::Macro,
                    ))?;
                } else if active_x {
                    context.blocked.get_or_insert(Reason::ActiveX);
                } else if reasons
                    .iter()
                    .any(|r| matches!(r, crate::ReadOnlyReason::UnsupportedContentType(_)))
                {
                    context.blocked.get_or_insert(Reason::ProtectedContext);
                }
            }
            SETTINGS_PART => {
                package::inspect_settings(&doc, &mut reasons).map_err(ObjectError::Open)?;
                if !reasons.is_empty() {
                    context.blocked.get_or_insert(Reason::ProtectedContext);
                }
            }
            _ => context.relationships(part, &doc, &unique, &mut inventory)?,
        }
    }
    let xml = stories
        .remove(DOCUMENT_PART)
        .ok_or(Invalid("missing document"))?;
    inventory::scan(
        &mut inventory,
        &context,
        DOCUMENT_PART,
        &parse(DOCUMENT_PART, &xml)?,
    )?;
    for (part, story) in stories {
        inventory::scan(&mut inventory, &context, part, &parse(part, &story)?)?;
    }
    Ok((xml, inventory))
}
