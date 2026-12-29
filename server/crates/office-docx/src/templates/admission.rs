//! Inert OPC subset. Every admitted file is bounded, UTF-8 XML and inspected,
//! including unused parts. No relationship is dereferenced outside this map.

use super::*;
use crate::package::*;
use roxmltree::{Document, ParsingOptions};

const DOTX: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml";
pub(super) const THEME: &str = "word/theme/theme1.xml";
const DRAWING: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";

pub(super) struct Parts {
    pub xml: BTreeMap<String, String>,
    pub links: BTreeMap<String, String>,
}

pub(super) fn header_footer(path: &str) -> Option<&'static str> {
    let stem = path.strip_prefix("word/")?.strip_suffix(".xml")?;
    ["header", "footer"].into_iter().find(|kind| {
        stem.strip_prefix(kind)
            .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
    })
}

pub(super) fn parse(text: &str) -> Result<Document<'_>> {
    parse_part(text, false)
}

fn parse_part(text: &str, is_theme: bool) -> Result<Document<'_>> {
    // Bound attribute comparisons and namespace expansion before tree construction.
    let mut namespaces = 0;
    for fragment in text.split('<').skip(1) {
        let header = crate::model::tag_header(fragment).unwrap_or(fragment);
        namespaces += header.matches("xmlns").count();
        if namespaces > 256 || header.matches('=').count() > 128 {
            return Err(Error::Limit("XML attributes"));
        }
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 262_144,
            ..Default::default()
        },
    )
    .map_err(|_| Error::Invalid("XML"))?;
    for n in doc.descendants() {
        if n.ancestors().take(66).count() > 65
            || n.attributes()
                .any(|a| a.value().len() > 4096 || a.name().len() > 128)
            || n.tag_name().name().len() > 128
        {
            return Err(Error::Limit("XML depth or token"));
        }
        // Reject field instructions as a class, including instructions split across runs.
        let name = n.tag_name().name().to_ascii_lowercase();
        if n.is_pi()
            || [
                "script",
                "activex",
                "vba",
                "macro",
                "attachedtemplate",
                "oleobject",
            ]
            .iter()
            .any(|s| name.contains(s))
            || matches!(
                name.as_str(),
                "object"
                    | "control"
                    | "altchunk"
                    | "subdoc"
                    | "fldsimple"
                    | "instrtext"
                    | "delinstrtext"
                    | "fldchar"
                    | "bindata"
                    | "alternatecontent"
                    | "ins"
                    | "del"
                    | "movefrom"
                    | "moveto"
            )
            || name.ends_with("prchange")
            || n.attributes().any(|a| {
                let key = a.name().to_ascii_lowercase();
                // DrawingML supplemental fonts use ISO 15924 writing-system tags.
                let font_script = is_theme
                    && n.has_tag_name((DRAWING, "font"))
                    && a.namespace().is_none()
                    && a.name() == "script"
                    && a.value().len() == 4
                    && a.value().bytes().all(|b| b.is_ascii_alphabetic());
                key.starts_with("on")
                    || key.contains("macro")
                    || (key.contains("script") && !font_script)
                    || ["javascript:", "vbscript:", "data:text/"]
                        .iter()
                        .any(|scheme| {
                            a.value()
                                .trim_start()
                                .get(..scheme.len())
                                .is_some_and(|v| v.eq_ignore_ascii_case(scheme))
                        })
            })
        {
            return Err(Error::UnsafePart(name));
        }
    }
    Ok(doc)
}

impl Parts {
    pub fn text(&self, path: &str) -> Result<&str> {
        self.xml
            .get(path)
            .map(String::as_str)
            .ok_or_else(|| missing("part", path))
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        let limits = Limits::default();
        let mut zip = open_archive(bytes, &limits).map_err(Error::Open)?;
        if zip
            .decompressed_size()
            .is_none_or(|v| v > limits.max_total_uncompressed_bytes as u128)
            || zip
                .has_overlapping_entries()
                .map_err(|_| Error::Invalid("ZIP"))?
        {
            return Err(Error::Limit("ZIP entries"));
        }
        let mut budget = DecompressionBudget::new(limits.max_total_uncompressed_bytes);
        let mut xml = BTreeMap::new();
        for i in 0..zip.len() {
            let file = zip.by_index_raw(i).map_err(|_| Error::Invalid("ZIP"))?;
            let path = file
                .name()
                .map_err(|_| Error::Invalid("ZIP name"))?
                .into_owned();
            validate_entry_name(&path).map_err(Error::Open)?;
            let size = file.size();
            if file.is_symlink()
                || file.encrypted()
                || path == "word/stylesWithEffects.xml"
                || !(is_allowed_entry(&path) || header_footer(&path).is_some())
            {
                return Err(Error::UnsafePart(path));
            }
            drop(file);
            let data = budget
                .read_part(&mut zip, &path, limits.max_document_xml_bytes)
                .map_err(Error::Open)?
                .ok_or(Error::Invalid("ZIP part"))?;
            if data.len() as u64 != size {
                return Err(Error::Invalid("ZIP size"));
            }
            if path.ends_with('/') {
                if !data.is_empty() {
                    return Err(Error::UnsafePart(path));
                }
                continue;
            }
            let text = String::from_utf8(data).map_err(|_| Error::Invalid("UTF-8"))?;
            let doc = parse_part(&text, path == THEME)?;
            for node in doc.descendants().filter(Node::is_element) {
                // This subset has no secondary relationship files. Never import
                // a style with a dangling binding into the target package.
                for a in node.attributes().filter(|a| a.namespace() == Some(REL)) {
                    if path != DOCUMENT_PART
                        || a.name() != "id"
                        || !(node.has_tag_name((W, "headerReference"))
                            || node.has_tag_name((W, "footerReference")))
                    {
                        return Err(missing("relationship", a.value()));
                    }
                }
                if node.has_tag_name((W, "dataBinding")) {
                    return Err(missing("custom XML", attr(node, "storeItemID")?));
                }
            }
            if let Some(kind) = header_footer(&path) {
                let tag = if kind == "header" { "hdr" } else { "ftr" };
                if !doc.root_element().has_tag_name((W, tag)) {
                    return Err(Error::Invalid("header/footer"));
                }
            }
            if path == SETTINGS_PART {
                let mut reasons = Vec::new();
                inspect_settings(&doc, &mut reasons).map_err(Error::Open)?;
                if !reasons.is_empty() {
                    return Err(Error::Locked);
                }
            }
            xml.insert(path, text);
        }
        let mut parts = Self {
            xml,
            links: BTreeMap::new(),
        };
        parts.content_types()?;
        parts.relationships(PACKAGE_RELS_PART)?;
        parts.links = parts.relationships(DOCUMENT_RELS_PART)?;
        Ok(parts)
    }

    fn content_types(&self) -> Result<()> {
        let doc = parse(self.text(CONTENT_TYPES_PART)?)?;
        let root = doc.root_element();
        if !root.has_tag_name((CONTENT_TYPES_NS, "Types")) {
            return Err(Error::Invalid("Types"));
        }
        let mut seen = BTreeSet::new();
        for n in root.children().filter(Node::is_element) {
            if qualified_binding(n, &["PartName", "ContentType", "Extension"]) {
                return Err(Error::Invalid("qualified content type attribute"));
            }
            let mime = n
                .attribute("ContentType")
                .ok_or(Error::Invalid("ContentType"))?;
            if n.has_tag_name((CONTENT_TYPES_NS, "Default")) {
                let ext = n.attribute("Extension").unwrap_or_default();
                if !seen.insert(ext)
                    || !matches!(
                        (ext, mime),
                        (
                            "rels",
                            "application/vnd.openxmlformats-package.relationships+xml"
                        ) | ("xml", "application/xml")
                    )
                {
                    return Err(Error::UnsafePart(mime.into()));
                }
                continue;
            }
            let name = n
                .attribute("PartName")
                .and_then(|p| p.strip_prefix('/'))
                .ok_or(Error::Invalid("PartName"))?;
            if !n.has_tag_name((CONTENT_TYPES_NS, "Override")) || !seen.insert(name) {
                return Err(Error::Invalid("Override"));
            }
            self.text(name)?;
            let valid = match name {
                DOCUMENT_PART => matches!(mime, NORMAL_DOCUMENT_TYPE | DOTX),
                "docProps/core.xml" => {
                    mime == "application/vnd.openxmlformats-package.core-properties+xml"
                }
                "docProps/app.xml" => {
                    mime == "application/vnd.openxmlformats-officedocument.extended-properties+xml"
                }
                "docProps/custom.xml" => {
                    mime == "application/vnd.openxmlformats-officedocument.custom-properties+xml"
                }
                THEME => mime == "application/vnd.openxmlformats-officedocument.theme+xml",
                _ => {
                    let kind = header_footer(name)
                        .or_else(|| name.strip_prefix("word/")?.strip_suffix(".xml"))
                        .ok_or(Error::Invalid("part type"))?;
                    mime == format!(
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.{kind}+xml"
                    )
                }
            };
            if !valid {
                return Err(Error::UnsafePart(mime.into()));
            }
        }
        for path in self
            .xml
            .keys()
            .filter(|p| p.starts_with("word/") && p.ends_with(".xml"))
        {
            if !seen.contains(path.as_str()) {
                return Err(missing("content type", path));
            }
        }
        Ok(())
    }

    fn relationships(&self, path: &str) -> Result<BTreeMap<String, String>> {
        let doc = parse(self.text(path)?)?;
        let root = doc.root_element();
        if !root.has_tag_name((PACKAGE_RELS_NS, "Relationships")) {
            return Err(Error::Invalid("Relationships"));
        }
        let package = path == PACKAGE_RELS_PART;
        let mut links = BTreeMap::new();
        let mut targets = BTreeSet::new();
        for n in root.children().filter(Node::is_element) {
            let id = n.attribute("Id").unwrap_or_default();
            let rel = n.attribute("Type").unwrap_or_default();
            let target = n.attribute("Target").unwrap_or_default();
            let full = match target.strip_prefix('/') {
                Some(p) => p.to_owned(),
                None if package => target.to_owned(),
                None => format!("word/{target}"),
            };
            let valid = if package {
                matches!(
                    (rel, full.as_str()),
                    (OFFICE_DOCUMENT_REL, DOCUMENT_PART)
                        | (CORE_PROPERTIES_REL, "docProps/core.xml")
                        | (EXTENDED_PROPERTIES_REL, "docProps/app.xml")
                        | (CUSTOM_PROPERTIES_REL, "docProps/custom.xml")
                )
            } else if let Some(kind) = header_footer(&full) {
                rel == format!("{REL}/{kind}")
            } else {
                DOCUMENT_REL_TYPES.contains(&rel)
                    && rel.rsplit('/').next().is_some_and(|kind| {
                        if kind == "theme" {
                            full == THEME
                        } else {
                            full == format!("word/{kind}.xml")
                        }
                    })
            };
            if !valid
                || !n.has_tag_name((PACKAGE_RELS_NS, "Relationship"))
                || qualified_binding(n, &["Id", "Type", "Target", "TargetMode"])
                || id.is_empty()
                || id.contains(char::is_whitespace)
                || (package && full == DOCUMENT_PART && targets.contains(DOCUMENT_PART))
                || n.attribute("TargetMode").is_some_and(|v| v != "Internal")
                || links.insert(id.to_owned(), full.clone()).is_some()
            {
                return Err(Error::UnsafePart(path.into()));
            }
            self.text(&full)?;
            targets.insert(full);
        }
        let required = if package { DOCUMENT_PART } else { STYLES };
        if !targets.contains(required) {
            return Err(missing("relationship", required));
        }
        for part in [NUMBERING, THEME] {
            if !package && self.xml.contains_key(part) && !targets.contains(part) {
                return Err(missing("relationship", part));
            }
        }
        Ok(links)
    }
}
