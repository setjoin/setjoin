use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node};

use super::{
    codec, timing, Codec, MediaClip, MediaDeck, MediaDiagnostic, MediaError, MediaId,
    MAX_MEDIA_ITEMS,
};
use crate::archive::{read_archive, Entries};
use crate::model::{numbered_part, PPTX_MAIN_CT, RT_OFFICE_DOCUMENT, RT_SLIDE};
use crate::ooxml::{
    child, is_el, parse_xml, part_text, A_NS, CT_NS, P14_NS, PKG_REL_NS, PM_NS, R_NS,
};
use crate::{ObjectId, SlideId};

const MEDIA_REL: &str = "http://schemas.microsoft.com/office/2007/relationships/media";
const AUDIO_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/audio";
const VIDEO_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/video";
type Result<T> = std::result::Result<T, MediaError>;
type Relations = BTreeMap<String, Relationship>;
type ContentTypes = BTreeMap<String, String>;

fn xml<'a>(entries: &'a Entries, part: &str, ns: &str, name: &str) -> Result<Document<'a>> {
    let doc = parse_xml(part, part_text(entries, part)?)?;
    if !is_el(doc.root_element(), ns, name) {
        return Err(MediaError::InvalidPresentation);
    }
    Ok(doc)
}

fn content_types(entries: &Entries) -> Result<ContentTypes> {
    let doc = xml(entries, "[Content_Types].xml", CT_NS, "Types")?;
    let mut types = ContentTypes::new();
    for node in doc.root_element().children().filter(Node::is_element) {
        let key = if is_el(node, CT_NS, "Default") {
            node.attribute("Extension")
                .filter(|s| !s.contains('/'))
                .map(str::to_ascii_lowercase)
        } else if is_el(node, CT_NS, "Override") {
            node.attribute("PartName")
                .filter(|s| s.starts_with('/'))
                .map(str::to_owned)
        } else {
            None
        }
        .filter(|s| !s.is_empty())
        .ok_or(MediaError::InvalidPresentation)?;
        let mime = node
            .attribute("ContentType")
            .filter(|s| s.len() <= 256)
            .ok_or(MediaError::MissingContentType)?;
        if types.insert(key, mime.to_ascii_lowercase()).is_some() {
            return Err(MediaError::InvalidPresentation);
        }
    }
    Ok(types)
}

struct Relationship {
    kind: String,
    target: String,
    internal: bool,
}

impl Relationship {
    // Only the three canonical PPTX paths used below are accepted, either
    // package-absolute or relative to their respective source parts.
    fn resolve(&self, kind: &str, relative: &str, directory: &str) -> Result<String> {
        if self.target.len() > 1024 || self.kind != kind {
            return Err(MediaError::InvalidRelationship);
        }
        if !self.internal
            || self.target.contains([':', '\\', '%', '?', '#'])
            || self.target.starts_with("//")
        {
            return Err(MediaError::ExternalOrLinked);
        }
        let file = if let Some(path) = self.target.strip_prefix('/') {
            path.strip_prefix(directory)
        } else {
            self.target.strip_prefix(relative)
        }
        .filter(|s| !matches!(*s, "" | "." | "..") && !s.contains('/'))
        .ok_or(MediaError::InvalidRelationship)?;
        Ok(format!("{directory}{file}"))
    }
}

fn relations(entries: &Entries, path: &str) -> Result<Relations> {
    let doc = xml(entries, path, PKG_REL_NS, "Relationships")?;
    let mut result = Relations::new();
    for node in doc.root_element().children().filter(Node::is_element) {
        if !is_el(node, PKG_REL_NS, "Relationship") {
            return Err(MediaError::InvalidRelationship);
        }
        let attr = |key| {
            node.attribute(key)
                .filter(|s| !s.is_empty())
                .ok_or(MediaError::InvalidRelationship)
        };
        let rel = Relationship {
            kind: attr("Type")?.to_owned(),
            target: attr("Target")?.to_owned(),
            internal: matches!(node.attribute("TargetMode"), None | Some("Internal")),
        };
        if result.insert(attr("Id")?.to_owned(), rel).is_some() {
            return Err(MediaError::InvalidRelationship);
        }
    }
    Ok(result)
}

fn slide_list(entries: &Entries) -> Result<Vec<(SlideId, String)>> {
    let root = relations(entries, "_rels/.rels")?;
    let mut main = root.values().filter(|r| r.kind == RT_OFFICE_DOCUMENT);
    if main
        .next()
        .ok_or(MediaError::InvalidPresentation)?
        .resolve(RT_OFFICE_DOCUMENT, "ppt/", "ppt/")?
        != "ppt/presentation.xml"
        || main.next().is_some()
    {
        return Err(MediaError::InvalidPresentation);
    }
    let rels = relations(entries, "ppt/_rels/presentation.xml.rels")?;
    let doc = xml(entries, "ppt/presentation.xml", PM_NS, "presentation")?;
    let mut lists = doc
        .root_element()
        .children()
        .filter(|n| is_el(*n, PM_NS, "sldIdLst"));
    let list = lists.next().ok_or(MediaError::InvalidPresentation)?;
    if lists.next().is_some() {
        return Err(MediaError::InvalidPresentation);
    }
    let mut slides = Vec::new();
    let mut ids = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for slide in list.children().filter(Node::is_element) {
        let id = slide
            .attribute("id")
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(MediaError::InvalidPresentation)?;
        let rel = slide
            .attribute((R_NS, "id"))
            .and_then(|s| rels.get(s))
            .ok_or(MediaError::InvalidRelationship)?;
        let part = rel.resolve(RT_SLIDE, "slides/", "ppt/slides/")?;
        if !is_el(slide, PM_NS, "sldId")
            || slides.len() >= 1000
            || id == 0
            || !ids.insert(id)
            || !numbered_part(&part, "ppt/slides/slide", ".xml")
            || !targets.insert(part.clone())
        {
            return Err(MediaError::InvalidPresentation);
        }
        slides.push((SlideId(id), part));
    }
    Ok(slides)
}

struct Reader<'a> {
    entries: &'a Entries,
    types: ContentTypes,
    // Cache failures too. A shared malformed payload is only scanned once.
    probes: BTreeMap<String, Result<(Codec, u64)>>,
}

impl Reader<'_> {
    fn clip(
        &mut self,
        id: MediaId,
        properties: Node<'_, '_>,
        timing_node: Option<Node<'_, '_>>,
        rels: &Relations,
    ) -> Result<MediaClip> {
        let mut sources = properties
            .descendants()
            .filter(|n| is_el(*n, P14_NS, "media") || is_el(*n, A_NS, "wavAudioFile"));
        let media = sources.next().ok_or(MediaError::ExternalOrLinked)?;
        if sources.next().is_some() || media.has_attribute((R_NS, "link")) {
            return Err(MediaError::ExternalOrLinked);
        }
        let rid = media
            .attribute((R_NS, "embed"))
            .filter(|s| s.len() <= 256)
            .ok_or(MediaError::ExternalOrLinked)?;
        let wav = is_el(media, A_NS, "wavAudioFile");
        let part = rels
            .get(rid)
            .ok_or(MediaError::InvalidRelationship)?
            .resolve(
                if wav { AUDIO_REL } else { MEDIA_REL },
                "../media/",
                "ppt/media/",
            )?;

        let bytes = self
            .entries
            .get(&part)
            .ok_or_else(|| MediaError::MissingPart(part.clone()))?;
        let mime = self
            .types
            .get(&format!("/{part}"))
            .or_else(|| {
                self.types
                    .get(&part.rsplit_once('.')?.1.to_ascii_lowercase())
            })
            .ok_or(MediaError::MissingContentType)?;
        let (codec, duration_ms) = self
            .probes
            .entry(part.clone())
            .or_insert_with(|| codec::probe(mime, bytes))
            .clone()?;
        let video = matches!(codec, Codec::H264 { .. });
        if wav && codec != Codec::PcmWav {
            return Err(MediaError::Unplayable);
        }
        // PowerPoint commonly pairs p14:media with an a:*File compatibility
        // link. It may corroborate the embed but cannot supply one itself.
        for link in properties
            .children()
            .filter(|n| is_el(*n, A_NS, "audioFile") || is_el(*n, A_NS, "videoFile"))
        {
            let other = link
                .attribute((R_NS, "link"))
                .and_then(|s| rels.get(s))
                .ok_or(MediaError::InvalidRelationship)?;
            let kind = if video { VIDEO_REL } else { AUDIO_REL };
            if other.resolve(kind, "../media/", "ppt/media/")? != part
                || is_el(link, A_NS, "videoFile") != video
            {
                return Err(MediaError::InvalidRelationship);
            }
        }
        let timing = timing::parse(timing_node, id.object)?;
        if timing.video.is_some_and(|v| v != video) {
            return Err(MediaError::InvalidTiming);
        }
        let (start_ms, end_ms) = timing::trim(media, duration_ms)?;
        Ok(MediaClip {
            relationship_id: rid.to_owned(),
            part,
            mime: mime.clone(),
            codec,
            duration_ms,
            start_ms,
            end_ms,
            looping: timing.looping,
            slide_span: timing.slide_span,
            volume: timing.volume,
            muted: timing.muted,
            start: timing.start,
        })
    }
}

fn is_media(n: Node<'_, '_>) -> bool {
    is_el(n, P14_NS, "media")
        || is_el(n, A_NS, "wavAudioFile")
        || is_el(n, A_NS, "audioFile")
        || is_el(n, A_NS, "videoFile")
}

pub(super) fn read(deck: &mut MediaDeck<'_>) -> Result<()> {
    let mut entries = read_archive(deck.original)?;
    let types = content_types(&entries)?;
    if types.get("/ppt/presentation.xml").map(String::as_str) != Some(PPTX_MAIN_CT) {
        return Err(MediaError::InvalidPresentation);
    }
    let mut reader = Reader {
        entries: &entries,
        types,
        probes: BTreeMap::new(),
    };
    for (slide, part) in slide_list(&entries)? {
        deck.slides.push(slide);
        let doc = xml(&entries, &part, PM_NS, "sld")?;
        let root = doc.root_element();
        let mut timings = timing::collect(root)?;
        let file = part
            .strip_prefix("ppt/slides/")
            .ok_or(MediaError::InvalidRelationship)?;
        let path = format!("ppt/slides/_rels/{file}.rels");
        let rels = if entries.contains_key(&path) {
            relations(&entries, &path)?
        } else {
            Relations::new()
        };
        let mut objects = BTreeSet::new();
        for node in root.descendants().filter(|n| is_el(*n, PM_NS, "cNvPr")) {
            let id = node
                .attribute("id")
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or(MediaError::InvalidPresentation)?;
            if id == 0 || !objects.insert(ObjectId(id)) {
                return Err(MediaError::InvalidPresentation);
            }
        }
        let mut bindings = BTreeSet::new();
        for properties in root
            .descendants()
            .filter(|n| is_el(*n, PM_NS, "nvPr") && n.descendants().any(is_media))
        {
            if deck.clips.len() + deck.diagnostics.len() >= MAX_MEDIA_ITEMS {
                return Err(MediaError::TooManyItems);
            }
            let object = properties
                .parent_element()
                .and_then(|parent| child(parent, PM_NS, "cNvPr"))
                .and_then(|n| n.attribute("id"))
                .and_then(|v| v.parse().ok())
                .map(ObjectId)
                .ok_or(MediaError::InvalidPresentation)?;
            let id = MediaId { slide, object };
            if !bindings.insert(object)
                || !properties.ancestors().any(|n| is_el(n, PM_NS, "spTree"))
            {
                return Err(MediaError::InvalidPresentation);
            }
            let clip = reader.clip(id, properties, timings.remove(&object), &rels);
            match clip {
                Ok(clip) => {
                    if let super::Start::OnClick(Some(target)) = clip.start {
                        if !objects.contains(&target) {
                            deck.diagnostics.push(MediaDiagnostic {
                                id: Some(id),
                                error: MediaError::InvalidTiming,
                            });
                            continue;
                        }
                    }
                    deck.clips.insert(id, clip);
                }
                Err(error) => deck.diagnostics.push(MediaDiagnostic {
                    id: Some(id),
                    error,
                }),
            }
        }
        if !timings.is_empty() {
            return Err(MediaError::InvalidTiming);
        }
    }
    for clip in deck.clips.values() {
        if let Some(data) = entries.remove(&clip.part) {
            deck.parts.insert(clip.part.clone(), data);
        }
    }
    Ok(())
}
