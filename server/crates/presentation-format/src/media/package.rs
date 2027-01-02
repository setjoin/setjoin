use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node};

use super::{
    codec, timing, Codec, MediaClip, MediaDeck, MediaDiagnostic, MediaError, MediaId,
    SourceDuration, MAX_MEDIA_ITEMS,
};
use crate::archive::{read_archive, Entries};
use crate::model::{numbered_part, PPTX_MAIN_CT, RT_OFFICE_DOCUMENT, RT_SLIDE};
use crate::ooxml::{
    child, is_el, parse_xml, part_text, A_NS, CT_NS, MC_NS, P14_NS, PKG_REL_NS, PM_NS, R_NS,
};
use crate::{ObjectId, SlideId};

mod write;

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
                .map(str::to_ascii_lowercase)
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
                .filter(|s| !s.trim().is_empty())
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
            .and_then(SlideId::from_ooxml)
            .ok_or(MediaError::InvalidPresentation)?;
        let rel = slide
            .attribute((R_NS, "id"))
            .and_then(|s| rels.get(s))
            .ok_or(MediaError::InvalidRelationship)?;
        let part = rel.resolve(RT_SLIDE, "slides/", "ppt/slides/")?;
        if !is_el(slide, PM_NS, "sldId")
            || slides.len() >= 1000
            || !ids.insert(id)
            || !numbered_part(&part, "ppt/slides/slide", ".xml")
            || !targets.insert(part.clone())
        {
            return Err(MediaError::InvalidPresentation);
        }
        slides.push((id, part));
    }
    Ok(slides)
}

struct Reader<'a> {
    entries: &'a Entries,
    types: ContentTypes,
    // Cache failures too. A shared malformed payload is only scanned once.
    probes: BTreeMap<String, Result<(Codec, SourceDuration)>>,
}

impl Reader<'_> {
    fn clip(
        &mut self,
        id: MediaId,
        properties: Node<'_, '_>,
        timing_node: Option<Node<'_, '_>>,
        rels: &Relations,
    ) -> Result<MediaClip> {
        let media = source(properties)?;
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
            .get(&format!("/{part}").to_ascii_lowercase())
            .or_else(|| {
                self.types
                    .get(&part.rsplit_once('.')?.1.to_ascii_lowercase())
            })
            .ok_or(MediaError::MissingContentType)?;
        let (codec, duration) = self
            .probes
            .entry(part.clone())
            .or_insert_with(|| codec::probe(mime, bytes))
            .clone()?;
        if wav && codec != Codec::PcmWav {
            return Err(MediaError::Unplayable);
        }
        let video = match codec {
            Codec::PcmWav | Codec::Mp3 | Codec::AacLc => false,
            Codec::H264 { .. } => true,
        };
        // PowerPoint commonly pairs p14:media with an a:*File compatibility
        // link. It may corroborate the embed but cannot supply one itself.
        for (index, link) in properties
            .descendants()
            .filter(|n| *n != media && is_media(*n))
            .enumerate()
        {
            if is_el(link, A_NS, "quickTimeFile") {
                return Err(MediaError::ExternalOrLinked);
            }
            if wav
                || index != 0
                || link.parent_element() != Some(properties)
                || link.has_attribute((R_NS, "embed"))
            {
                return Err(MediaError::InvalidRelationship);
            }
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
        if timing_node.is_some_and(|node| {
            in_alternate_content(node)
                || node
                    .ancestors()
                    .any(|n| is_el(n, PM_NS, "extLst") || is_el(n, A_NS, "extLst"))
        }) {
            return Err(MediaError::InvalidTiming);
        }
        let timing = timing::parse(timing_node, id.object)?;
        if timing.video.is_some_and(|v| v != video) {
            return Err(MediaError::InvalidTiming);
        }
        let (start_ms, end_ms) = timing::trim(media, duration)?;
        Ok(MediaClip {
            relationship_id: rid.to_owned(),
            part,
            mime: mime.clone(),
            codec,
            duration,
            duration_ms: duration.ceil_ms(),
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
        || is_el(n, A_NS, "quickTimeFile")
}

fn in_alternate_content(node: Node<'_, '_>) -> bool {
    node.ancestors()
        .any(|n| is_el(n, MC_NS, "AlternateContent"))
}

fn is_shape_property(node: Node<'_, '_>) -> bool {
    let Some(nv) = node.parent_element() else {
        return false;
    };
    let Some(shape) = nv.parent_element() else {
        return false;
    };
    let paired = [
        ("pic", "nvPicPr"),
        ("sp", "nvSpPr"),
        ("grpSp", "nvGrpSpPr"),
        ("cxnSp", "nvCxnSpPr"),
        ("graphicFrame", "nvGraphicFramePr"),
    ]
    .iter()
    .any(|&(kind, props)| is_el(shape, PM_NS, kind) && is_el(nv, PM_NS, props));
    paired
        && shape
            .ancestors()
            .skip(1)
            .find(|n| !is_el(*n, PM_NS, "grpSp"))
            .is_some_and(|n| is_el(n, PM_NS, "spTree"))
}

fn source<'a, 'i>(properties: Node<'a, 'i>) -> Result<Node<'a, 'i>> {
    let mut sources = properties
        .descendants()
        .filter(|n| is_el(*n, P14_NS, "media") || is_el(*n, A_NS, "wavAudioFile"));
    let media = sources.next().ok_or(MediaError::ExternalOrLinked)?;
    if sources.next().is_some() || media.has_attribute((R_NS, "link")) {
        return Err(MediaError::ExternalOrLinked);
    }
    if !is_shape_property(properties) {
        return Err(MediaError::InvalidRelationship);
    }
    let parent = media
        .parent_element()
        .ok_or(MediaError::InvalidRelationship)?;
    if parent != properties {
        let list = parent
            .parent_element()
            .ok_or(MediaError::InvalidRelationship)?;
        if !is_el(parent, PM_NS, "ext")
            || !is_el(list, PM_NS, "extLst")
            || list.parent_element() != Some(properties)
        {
            return Err(MediaError::InvalidRelationship);
        }
    }
    Ok(media)
}

fn bindings<'a, 'i>(root: Node<'a, 'i>) -> impl Iterator<Item = Result<(ObjectId, Node<'a, 'i>)>> {
    root.descendants()
        .filter(|n| is_el(*n, PM_NS, "nvPr") && n.descendants().any(is_media))
        .map(|properties| {
            let parent = properties
                .parent_element()
                .ok_or(MediaError::InvalidPresentation)?;
            let mut identities = parent.children().filter(|n| is_el(*n, PM_NS, "cNvPr"));
            let identity = identities.next().ok_or(MediaError::InvalidPresentation)?;
            let shape = parent
                .parent_element()
                .ok_or(MediaError::InvalidPresentation)?;
            if identities.next().is_some()
                || parent
                    .children()
                    .any(|n| n != properties && is_el(n, PM_NS, "nvPr"))
                || shape
                    .children()
                    .any(|n| n != parent && n.tag_name() == parent.tag_name())
            {
                return Err(MediaError::InvalidPresentation);
            }
            let object = identity
                .attribute("id")
                .and_then(|v| v.parse().ok())
                .map(ObjectId)
                .ok_or(MediaError::InvalidPresentation)?;
            Ok((object, properties))
        })
}

fn slide_rels(part: &str) -> Result<String> {
    let file = part
        .strip_prefix("ppt/slides/")
        .ok_or(MediaError::InvalidRelationship)?;
    Ok(format!("ppt/slides/_rels/{file}.rels"))
}

fn shape_tree<'a, 'i>(mut node: Node<'a, 'i>) -> Result<Node<'a, 'i>> {
    for name in ["cSld", "spTree"] {
        let mut children = node.children().filter(|n| is_el(*n, PM_NS, name));
        node = children.next().ok_or(MediaError::InvalidPresentation)?;
        if children.next().is_some() {
            return Err(MediaError::InvalidPresentation);
        }
    }
    Ok(node)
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
        let tree = shape_tree(root)?;
        let mut timings = timing::collect(root)?;
        let path = slide_rels(&part)?;
        let rels = if entries.contains_key(&path) {
            relations(&entries, &path)?
        } else {
            Relations::new()
        };
        let mut objects = BTreeMap::new();
        for node in root.descendants().filter(|n| is_el(*n, PM_NS, "cNvPr")) {
            if node.ancestors().find(|n| {
                is_el(*n, PM_NS, "spTree")
                    || is_el(*n, PM_NS, "extLst")
                    || is_el(*n, A_NS, "extLst")
            }) != Some(tree)
            {
                return Err(MediaError::InvalidPresentation);
            }
            let id = node
                .attribute("id")
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or(MediaError::InvalidPresentation)?;
            if id == 0 || objects.insert(ObjectId(id), node).is_some() {
                return Err(MediaError::InvalidPresentation);
            }
        }
        let mut bound = BTreeSet::new();
        for binding in bindings(root) {
            if deck.clips.len() + deck.diagnostics.len() >= MAX_MEDIA_ITEMS {
                return Err(MediaError::TooManyItems);
            }
            let (object, properties) = binding?;
            let id = MediaId { slide, object };
            if !bound.insert(object) {
                return Err(MediaError::InvalidPresentation);
            }
            let clip = reader.clip(id, properties, timings.remove(&object), &rels);
            match clip {
                Ok(clip) => {
                    if let super::Start::OnClick(Some(target)) = clip.start {
                        if !objects.get(&target).copied().is_some_and(is_shape_property) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::{inspect, PlaybackError};
    use crate::tests::fixture::{Fixture, CONTENT_TYPES_PART, PRESENTATION_PART};
    use crate::Bounds;

    const SLIDE: &str = "ppt/slides/slide1.xml";
    const RELS: &str = "ppt/slides/_rels/slide1.xml.rels";
    const PART: &str = "ppt/media/cue.mp3";
    const CUE: MediaId = MediaId {
        slide: SlideId(256),
        object: ObjectId(5),
    };
    const BOX: Bounds = Bounds {
        x: 100,
        y: 200,
        w: 914_400,
        h: 914_400,
    };

    fn mp3_package() -> Fixture {
        let mut package = Fixture::standard();
        let mut frame = vec![0xffu8, 0xfb, 0x90, 0x64];
        frame.resize(417, 0);
        package.set(PART, frame.repeat(2));
        package.replace(
            CONTENT_TYPES_PART,
            "</Types>",
            r#"<Default Extension="mp3" ContentType="audio/mpeg"/></Types>"#,
        );
        package.replace(
            RELS,
            "</Relationships>",
            &format!(
                r#"<Relationship Id="cue" Type="{MEDIA_REL}" Target="../media/cue.mp3"/>
                <Relationship Id="audio" Type="{AUDIO_REL}" Target="../media/cue.mp3"/>
                </Relationships>"#
            ),
        );
        package.replace(
            SLIDE,
            "</p:spTree>",
            &format!(
                r#"<p:pic><p:nvPicPr><p:cNvPr id="5" name="Cue"/><p:nvPr>
                <a:audioFile r:link="audio"/>
                <p14:media xmlns:p14="{P14_NS}" r:embed="cue"><p14:trim st="2"/></p14:media>
                </p:nvPr></p:nvPicPr></p:pic></p:spTree>"#
            ),
        );
        package.replace(
            SLIDE,
            "</p:sld>",
            r#"<p:timing><p:tnLst><p:audio><p:cMediaNode numSld="2">
                <p:cTn repeatCount="indefinite"/>
                <p:tgtEl><p:spTgt spid="5"/></p:tgtEl>
                </p:cMediaNode></p:audio></p:tnLst></p:timing></p:sld>"#,
        );
        package
    }

    #[test]
    fn save_trims_shared_audio_by_object_and_preserves_fractional_eof() {
        let mut package = mp3_package();
        let other = MediaId {
            object: ObjectId(6),
            ..CUE
        };
        package.replace(
            SLIDE,
            "</p:spTree>",
            &format!(
                r#"<p:pic><p:nvPicPr><p:cNvPr id="6" name="Second"/><p:nvPr>
                <m:media xmlns:m="{P14_NS}" r:embed="cue"/>
                </p:nvPr></p:nvPicPr></p:pic></p:spTree>"#
            ),
        );
        let original = package.bytes();
        let mut deck = inspect(&original);
        assert_eq!(deck.to_bytes().unwrap(), original);
        deck.set_trim(CUE, 4, 40).unwrap();
        deck.set_trim_to_end(other, 52).unwrap();
        assert_eq!(deck.set_trim(other, 52, 53), Err(MediaError::InvalidTrim));
        let copy = deck.to_bytes().unwrap();
        assert_eq!(deck.to_bytes().unwrap(), copy);
        assert_eq!(deck.original_bytes(), original);
        assert_eq!(inspect(&original).clips()[&CUE].start_ms, 2);
        let saved = inspect(&copy);
        assert_eq!(saved.diagnostics(), &[]);
        assert_eq!(saved.clips(), deck.clips());
        assert_eq!(saved.payload(other), Some(package.entries[PART].as_slice()));
        assert_eq!(saved.clips()[&other].duration_ticks(), (2304, 44_100));
        let mut entries = read_archive(&copy).unwrap();
        let slide = String::from_utf8(entries.remove(SLIDE).unwrap()).unwrap();
        assert!(slide.contains(r#"st="4" end="40""#));
        assert!(slide.contains(r#"st="52"/>"#));
        assert!(slide.contains(r#"<p:cTn repeatCount="indefinite"/>"#));
        package.entries.remove(SLIDE);
        assert_eq!(entries, package.entries);
    }

    #[test]
    fn inserted_media_must_fit_drawingml_transform_ranges() {
        let original = Fixture::standard().bytes();
        let deck = inspect(&original);
        let source = mp3_package();
        let audio = &source.entries[PART];
        let min = -27_273_042_329_600;
        let max = 27_273_042_316_900;
        for bounds in [
            Bounds { x: min - 1, ..BOX },
            Bounds { y: max + 1, ..BOX },
            Bounds { w: max + 1, ..BOX },
            Bounds { h: max + 1, ..BOX },
        ] {
            assert_eq!(
                deck.insert_media(CUE, bounds, "audio/mpeg", audio, 0, None),
                Err(MediaError::InvalidPresentation)
            );
        }
        let bounds = Bounds::new(min, max, max, 1).unwrap();
        let copy = deck
            .insert_media(CUE, bounds, "audio/mpeg", audio, 0, None)
            .unwrap();
        assert_eq!(inspect(&copy).payload(CUE), Some(audio.as_slice()));
    }

    #[test]
    fn insert_audio_validates_the_payload_and_window_before_returning_a_copy() {
        let mut package = Fixture::standard();
        package.entries.remove(RELS);
        let original = package.bytes();
        let deck = inspect(&original);
        let source = mp3_package();
        let audio = &source.entries[PART];
        for (start, end) in [(10, Some(10)), (20, Some(1)), (0, Some(53)), (53, None)] {
            assert_eq!(
                deck.insert_media(CUE, BOX, "audio/mpeg", audio, start, end),
                Err(MediaError::InvalidTrim)
            );
        }
        for (mime, error) in [
            ("audio/unknown", MediaError::UnknownCodec),
            ("audio/wav", MediaError::Unplayable),
            ("video/mp4", MediaError::Unplayable),
        ] {
            assert_eq!(
                deck.insert_media(CUE, BOX, mime, audio, 0, None),
                Err(error)
            );
        }
        let copy = deck
            .insert_media(CUE, BOX, "audio/mpeg", audio, 1, Some(52))
            .unwrap();
        assert!(deck.clips().is_empty());
        assert_eq!(deck.original_bytes(), original);
        let saved = inspect(&copy);
        let clip = &saved.clips()[&CUE];
        assert_eq!(
            (clip.codec, clip.start_ms, clip.end_ms),
            (Codec::Mp3, 1, 52)
        );
        assert_eq!(saved.payload(CUE), Some(audio.as_slice()));
        assert_eq!(
            saved.insert_media(CUE, BOX, "audio/mpeg", audio, 0, None),
            Err(MediaError::InvalidRelationship)
        );
        assert_eq!(saved.to_bytes().unwrap(), copy);
    }

    #[test]
    fn wav_trims_save_on_p14_embeddings_but_never_corrupt_legacy_audio() {
        let mut wav = b"RIFF\x34\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
        wav.extend_from_slice(b"\x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x10\0\0\0");
        wav.extend_from_slice(&[128; 16]);
        let original = Fixture::standard().bytes();
        let copy = inspect(&original)
            .insert_media(CUE, BOX, "audio/wav", &wav, 1, None)
            .unwrap();
        let saved = inspect(&copy);
        let clip = &saved.clips()[&CUE];
        assert_eq!((clip.start_ms, clip.end_ms), (1, 2));
        assert_eq!(saved.payload(CUE), Some(wav.as_slice()));

        let mut legacy = Fixture {
            entries: read_archive(&copy).unwrap(),
        };
        let mut slide = legacy.text(SLIDE);
        let target = {
            let doc = parse_xml(SLIDE, &slide).unwrap();
            let (_, props) = bindings(doc.root_element()).next().unwrap().unwrap();
            props.range()
        };
        slide.replace_range(
            target,
            r#"<p:nvPr><a:wavAudioFile r:embed="rFile5"/></p:nvPr>"#,
        );
        legacy.set(SLIDE, slide);
        let bytes = legacy.bytes();
        let mut deck = inspect(&bytes);
        deck.set_trim(CUE, 0, 1).unwrap();
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidTrim));
        assert_eq!(deck.payload(CUE), Some(wav.as_slice()));
        assert_eq!(deck.original_bytes(), bytes);

        let mut ambiguous = Fixture {
            entries: legacy.entries.clone(),
        };
        ambiguous.replace(
            SLIDE,
            r#"<a:wavAudioFile r:embed="rFile5"/>"#,
            r#"<a:wavAudioFile r:embed="rFile5"/><a:audioFile r:link="rFile5"/>"#,
        );
        let bytes = ambiguous.bytes();
        let deck = inspect(&bytes);
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidRelationship));

        legacy.replace(
            SLIDE,
            r#"<a:wavAudioFile r:embed="rFile5"/>"#,
            r#"<a:wavAudioFile r:embed="rFile5"><p14:trim st="1"/></a:wavAudioFile>"#,
        );
        let bytes = legacy.bytes();
        let deck = inspect(&bytes);
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidTrim));
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn invalid_source_blocks_save_without_losing_the_input() {
        for bad in [
            r#"<p14:trim st="+2"/>"#,
            r#"<p14:trim p14:end="100"/>"#,
            r#"<trim st="50" end="1"/>"#,
            r#"<p14:extLst><p14:trim end="53"/></p14:extLst>"#,
            r#"<p14:trim end="53"/>"#,
            r#"<p14:trim st="2"/><p14:trim end="5"/>"#,
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, r#"<p14:trim st="2"/>"#, bad);
            let original = package.bytes();
            let deck = inspect(&original);
            assert_eq!(deck.to_bytes(), Err(MediaError::InvalidTrim));
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.original_bytes(), original);
        }
        let mut package = mp3_package();
        package.replace(CONTENT_TYPES_PART, "audio/mpeg", "audio/unknown");
        let original = package.bytes();
        let deck = inspect(&original);
        assert_eq!(deck.to_bytes(), Err(MediaError::UnknownCodec));
        assert_eq!(deck.original_bytes(), original);
    }

    #[test]
    fn inspection_validates_the_entire_powerpoint_slide_id_range() {
        for id in [0, 1, 255, 256, 257, 2_147_483_647, 2_147_483_648, u32::MAX] {
            let mut package = mp3_package();
            package.replace(
                PRESENTATION_PART,
                r#"<p:sldId id="256""#,
                &format!(r#"<p:sldId id="{id}""#),
            );
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(deck.original_bytes(), bytes);
            let cue = MediaId {
                slide: SlideId(id),
                ..CUE
            };
            if matches!(id, 256 | 2_147_483_647) {
                assert_eq!(deck.diagnostics(), &[]);
                assert_eq!(
                    deck.slides(),
                    [SlideId(id), SlideId(257), SlideId(258), SlideId(259)]
                );
                assert_eq!(deck.payload(cue), Some(package.entries[PART].as_slice()));
            } else {
                // 257 is in range but occupied by the second slide.
                assert_eq!(
                    deck.diagnostics(),
                    &[MediaDiagnostic {
                        id: None,
                        error: MediaError::InvalidPresentation
                    }],
                    "id={id}"
                );
                assert!(deck.clips().is_empty());
                assert!(deck.slides().is_empty());
                assert_eq!(deck.payload(cue), None);
            }
        }
    }

    #[test]
    fn media_shape_with_two_distinct_identities_blocks_playback_and_save() {
        let mut package = mp3_package();
        package.replace(
            SLIDE,
            r#"<p:cNvPr id="5" name="Cue"/>"#,
            r#"<p:cNvPr id="5" name="Cue"/><p:cNvPr id="6" name="Other"/>"#,
        );
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert_eq!(
            deck.diagnostics(),
            &[MediaDiagnostic {
                id: None,
                error: MediaError::InvalidPresentation,
            }]
        );
        assert!(deck.clips().is_empty());
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidPresentation));
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn media_requires_unambiguous_nonvisual_properties() {
        for extra in [
            r#"<p:nvPicPr><p:cNvPr id="6" name="Other"/><p:nvPr/></p:nvPicPr><p:nvPicPr>"#,
            "<p:nvPicPr><p:nvPr/>",
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, "<p:nvPicPr>", extra);
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert!(deck.slides().is_empty());
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.to_bytes(), Err(MediaError::InvalidPresentation));
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn fallback_branches_cannot_supply_unconditional_media_or_timing() {
        for (tag, error) in [
            ("pic", MediaError::InvalidRelationship),
            ("audio", MediaError::InvalidTiming),
            ("sp", MediaError::InvalidTiming),
        ] {
            let mut package = mp3_package();
            if tag == "sp" {
                package.replace(
                    SLIDE,
                    r#"<p:cTn repeatCount="indefinite"/>"#,
                    r#"<p:cTn><p:stCondLst><p:cond evt="onClick">
                    <p:tgtEl><p:spTgt spid="2"/></p:tgtEl>
                    </p:cond></p:stCondLst></p:cTn>"#,
                );
            }
            package.replace(
                SLIDE,
                &format!("<p:{tag}>"),
                &format!(
                    r#"<mc:AlternateContent xmlns:mc="{MC_NS}"><mc:Choice Requires="a"/>
                    <mc:Fallback><p:{tag}>"#
                ),
            );
            package.replace(
                SLIDE,
                &format!("</p:{tag}>"),
                &format!("</p:{tag}></mc:Fallback></mc:AlternateContent>"),
            );
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(deck.to_bytes(), Err(error.clone()));
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: Some(CUE),
                    error,
                }]
            );
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn extension_timing_cannot_start_embedded_audio() {
        for prefix in ["p", "a"] {
            let mut package = mp3_package();
            package.replace(
                SLIDE,
                r#"<p:cTn repeatCount="indefinite"/>"#,
                r#"<p:cTn><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn>"#,
            );
            package.replace(
                SLIDE,
                "<p:tnLst>",
                &format!(r#"<{prefix}:extLst><{prefix}:ext uri="other"><p:tnLst>"#),
            );
            package.replace(
                SLIDE,
                "</p:tnLst>",
                &format!("</p:tnLst></{prefix}:ext></{prefix}:extLst>"),
            );
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: Some(CUE),
                    error: MediaError::InvalidTiming,
                }]
            );
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.to_bytes(), Err(MediaError::InvalidTiming));
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn case_equivalent_media_override_takes_precedence_over_default() {
        let mut package = mp3_package();
        package.replace(
            CONTENT_TYPES_PART,
            "</Types>",
            r#"<Override PartName="/ppt/media/CUE.mp3" ContentType="audio/wav"/></Types>"#,
        );
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.to_bytes(), Err(MediaError::Unplayable));
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn case_equivalent_media_parts_block_playback_and_save() {
        let mut package = mp3_package();
        package.set("ppt/media/CUE.mp3", vec![0u8]);
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert!(matches!(
            deck.to_bytes(),
            Err(MediaError::Package(reason)) if reason.code == crate::ReadOnlyCode::Archive
        ));
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn extension_pictures_cannot_bind_media_but_grouped_pictures_can() {
        let mut package = mp3_package();
        package.replace(
            SLIDE,
            "<p:pic>",
            r#"<p:grpSp><p:nvGrpSpPr><p:cNvPr id="6" name="Group"/>
            <p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:pic>"#,
        );
        package.replace(SLIDE, "</p:pic>", "</p:pic></p:grpSp>");
        let grouped = package.bytes();
        let deck = inspect(&grouped);
        assert!(deck.diagnostics().is_empty());
        assert!(deck.payload(CUE).is_some());

        let mut package = mp3_package();
        package.replace(SLIDE, "<p:pic>", r#"<p:extLst><p:ext uri="other"><p:pic>"#);
        package.replace(SLIDE, "</p:pic>", "</p:pic></p:ext></p:extLst>");
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidPresentation));
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn media_and_click_targets_must_belong_to_slide_shapes() {
        for (tag, error) in [
            ("pic", MediaError::InvalidRelationship),
            ("nvPicPr", MediaError::InvalidRelationship),
            ("sp", MediaError::InvalidTiming),
        ] {
            let mut package = mp3_package();
            package.replace(
                SLIDE,
                r#"<p:cTn repeatCount="indefinite"/>"#,
                r#"<p:cTn><p:stCondLst><p:cond evt="onClick">
                <p:tgtEl><p:spTgt spid="2"/></p:tgtEl>
                </p:cond></p:stCondLst></p:cTn>"#,
            );
            if tag == "nvPicPr" {
                package.replace(SLIDE, "<p:nvPicPr>", "<p:nvSpPr>");
                package.replace(SLIDE, "</p:nvPicPr>", "</p:nvSpPr>");
            } else {
                let open = format!("<p:{tag}>");
                let close = format!("</p:{tag}>");
                package.replace(SLIDE, &open, &format!("<p:spPr>{open}"));
                package.replace(SLIDE, &close, &format!("{close}</p:spPr>"));
            }
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert!(deck.clips().is_empty());
            assert_eq!(deck.to_bytes(), Err(error));
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn media_requires_one_direct_slide_shape_tree() {
        for (from, to) in [
            ("<p:cSld>", "<p:cSld/><p:cSld>"),
            ("<p:spTree>", "<p:spTree/><p:spTree>"),
            ("<p:pic>", "</p:spTree><p:extLst><p:spTree><p:pic>"),
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, from, to);
            if from == "<p:pic>" {
                package.replace(SLIDE, "</p:cSld>", "</p:extLst></p:cSld>");
            }
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert!(deck.slides().is_empty());
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.to_bytes(), Err(MediaError::InvalidPresentation));
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn duplicate_slide_timing_blocks_media_even_when_one_tree_is_empty() {
        let mut package = mp3_package();
        package.replace(SLIDE, "</p:sld>", "<p:timing/></p:sld>");
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert_eq!(
            deck.diagnostics(),
            &[MediaDiagnostic {
                id: None,
                error: MediaError::InvalidTiming,
            }]
        );
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidTiming));
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn media_binding_requires_one_unambiguous_shape_target() {
        let target = r#"<p:tgtEl><p:spTgt spid="5"/></p:tgtEl>"#;
        for replacement in [
            format!("{target}{target}"),
            r#"<p:tgtEl><p:spTgt spid="5"/><p:spTgt spid="2"/></p:tgtEl>"#.to_owned(),
            r#"<p:tgtEl><p:sldTgt/><p:spTgt spid="5"/></p:tgtEl>"#.to_owned(),
            r#"<p:tgtEl><p:spTgt spid="5"><p:subSp spid="6"/></p:spTgt></p:tgtEl>"#.to_owned(),
            r#"<p:tgtEl>other<p:spTgt spid="5"/></p:tgtEl>"#.to_owned(),
            r#"<p:tgtEl><p:spTgt spid="5">other</p:spTgt></p:tgtEl>"#.to_owned(),
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, target, &replacement);
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: None,
                    error: MediaError::InvalidTiming
                }]
            );
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.to_bytes(), Err(MediaError::InvalidTiming));
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn explicit_click_targets_survive_a_trim_edit() {
        for (target, trigger) in [
            ("<p:sldTgt/>", None),
            (r#"<p:spTgt spid="2"/>"#, Some(ObjectId(2))),
        ] {
            let mut package = mp3_package();
            package.replace(
                SLIDE,
                r#"<p:cTn repeatCount="indefinite"/>"#,
                &format!(
                    r#"<p:cTn><p:stCondLst><p:cond evt="onClick"><p:tgtEl>{target}</p:tgtEl>
                    </p:cond></p:stCondLst></p:cTn>"#
                ),
            );
            let bytes = package.bytes();
            let mut deck = inspect(&bytes);
            deck.set_trim(CUE, 4, 40).unwrap();
            let copy = deck.to_bytes().unwrap();
            let saved = inspect(&copy);
            assert_eq!(saved.diagnostics(), &[]);
            let clip = &saved.clips()[&CUE];
            assert_eq!(clip.start, crate::media::Start::OnClick(trigger));
            assert_eq!((clip.start_ms, clip.end_ms), (4, 40));
            assert_eq!(saved.to_bytes().unwrap(), copy);
        }
    }

    #[test]
    fn ambiguous_media_timing_never_exposes_the_clip() {
        for timing in [
            r#"<p:cTn><p:stCondLst><p:cond p:evt="onClick"/></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond p:delay="500"/></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond event="onClick"/></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond>onClick</p:cond></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst>onClick<p:cond/></p:stCondLst></p:cTn>"#,
            r#"<p:cTn/><p:cTn repeatCount="indefinite"/>"#,
            r#"<p:cTn><p:stCondLst><p:cond delay="0"/></p:stCondLst><p:stCondLst><p:cond evt="onClick"/></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond delay="0"/></p:stCondLst><p:stCondLst/></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond evt="onClick"><p:tgtEl><p:sldTgt/><p:spTgt spid="2"/></p:tgtEl></p:cond></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond evt="onClick"><p:tgtEl><p:spTgt spid="2"><p:txEl><p:pRg st="0" end="0"/></p:txEl></p:spTgt></p:tgtEl></p:cond></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond evt="onClick"><p:tgtEl><p:sldTgt/></p:tgtEl><p:tgtEl><p:spTgt spid="2"/></p:tgtEl></p:cond></p:stCondLst></p:cTn>"#,
            r#"<p:cTn><p:stCondLst><p:cond delay="indefinite"><p:tgtEl><p:spTgt spid="2"/></p:tgtEl></p:cond></p:stCondLst></p:cTn>"#,
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, r#"<p:cTn repeatCount="indefinite"/>"#, timing);
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(deck.original_bytes(), bytes);
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: Some(CUE),
                    error: MediaError::InvalidTiming
                }]
            );
            assert!(deck.clips().is_empty());
            assert_eq!(deck.payload(CUE), None);
        }

        // Only direct PresentationML containers control this media node.
        for timing in [
            "",
            "<p:cTn/>",
            r#"<p:cTn><p:childTnLst><p:par><p:cTn><p:stCondLst/></p:cTn></p:par></p:childTnLst></p:cTn>"#,
            r#"<a:cTn/><p:cTn><a:stCondLst/></p:cTn>"#,
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, r#"<p:cTn repeatCount="indefinite"/>"#, timing);
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(deck.diagnostics(), &[]);
            assert_eq!(
                deck.clips()[&CUE].start,
                crate::media::Start::OnClick(Some(CUE.object))
            );
        }
    }

    #[test]
    fn mp3_trim_and_seek_respect_the_partial_final_millisecond() {
        let mut package = mp3_package();
        package.replace(SLIDE, r#"repeatCount="indefinite""#, "");
        let bytes = package.bytes();
        let mut deck = inspect(&bytes);
        assert_eq!(deck.diagnostics(), &[]);
        let clip = &deck.clips()[&CUE];
        assert_eq!(clip.codec, Codec::Mp3);
        assert_eq!(clip.duration_ticks(), (2304, 44_100));
        assert_eq!((clip.duration_ms, clip.start_ms, clip.end_ms), (53, 2, 53));
        deck.set_trim(CUE, 0, 52).unwrap();
        assert_eq!(deck.set_trim(CUE, 0, 53), Err(MediaError::InvalidTrim));
        assert_eq!(deck.clips()[&CUE].end_ms, 52);
        deck.set_trim_to_end(CUE, 52).unwrap();
        let mut player = deck.controller();
        player.enter_slide(CUE.slide).unwrap();
        player.click(Some(CUE.object));
        player.seek(CUE, 52).unwrap();
        assert_eq!(player.seek(CUE, 53), Err(PlaybackError::OutsideTrim));
        player.advance(0);
        assert_eq!(player.positions()[&CUE], 52);
        player.advance(1);
        assert!(player.positions().is_empty());
        assert_eq!(deck.payload(CUE).unwrap().len(), 834);
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn fractional_loops_keep_phase_across_ticks_pause_and_slide_changes() {
        let bytes = mp3_package().bytes();
        let deck = inspect(&bytes);
        let mut player = deck.controller();
        player.enter_slide(CUE.slide).unwrap();
        player.click(Some(CUE.object));
        // 2304 samples at 44.1 kHz minus 2 ms gives exactly 2462/49 ms.
        player.advance(51);
        player.pause();
        player.enter_slide(SlideId(257)).unwrap();
        player.advance(u64::MAX);
        player.resume();
        for _ in 51..2461 {
            player.advance(1);
        }
        assert_eq!(player.positions()[&CUE], 51);
        player.advance(1);
        assert_eq!(player.positions()[&CUE], 2);
        player.advance(u64::MAX);
        let offset = (u128::from(u64::MAX) * 49 % 2462) / 49;
        assert_eq!(player.positions()[&CUE], 2 + offset as u64);
        player.seek(CUE, 2).unwrap();
        player.advance(2462);
        assert_eq!(player.positions()[&CUE], 2);
    }

    #[test]
    fn mp3_cannot_supply_video_timing_or_a_legacy_wave_embed() {
        let mut video = mp3_package();
        video.replace(SLIDE, "<p:audio>", "<p:video>");
        video.replace(SLIDE, "</p:audio>", "</p:video>");
        let mut wave = mp3_package();
        wave.replace(SLIDE, "<p14:media ", "<a:wavAudioFile ");
        wave.replace(SLIDE, "</p14:media>", "</a:wavAudioFile>");
        wave.replace(RELS, MEDIA_REL, AUDIO_REL);
        for (package, error) in [
            (video, MediaError::InvalidTiming),
            (wave, MediaError::Unplayable),
        ] {
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: Some(CUE),
                    error
                }]
            );
            assert!(deck.payload(CUE).is_none());
        }
    }

    #[test]
    fn blank_relationship_ids_cannot_bind_media() {
        for (id, reference) in [("cue", "embed"), ("audio", "link")] {
            let mut package = mp3_package();
            package.replace(RELS, &format!(r#"Id="{id}""#), r#"Id="  ""#);
            package.replace(
                SLIDE,
                &format!(r#"r:{reference}="{id}""#),
                &format!(r#"r:{reference}="  ""#),
            );
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: None,
                    error: MediaError::InvalidRelationship,
                }]
            );
            assert_eq!(deck.payload(CUE), None);
            assert_eq!(deck.to_bytes(), Err(MediaError::InvalidRelationship));
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn nested_extension_data_cannot_supply_a_media_embed() {
        let mut package = mp3_package();
        package.replace(
            SLIDE,
            "<p14:media ",
            r#"<p:extLst><p:ext uri="other"><a:extLst><p14:media "#,
        );
        package.replace(
            SLIDE,
            "</p14:media>",
            "</p14:media></a:extLst></p:ext></p:extLst>",
        );
        let bytes = package.bytes();
        let deck = inspect(&bytes);
        assert_eq!(
            deck.diagnostics(),
            &[MediaDiagnostic {
                id: Some(CUE),
                error: MediaError::InvalidRelationship,
            }]
        );
        assert_eq!(deck.payload(CUE), None);
        assert_eq!(deck.to_bytes(), Err(MediaError::InvalidRelationship));
        assert_eq!(deck.original_bytes(), bytes);
    }

    #[test]
    fn compatibility_links_cannot_hide_unresolved_media_references() {
        for (link, error) in [
            (
                r#"<a:audioFile r:link="audio"/><a:audioFile r:link="audio"/>"#,
                MediaError::InvalidRelationship,
            ),
            (
                r#"<a:quickTimeFile r:link="missing"/>"#,
                MediaError::ExternalOrLinked,
            ),
            (
                r#"<p:extLst><p:ext uri="test"><a:audioFile r:link="missing"/></p:ext></p:extLst>"#,
                MediaError::InvalidRelationship,
            ),
            (
                r#"<a:audioFile r:link="audio" r:embed="missing"/>"#,
                MediaError::InvalidRelationship,
            ),
        ] {
            let mut package = mp3_package();
            package.replace(SLIDE, r#"<a:audioFile r:link="audio"/>"#, link);
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(deck.to_bytes(), Err(error.clone()));
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: Some(CUE),
                    error
                }]
            );
            assert!(deck.payload(CUE).is_none());
            assert_eq!(deck.original_bytes(), bytes);
        }
    }

    #[test]
    fn invalid_mp3_bindings_and_overlong_trims_never_expose_the_part() {
        for (part, before, after, error) in [
            (RELS, AUDIO_REL, VIDEO_REL, MediaError::InvalidRelationship),
            (SLIDE, r#"st="2""#, r#"end="53""#, MediaError::InvalidTrim),
            (
                CONTENT_TYPES_PART,
                "audio/mpeg",
                "audio/wav",
                MediaError::Unplayable,
            ),
        ] {
            let mut package = mp3_package();
            package.replace(part, before, after);
            let bytes = package.bytes();
            let deck = inspect(&bytes);
            assert_eq!(
                deck.diagnostics(),
                &[MediaDiagnostic {
                    id: Some(CUE),
                    error
                }]
            );
            assert!(deck.clips().is_empty());
            assert!(deck.payload(CUE).is_none());
        }
    }
}
