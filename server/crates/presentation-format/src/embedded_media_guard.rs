//! Whole-package preflight for the narrow PPTX slice plus embedded PCM WAV
//! and H.264/AAC MP4. Call [inspect] before offering playback. External links
//! (even click-only hyperlinks), unknown parts, unbound media and automatic
//! starts are refused. No input is rewritten or fetched. Success describes
//! only this policy, not native Office execution safety.
//!
//! The archive and XML budgets of the editor apply, with a 100:1 maximum
//! expansion per entry (including small entries), 4096 relationships, 256
//! clips and 256 distinct payloads of at most 16 MiB each, 32 MiB combined.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use roxmltree::Node;
use zip::ZipArchive;

use crate::archive::{MAX_ARCHIVE_BYTES, MAX_ENTRIES, MAX_TOTAL_UNCOMPRESSED};
use crate::media::{self, MediaError, Start, MAX_MEDIA_ITEMS, MAX_MEDIA_PART_BYTES};
use crate::model::{
    is_allowed_part, numbered_part, RT_CORE, RT_EXTENDED, RT_OFFICE_DOCUMENT, RT_PRES_PROPS,
    RT_SLIDE, RT_SLIDE_LAYOUT, RT_SLIDE_MASTER, RT_TABLE_STYLES, RT_THEME, RT_VIEW_PROPS,
};
use crate::ooxml::{
    has_non_whitespace_text, is_el, parse_xml, A_NS, CT_NS, MAX_XML_BYTES, P14_NS, PKG_REL_NS,
    PM_NS, R_NS, XML_NS,
};

const MEDIA: &str = "http://schemas.microsoft.com/office/2007/relationships/media";
const AUDIO: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/audio";
const VIDEO: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/video";
const MAX_MEDIA_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RATIO: u64 = 100;
const MAX_RELATIONSHIPS: usize = 4096;
const MAX_NAME: usize = 512;

/// Fixed codes only. No XML, URLs, ZIP names, IDs or parser messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnostic {
    InvalidArchive,
    SizeLimit,
    CountLimit,
    CompressionRatio,
    UnsupportedPart,
    InvalidXml,
    InvalidRelationship,
    ExternalOrUnsafeTarget,
    UnsupportedMediaType,
    InvalidMedia,
    UnboundMedia,
    AutoplayRisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Report {
    pub media_parts: usize,
    pub media_bytes: u64,
    pub clips: usize,
    pub relationships: usize,
}

type Parts = BTreeMap<String, usize>;
// One relationship can serve multiple shapes, but never another slide.
type Bindings = BTreeSet<(String, String, String)>;

/// Fail on the first violation without returning partially admitted clips.
pub fn inspect(bytes: &[u8]) -> Result<Report, Diagnostic> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(Diagnostic::SizeLimit);
    }
    let mut report = Report::default();
    let parts = scan_package(bytes, &mut report)?;

    // The playback reader owns content-type override/default resolution,
    // presentation order, compatibility-link pairing and codec checks
    // (including MP4 data references). Reuse it only after ZIP preflight.
    let deck = media::inspect(bytes);
    if let Some(issue) = deck.diagnostics().first() {
        return Err(match issue.error {
            MediaError::ExternalOrLinked => Diagnostic::ExternalOrUnsafeTarget,
            MediaError::UnknownCodec | MediaError::MissingContentType => {
                Diagnostic::UnsupportedMediaType
            }
            MediaError::InvalidRelationship => Diagnostic::InvalidRelationship,
            MediaError::InvalidTiming => Diagnostic::AutoplayRisk,
            MediaError::TooManyItems => Diagnostic::CountLimit,
            MediaError::PartTooLarge => Diagnostic::SizeLimit,
            _ => Diagnostic::InvalidMedia,
        });
    }
    if deck.clips().len() != report.clips {
        return Err(Diagnostic::UnboundMedia);
    }
    let mut admitted = BTreeSet::new();
    for clip in deck.clips().values() {
        if clip.start == Start::OnEnter {
            return Err(Diagnostic::AutoplayRisk);
        }
        let (_, extension) = clip
            .part
            .rsplit_once('.')
            .ok_or(Diagnostic::UnsupportedMediaType)?;
        if !matches!(
            (extension.to_ascii_lowercase().as_str(), clip.mime.as_str()),
            ("wav", "audio/wav" | "audio/x-wav" | "audio/wave")
                | ("mp4", "video/mp4" | "audio/mp4")
                | ("m4a", "audio/mp4")
        ) {
            return Err(Diagnostic::UnsupportedMediaType);
        }
        admitted.insert(clip.part.clone());
    }
    if admitted != parts {
        return Err(Diagnostic::UnboundMedia);
    }
    Ok(report)
}

fn increment(count: &mut usize, limit: usize) -> Result<(), Diagnostic> {
    *count = count
        .checked_add(1)
        .filter(|n| *n <= limit)
        .ok_or(Diagnostic::CountLimit)?;
    Ok(())
}

fn add_bytes(total: &mut u64, size: u64, limit: u64) -> Result<(), Diagnostic> {
    *total = total
        .checked_add(size)
        .filter(|n| *n <= limit)
        .ok_or(Diagnostic::SizeLimit)?;
    Ok(())
}

fn scan_package(bytes: &[u8], report: &mut Report) -> Result<BTreeSet<String>, Diagnostic> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|_| Diagnostic::InvalidArchive)?;
    if archive.len() > MAX_ENTRIES {
        return Err(Diagnostic::CountLimit);
    }
    // Includes duplicate names, overlapping entries and unlisted local headers.
    if archive.offset() != 0 || archive.validate_header_consistency().is_err() {
        return Err(Diagnostic::InvalidArchive);
    }
    let mut parts = Parts::new();
    let mut names = BTreeSet::new();
    let mut media_parts = BTreeSet::new();
    let mut total = 0;
    for index in 0..archive.len() {
        let file = archive
            .by_index_raw(index)
            .map_err(|_| Diagnostic::InvalidArchive)?;
        let name = file.name().map_err(|_| Diagnostic::InvalidArchive)?;
        if file.encrypted()
            || !file.is_file()
            || name.len() > MAX_NAME
            || name.as_bytes() != file.name_raw()
            || !names.insert(name.to_ascii_lowercase())
        {
            return Err(Diagnostic::InvalidArchive);
        }
        let size = file.size();
        add_bytes(&mut total, size, MAX_TOTAL_UNCOMPRESSED as u64)?;
        let inflated_limit = file
            .compressed_size()
            .checked_mul(MAX_RATIO)
            .ok_or(Diagnostic::CompressionRatio)?;
        if size > inflated_limit {
            return Err(Diagnostic::CompressionRatio);
        }
        if let Some(base) = name.strip_prefix("ppt/media/") {
            if !safe_segment(base) || !base.contains('.') {
                return Err(Diagnostic::UnsupportedPart);
            }
            if size == 0 || size > MAX_MEDIA_PART_BYTES as u64 {
                return Err(Diagnostic::SizeLimit);
            }
            increment(&mut report.media_parts, MAX_MEDIA_ITEMS)?;
            add_bytes(&mut report.media_bytes, size, MAX_MEDIA_BYTES)?;
            media_parts.insert(name.to_string());
        } else if !is_allowed_part(&name) {
            return Err(Diagnostic::UnsupportedPart);
        }
        parts.insert(name.into_owned(), index);
    }

    // Read XML only. The bounded playback reader will inflate the payloads
    // once and check actual lengths and CRCs against the central directory.
    let mut declared = Bindings::new();
    let mut referenced = Bindings::new();
    for (name, &index) in &parts {
        if media_parts.contains(name) {
            continue;
        }
        let text = read_xml(&mut archive, index)?;
        let doc = parse_xml(name, &text).map_err(|_| Diagnostic::InvalidXml)?;
        if name == "[Content_Types].xml" {
            check_content_types(doc.root_element(), &parts)?;
        } else if name.ends_with(".rels") {
            scan_relationships(name, doc.root_element(), &parts, report, &mut declared)?;
        } else {
            scan_markup(name, doc.root_element(), report, &mut referenced)?;
        }
    }
    if declared != referenced {
        return Err(Diagnostic::UnboundMedia);
    }
    Ok(media_parts)
}

// Require exact part names. A case or URI alias must not hide a conflicting
// override from the playback reader's exact-name lookup.
fn check_content_types(root: Node<'_, '_>, parts: &Parts) -> Result<(), Diagnostic> {
    let invalid = Diagnostic::UnsupportedMediaType;
    if !is_el(root, CT_NS, "Types") || root.attributes().len() != 0 || has_non_whitespace_text(root)
    {
        return Err(invalid);
    }
    for node in root.children().filter(Node::is_element) {
        if node.attributes().len() != 2
            || !node.has_attribute("ContentType")
            || node.children().any(|n| n.is_element())
            || has_non_whitespace_text(node)
        {
            return Err(invalid);
        }
        if is_el(node, CT_NS, "Override") {
            let name = node
                .attribute("PartName")
                .and_then(|v| v.strip_prefix('/'))
                .ok_or(invalid)?;
            if name.len() > MAX_NAME || !parts.contains_key(name) {
                return Err(invalid);
            }
        } else if !is_el(node, CT_NS, "Default")
            || !node
                .attribute("Extension")
                .is_some_and(|ext| ext.len() <= MAX_NAME && safe_segment(ext))
        {
            return Err(invalid);
        }
    }
    Ok(())
}

fn read_xml(archive: &mut ZipArchive<Cursor<&[u8]>>, index: usize) -> Result<String, Diagnostic> {
    let file = archive
        .by_index(index)
        .map_err(|_| Diagnostic::InvalidArchive)?;
    let size = file.size();
    if size > MAX_XML_BYTES as u64 {
        return Err(Diagnostic::SizeLimit);
    }
    let mut text = String::new();
    file.take(size.checked_add(1).ok_or(Diagnostic::SizeLimit)?)
        .read_to_string(&mut text)
        .map_err(|_| Diagnostic::InvalidXml)?;
    if text.len() as u64 != size {
        return Err(Diagnostic::InvalidArchive);
    }
    Ok(text)
}

fn safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('.')
        && !segment.ends_with('.')
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

// The only upward step in the slice is from a slide/layout/master to a
// sibling directory. Never delegate target resolution to a platform path API.
fn resolve(source: &str, target: &str) -> Result<String, Diagnostic> {
    let directory = source.rsplit_once('/').map_or("", |(dir, _)| dir);
    let (base, rest) = if let Some(rest) = target.strip_prefix('/') {
        ("", rest)
    } else if let Some(rest) = target.strip_prefix("../") {
        let (parent, _) = directory
            .rsplit_once('/')
            .ok_or(Diagnostic::ExternalOrUnsafeTarget)?;
        (parent, rest)
    } else {
        (directory, target)
    };
    if target.len() > MAX_NAME || !rest.split('/').all(safe_segment) {
        return Err(Diagnostic::ExternalOrUnsafeTarget);
    }
    Ok(if base.is_empty() {
        rest.to_owned()
    } else {
        format!("{base}/{rest}")
    })
}

fn is_slide(part: &str) -> bool {
    numbered_part(part, "ppt/slides/slide", ".xml")
}

fn structural_relationship(source: &str, kind: &str, target: &str) -> bool {
    let presentation = "ppt/presentation.xml";
    let master = |s| numbered_part(s, "ppt/slideMasters/slideMaster", ".xml");
    let layout = |s| numbered_part(s, "ppt/slideLayouts/slideLayout", ".xml");
    match kind {
        RT_OFFICE_DOCUMENT => source.is_empty() && target == presentation,
        RT_CORE => source.is_empty() && target == "docProps/core.xml",
        RT_EXTENDED => source.is_empty() && target == "docProps/app.xml",
        RT_PRES_PROPS => source == presentation && target == "ppt/presProps.xml",
        RT_VIEW_PROPS => source == presentation && target == "ppt/viewProps.xml",
        RT_TABLE_STYLES => source == presentation && target == "ppt/tableStyles.xml",
        RT_SLIDE => source == presentation && is_slide(target),
        RT_SLIDE_LAYOUT => (is_slide(source) || master(source)) && layout(target),
        RT_SLIDE_MASTER => (source == presentation || layout(source)) && master(target),
        RT_THEME => {
            (source == presentation || master(source))
                && numbered_part(target, "ppt/theme/theme", ".xml")
        }
        _ => false,
    }
}

fn scan_relationships(
    name: &str,
    root: Node<'_, '_>,
    parts: &Parts,
    report: &mut Report,
    declared: &mut Bindings,
) -> Result<(), Diagnostic> {
    let invalid = Diagnostic::InvalidRelationship;
    if !is_el(root, PKG_REL_NS, "Relationships")
        || root.attributes().len() != 0
        || has_non_whitespace_text(root)
    {
        return Err(invalid);
    }
    let source = if name == "_rels/.rels" {
        String::new()
    } else {
        let (dir, file) = name.rsplit_once("/_rels/").ok_or(invalid)?;
        let part = format!("{dir}/{}", file.strip_suffix(".rels").ok_or(invalid)?);
        if !parts.contains_key(&part) {
            return Err(invalid);
        }
        part
    };
    let mut ids = BTreeSet::new();
    for node in root.children().filter(Node::is_element) {
        increment(&mut report.relationships, MAX_RELATIONSHIPS)?;
        if !is_el(node, PKG_REL_NS, "Relationship")
            || node.children().any(|n| n.is_element())
            || has_non_whitespace_text(node)
            || node.attributes().any(|a| {
                a.namespace().is_some()
                    || !matches!(a.name(), "Id" | "Type" | "Target" | "TargetMode")
            })
        {
            return Err(invalid);
        }
        if !matches!(node.attribute("TargetMode"), None | Some("Internal")) {
            return Err(Diagnostic::ExternalOrUnsafeTarget);
        }
        let id = node.attribute("Id").ok_or(invalid)?;
        if id.len() > 256 || !safe_segment(id) || !ids.insert(id) {
            return Err(invalid);
        }
        let target = resolve(&source, node.attribute("Target").ok_or(invalid)?)?;
        if !parts.contains_key(&target) {
            return Err(invalid);
        }
        match node.attribute("Type").ok_or(invalid)? {
            kind @ (MEDIA | AUDIO | VIDEO)
                if is_slide(&source) && target.starts_with("ppt/media/") =>
            {
                declared.insert((source.clone(), id.to_owned(), kind.to_owned()));
            }
            kind if structural_relationship(&source, kind, &target) => {}
            _ => return Err(invalid),
        }
    }
    Ok(())
}

fn scan_markup(
    part: &str,
    root: Node<'_, '_>,
    report: &mut Report,
    referenced: &mut Bindings,
) -> Result<(), Diagnostic> {
    for node in root.descendants().filter(Node::is_element) {
        let local = node.tag_name().name();
        if matches!(local, "cmd" | "snd" | "stSnd" | "sndTgt" | "webVideoPr")
            || node.attributes().any(|a| {
                a.name().eq_ignore_ascii_case("autoplay")
                    && !matches!(a.value(), "false" | "off" | "0")
            })
        {
            return Err(Diagnostic::AutoplayRisk);
        }
        if node.has_attribute((XML_NS, "base"))
            || node.has_attribute("action")
            || matches!(local, "hlinkClick" | "hlinkHover" | "hlinkMouseOver")
        {
            return Err(Diagnostic::ExternalOrUnsafeTarget);
        }
        if matches!(local, "audio" | "video")
            && (node.tag_name().namespace() != Some(PM_NS)
                || node
                    .children()
                    .filter(|n| is_el(*n, PM_NS, "cMediaNode"))
                    .count()
                    != 1)
        {
            return Err(Diagnostic::AutoplayRisk);
        }
        if local == "cMediaNode" {
            if !is_slide(part)
                || !is_el(node, PM_NS, local)
                || !node
                    .ancestors()
                    .any(|n| is_el(n, PM_NS, "timing") && n.parent_element() == Some(root))
            {
                return Err(Diagnostic::AutoplayRisk);
            }
            check_start(node)?;
        }
        let (attr, kind) = match (node.tag_name().namespace(), local) {
            (Some(P14_NS), "media") => ("embed", MEDIA),
            (Some(A_NS), "wavAudioFile") => ("embed", AUDIO),
            (Some(A_NS), "audioFile") => ("link", AUDIO),
            (Some(A_NS), "videoFile") => ("link", VIDEO),
            (_, "media" | "wavAudioFile" | "audioFile" | "videoFile" | "quickTimeFile") => {
                return Err(Diagnostic::InvalidMedia);
            }
            _ if node.has_attribute((R_NS, "link")) || node.has_attribute((R_NS, "embed")) => {
                return Err(Diagnostic::UnboundMedia);
            }
            _ => continue,
        };
        if !is_slide(part)
            || node.has_attribute((R_NS, "embed")) == node.has_attribute((R_NS, "link"))
        {
            return Err(Diagnostic::UnboundMedia);
        }
        if attr == "embed" {
            increment(&mut report.clips, MAX_MEDIA_ITEMS)?;
        } else if !node
            .parent_element()
            .is_some_and(|p| is_el(p, PM_NS, "nvPr"))
        {
            return Err(Diagnostic::UnboundMedia);
        }
        let id = node
            .attribute((R_NS, attr))
            .filter(|s| s.len() <= 256 && safe_segment(s))
            .ok_or(Diagnostic::UnboundMedia)?;
        referenced.insert((part.to_owned(), id.to_owned(), kind.to_owned()));
        if referenced.len() > MAX_RELATIONSHIPS {
            return Err(Diagnostic::CountLimit);
        }
    }
    Ok(())
}

// Explicit media timing must have a single click gate. Do not let the
// playback reader's first-child lookup hide a second, automatic condition.
fn check_start(node: Node<'_, '_>) -> Result<(), Diagnostic> {
    let mut time = node;
    for name in ["cTn", "stCondLst", "cond"] {
        let mut children = time.children().filter(|n| is_el(*n, PM_NS, name));
        time = children.next().ok_or(Diagnostic::AutoplayRisk)?;
        if children.next().is_some() {
            return Err(Diagnostic::AutoplayRisk);
        }
    }
    match (time.attribute("evt"), time.attribute("delay")) {
        (Some("onClick"), None | Some("0")) | (None, Some("indefinite")) => Ok(()),
        _ => Err(Diagnostic::AutoplayRisk),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fixture::{Fixture, CONTENT_TYPES_PART, MASTER_PART};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const SLIDE: &str = "ppt/slides/slide1.xml";
    const RELS: &str = "ppt/slides/_rels/slide1.xml.rels";
    const SOUND: &str = "ppt/media/sound.wav";

    fn fixture() -> Fixture {
        let mut deck = Fixture::standard();
        // One millisecond of 8 kHz mono PCM.
        let mut data = b"RIFF\x2c\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
        data.extend_from_slice(b"\x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x08\0\0\0");
        data.extend_from_slice(&[128; 8]);
        deck.set(SOUND, data);
        deck.replace(
            CONTENT_TYPES_PART,
            "</Types>",
            r#"<Default Extension="WAV" ContentType="audio/wav"/></Types>"#,
        );
        deck.replace(RELS, "</Relationships>", &format!(
            r#"<Relationship Id="sound" Type="{MEDIA}" Target="../media/sound.wav"/></Relationships>"#));
        deck.replace(SLIDE, "</p:spTree>", &format!(
            r#"<p:pic><p:nvPicPr><p:cNvPr id="99" name="clip"/><p:nvPr><p14:media xmlns:p14="{P14_NS}" r:embed="sound"/></p:nvPr></p:nvPicPr></p:pic></p:spTree>"#));
        deck
    }

    #[test]
    fn admits_plain_decks_and_counts_shared_payload_once() {
        assert_eq!(inspect(&Fixture::standard().bytes()).unwrap().clips, 0);
        let mut deck = fixture();
        deck.replace(RELS, "../media/sound.wav", "/ppt/media/sound.wav");
        deck.replace(RELS, "</Relationships>", &format!(
            r#"<Relationship Id="compat" Type="{AUDIO}" TargetMode="Internal" Target="../media/sound.wav"/></Relationships>"#));
        deck.replace(
            SLIDE,
            "<p14:media",
            r#"<a:audioFile r:link="compat"/><p14:media"#,
        );
        deck.replace(SLIDE, "</p:spTree>",
            r#"<p:pic><p:nvPicPr><p:cNvPr id="100"/><p:nvPr><a:wavAudioFile r:embed="compat"/></p:nvPr></p:nvPicPr></p:pic></p:spTree>"#);
        let report = inspect(&deck.bytes()).unwrap();
        assert_eq!(
            (report.media_parts, report.media_bytes, report.clips),
            (1, 52, 2)
        );
    }

    #[test]
    fn rejects_external_modes_and_unsafe_targets_without_echoing_them() {
        for target in [
            r"\\example.invalid\private\clip",
            "//example.invalid/clip",
            "sMb://example.invalid/clip",
            "file:///private",
            "javascript&#58;alert(1)",
            "data:audio/wav,private",
            "https://example.invalid/clip",
            "../media/%2e%2e/clip",
            "../../media/clip",
            "../media//clip",
            "../media/clip#fragment",
            "&#x5c;&#x5c;private",
        ] {
            let mut deck = fixture();
            deck.replace(RELS, "../media/sound.wav", target);
            assert_eq!(
                inspect(&deck.bytes()),
                Err(Diagnostic::ExternalOrUnsafeTarget)
            );
        }
        for mode in ["External", "external", "Unknown", ""] {
            let mut deck = fixture();
            deck.replace(
                RELS,
                r#"Id="sound""#,
                &format!(r#"Id="sound" TargetMode="{mode}""#),
            );
            assert_eq!(
                inspect(&deck.bytes()),
                Err(Diagnostic::ExternalOrUnsafeTarget)
            );
        }
    }

    #[test]
    fn checks_even_unused_relationships_outside_slides() {
        let mut deck = Fixture::standard();
        deck.replace("ppt/slideMasters/_rels/slideMaster1.xml.rels", "</Relationships>", &format!(
            r#"<Relationship Id="unseen" Type="{R_NS}/hyperlink" Target="https://example.invalid/private" TargetMode="External"/></Relationships>"#));
        assert_eq!(
            inspect(&deck.bytes()),
            Err(Diagnostic::ExternalOrUnsafeTarget)
        );
        let mut deck = Fixture::standard();
        deck.replace(
            MASTER_PART,
            "</p:sldMaster>",
            r#"<a:hlinkClick action="javascript:private"/></p:sldMaster>"#,
        );
        assert_eq!(
            inspect(&deck.bytes()),
            Err(Diagnostic::ExternalOrUnsafeTarget)
        );
    }

    #[test]
    fn refuses_relationship_confusion_and_unbound_media() {
        for (before, after) in [
            (MEDIA, "https://example.invalid/relationships/media"),
            (MEDIA, VIDEO),
            ("../media/sound.wav", "../media/missing.wav"),
            (r#"Id="sound""#, r#"Id="rId1""#),
            ("</Relationships>", r#"<Relationship/></Relationships>"#),
            ("Target=", "target="),
        ] {
            let mut deck = fixture();
            deck.replace(RELS, before, after);
            assert!(inspect(&deck.bytes()).is_err());
        }
        let mut deck = fixture();
        deck.set("ppt/media/unused.wav", vec![1]);
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::UnboundMedia));
        let mut deck = fixture();
        deck.replace(SLIDE, "r:embed", "r:link");
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::UnboundMedia));
    }

    #[test]
    fn checks_effective_mime_and_payload_together() {
        let mut deck = fixture();
        deck.replace(CONTENT_TYPES_PART, "audio/wav", "application/octet-stream");
        assert_eq!(
            inspect(&deck.bytes()),
            Err(Diagnostic::UnsupportedMediaType)
        );
        deck.replace(
            CONTENT_TYPES_PART,
            "</Types>",
            r#"<Override PartName="/ppt/media/sound.wav" ContentType="AUDIO/X-WAV"/></Types>"#,
        );
        assert!(inspect(&deck.bytes()).is_ok());
        deck.set(SOUND, b"not PCM".to_vec());
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::InvalidMedia));
        let mut deck = fixture();
        deck.replace(CONTENT_TYPES_PART, "audio/wav", "video/mp4");
        assert!(inspect(&deck.bytes()).is_err());
        let mut deck = fixture();
        deck.replace(
            CONTENT_TYPES_PART,
            "</Types>",
            r#"<Override PartName="/ppt/media/SOUND.wav" ContentType="text/html"/></Types>"#,
        );
        assert_eq!(
            inspect(&deck.bytes()),
            Err(Diagnostic::UnsupportedMediaType)
        );
    }

    #[test]
    fn refuses_conflicting_zip_names_and_case_aliases() {
        let mut deck = fixture();
        let mut bytes = deck.bytes();
        let first_name = bytes
            .windows(SOUND.len())
            .position(|w| w == SOUND.as_bytes())
            .unwrap();
        bytes[first_name] = b'x';
        assert_eq!(inspect(&bytes), Err(Diagnostic::InvalidArchive));
        deck.set("ppt/media/SOUND.wav", vec![1]);
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::InvalidArchive));
    }

    #[test]
    fn only_click_gated_explicit_timing_is_admitted() {
        let mut deck = fixture();
        deck.replace(SLIDE, "</p:sld>",
            r#"<p:timing><p:audio><p:cMediaNode><p:cTn><p:stCondLst><p:cond evt="onClick"/></p:stCondLst></p:cTn><p:tgtEl><p:spTgt spid="99"/></p:tgtEl></p:cMediaNode></p:audio></p:timing></p:sld>"#);
        assert!(inspect(&deck.bytes()).is_ok());
        deck.replace(SLIDE, r#"evt="onClick""#, r#"delay="0""#);
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::AutoplayRisk));
        for extra in [
            r#"<p:cmd cmd="play"/>"#,
            "<p:stSnd/>",
            r#"<p:video autoPlay="true"/>"#,
        ] {
            let mut deck = fixture();
            deck.replace(SLIDE, "</p:sld>", &format!("{extra}</p:sld>"));
            assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::AutoplayRisk));
        }
    }

    #[test]
    fn rejects_malformed_inputs_and_excessive_expansion() {
        assert_eq!(inspect(b"bad zip"), Err(Diagnostic::InvalidArchive));
        let mut deck = fixture();
        deck.set(RELS, "<!DOCTYPE x><x/>");
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::InvalidXml));
        let mut deck = fixture();
        deck.set(SOUND, vec![0; 64 * 1024]);
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::CompressionRatio));
        let mut deck = fixture();
        for i in 0..MAX_MEDIA_ITEMS {
            deck.set(&format!("ppt/media/m{i}.wav"), vec![1]);
        }
        assert_eq!(inspect(&deck.bytes()), Err(Diagnostic::CountLimit));
        let mut total = MAX_MEDIA_BYTES;
        assert_eq!(
            add_bytes(&mut total, 1, MAX_MEDIA_BYTES),
            Err(Diagnostic::SizeLimit)
        );
        assert_eq!(
            add_bytes(&mut total, u64::MAX, MAX_MEDIA_BYTES),
            Err(Diagnostic::SizeLimit)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5070_7478_6D65_6469),
            ..ProptestConfig::default()
        })]

        #[test]
        fn no_uri_or_unc_prefix_resolves(suffix in ".{0,128}") {
            for prefix in ["//", r"\\", "file:", "smb:", "javascript:", "%2f", "https:"] {
                let target = format!("{prefix}{suffix}");
                prop_assert_eq!(resolve(SLIDE, &target), Err(Diagnostic::ExternalOrUnsafeTarget));
            }
        }
    }
}
