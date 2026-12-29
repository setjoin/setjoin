//! Media edits are confined to a new package. Existing payloads are opaque.
use super::*;
use crate::archive::write_editable;
use crate::media::inspect;
use crate::model::{is_allowed_part, ro, ReadOnlyCode};
use crate::ooxml::{append_child_markup, children_named, splice};
use crate::Bounds;
use MediaError::InvalidPresentation;

const TYPES: &str = "[Content_Types].xml";
const MEDIA_EXT: &str = "{DAA4B4D4-6D71-4841-9C94-3DE7FCFB9230}";

impl MediaDeck<'_> {
    /// Save pending trim windows on embedded p14 media. Unchanged decks
    /// return the original ZIP verbatim. Inspection errors block the copy.
    /// Legacy WAV bindings support playback edits only.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let (entries, changed) = self.copy_entries()?;
        if !changed {
            return Ok(self.original.to_vec());
        }
        self.finish(entries, None)
    }

    /// Return a new PPTX with the current trims and one new click-to-play
    /// picture. Supply an unused slide-local object ID and a box in EMUs.
    /// Times are absolute source milliseconds. None includes the last sample.
    /// Inspect the returned bytes to continue editing the copy.
    pub fn insert_media(
        &self,
        id: MediaId,
        bounds: Bounds,
        mime: &str,
        payload: &[u8],
        start_ms: u64,
        end_ms: Option<u64>,
    ) -> Result<Vec<u8>> {
        if self.clips.len() >= MAX_MEDIA_ITEMS {
            return Err(MediaError::TooManyItems);
        }
        let (codec, duration) = codec::probe(mime, payload)?;
        let (start, end) = timing::window(start_ms, end_ms, duration)?;
        let trim = trim_markup(start, end, duration);
        let (mut entries, _) = self.copy_entries()?;
        let (_, slide) = slide_list(&entries)?
            .into_iter()
            .find(|(slide, _)| *slide == id.slide)
            .ok_or(InvalidPresentation)?;
        let (ext, kind, relation) = match codec {
            Codec::PcmWav => ("wav", "audio", AUDIO_REL),
            Codec::Mp3 => ("mp3", "audio", AUDIO_REL),
            Codec::AacLc => ("m4a", "audio", AUDIO_REL),
            Codec::H264 { .. } => ("mp4", "video", VIDEO_REL),
        };
        let object = id.object.get();
        let Bounds { x, y, w, h } = bounds;
        if object == 0 || w <= 0 || h <= 0 || bounds.right().is_err() || bounds.bottom().is_err() {
            return Err(InvalidPresentation);
        }
        let file = format!("media{}-{object}.{ext}", id.slide);
        let part = format!("ppt/media/{file}");
        if entries.keys().any(|name| name.eq_ignore_ascii_case(&part)) {
            return Err(MediaError::InvalidRelationship);
        }
        let rels = slide_rels(&slide)?;
        entries
            .entry(rels.clone())
            .or_insert_with(|| format!(r#"<Relationships xmlns="{PKG_REL_NS}"/>"#).into_bytes());
        let links = format!(
            r#"<Relationship xmlns="{PKG_REL_NS}" Id="rMedia{object}" Type="{MEDIA_REL}" Target="../media/{file}"/>
            <Relationship xmlns="{PKG_REL_NS}" Id="rFile{object}" Type="{relation}" Target="../media/{file}"/>"#
        );
        append_root(&mut entries, &rels, &links)?;
        // The probe only admits known MIME literals. Never accept a caller path.
        let content_type =
            format!(r#"<Override xmlns="{CT_NS}" PartName="/{part}" ContentType="{mime}"/>"#);
        append_root(&mut entries, TYPES, &content_type)?;
        let picture = format!(
            r#"<p:pic xmlns:p="{PM_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}" xmlns:p14="{P14_NS}">
            <p:nvPicPr><p:cNvPr id="{object}" name="Media {object}"/><p:cNvPicPr/><p:nvPr>
            <a:{kind}File r:link="rFile{object}"/>
            <p:extLst><p:ext uri="{MEDIA_EXT}"><p14:media r:embed="rMedia{object}">{trim}</p14:media></p:ext></p:extLst>
            </p:nvPr></p:nvPicPr><p:blipFill><a:stretch><a:fillRect/></a:stretch></p:blipFill>
            <p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{w}" cy="{h}"/></a:xfrm>
            <a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>"#
        );
        append_picture(&mut entries, &slide, &picture)?;
        entries.insert(part, payload.to_vec());
        self.finish(entries, Some((id, payload)))
    }

    fn copy_entries(&self) -> Result<(Entries, bool)> {
        if let Some(issue) = self.diagnostics.first() {
            return Err(issue.error.clone());
        }
        let mut entries = read_archive(self.original)?;
        let mut changed = false;
        for (slide, part) in slide_list(&entries)? {
            if !self.clips.keys().any(|id| id.slide == slide) {
                continue;
            }
            let text = part_text(&entries, &part)?;
            let doc = parse_xml(&part, text)?;
            let mut updated = String::new();
            let mut cursor = 0;
            for binding in bindings(doc.root_element()) {
                let (object, properties) = binding?;
                let clip = self
                    .clips
                    .get(&MediaId { slide, object })
                    .ok_or(MediaError::UnknownClip)?;
                let media = source(properties)?;
                if timing::trim(media, clip.duration)? == (clip.start_ms, clip.end_ms) {
                    continue;
                }
                // A legacy a:wavAudioFile has no p14 trim slot.
                if !is_el(media, P14_NS, "media") {
                    return Err(MediaError::InvalidTrim);
                }
                let mut markup = trim_markup(clip.start_ms, clip.end_ms, clip.duration);
                let range = if let Some(trim) = child(media, P14_NS, "trim") {
                    trim.range()
                } else if let Some(first) = media.first_element_child() {
                    let at = first.range().start;
                    at..at
                } else {
                    let range = media.range();
                    let raw = text.get(range.clone()).ok_or(InvalidPresentation)?;
                    markup = append_child_markup(raw, 0..raw.len(), &markup)
                        .ok_or(MediaError::InvalidTrim)?;
                    range
                };
                updated.push_str(text.get(cursor..range.start).ok_or(InvalidPresentation)?);
                updated.push_str(&markup);
                cursor = range.end;
            }
            if cursor != 0 {
                updated.push_str(text.get(cursor..).ok_or(InvalidPresentation)?);
                entries.insert(part, updated.into_bytes());
                changed = true;
            }
        }
        Ok((entries, changed))
    }

    fn finish(&self, entries: Entries, added: Option<(MediaId, &[u8])>) -> Result<Vec<u8>> {
        // Keep the editor's part allowlist, extended only for embedded files.
        for name in entries.keys() {
            let media = name
                .strip_prefix("ppt/media/")
                .is_some_and(|file| !file.contains('/'));
            if !is_allowed_part(name) && !media {
                return Err(InvalidPresentation);
            }
        }
        let bytes = write_editable(&entries).map_err(|e| ro(ReadOnlyCode::Archive, e))?;
        drop(entries);
        let saved = inspect(&bytes);
        if let Some(issue) = saved.diagnostics.first() {
            return Err(issue.error.clone());
        }
        if saved.clips.len() != self.clips.len() + usize::from(added.is_some())
            || self
                .clips
                .iter()
                .any(|(id, clip)| saved.clips.get(id) != Some(clip))
            || self
                .parts
                .iter()
                .any(|(part, data)| saved.parts.get(part) != Some(data))
            || added.is_some_and(|(id, data)| saved.payload(id) != Some(data))
        {
            return Err(InvalidPresentation);
        }
        Ok(bytes)
    }
}

fn trim_markup(start: u64, end: u64, duration: SourceDuration) -> String {
    // At fractional EOF the rounded-up display value is not a legal bound.
    let end = if end == duration.ceil_ms() {
        String::new()
    } else {
        format!(r#" end="{end}""#)
    };
    format!(r#"<p14:trim xmlns:p14="{P14_NS}" st="{start}"{end}/>"#)
}

fn append_root(entries: &mut Entries, part: &str, markup: &str) -> Result<()> {
    let text = part_text(entries, part)?;
    let doc = parse_xml(part, text)?;
    let updated =
        append_child_markup(text, doc.root_element().range(), markup).ok_or(InvalidPresentation)?;
    entries.insert(part.to_owned(), updated.into_bytes());
    Ok(())
}

fn append_picture(entries: &mut Entries, part: &str, markup: &str) -> Result<()> {
    let text = part_text(entries, part)?;
    let doc = parse_xml(part, text)?;
    let mut tree = doc.root_element();
    for name in ["cSld", "spTree"] {
        let children = children_named(tree, PM_NS, name);
        let [only] = children.as_slice() else {
            return Err(InvalidPresentation);
        };
        tree = *only;
    }
    let updated = if let Some(ext) = child(tree, PM_NS, "extLst") {
        let at = ext.range().start;
        splice(text, at, at, markup)
    } else {
        append_child_markup(text, tree.range(), markup)
    }
    .ok_or(InvalidPresentation)?;
    entries.insert(part.to_owned(), updated.into_bytes());
    Ok(())
}
