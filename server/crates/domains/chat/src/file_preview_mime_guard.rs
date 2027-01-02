//! Header policy for an explicit Chat preview of an already authorized file.
//! Resolve live membership, visibility and scan policy separately. A denial or
//! download-only restriction there always wins. Limit reads before buffering
//! and serve only the same complete immutable bytes inspected here.
//!
//! These checks recognize media signatures and framing. They do not decode
//! media, validate codecs or establish that a file is free of malware.
#![forbid(unsafe_code)]

pub use crate::upload_scan_gate::{Channel, DownloadPlan, MAX_ATTACHMENT_BYTES};

pub struct FilePreviewMimeGuard {
    /// Current authorized scope from the server.
    pub channel: Channel,
    /// Inclusive server limit, bounded by the Chat attachment ceiling.
    pub max_bytes: u64,
}

/// File scope and length come from the stored attachment, independently of
/// the request. Omit Debug so logging a request cannot expose its contents.
#[derive(Clone, Copy)]
pub struct PreviewFile<'a> {
    pub channel: Channel,
    pub size_bytes: u64,
    pub filename: &'a str,
    pub mime_type: &'a str,
    pub body: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    InvalidPolicy,
    InvalidSize,
}

impl FilePreviewMimeGuard {
    /// On error serve no bytes. Otherwise set all three headers together,
    /// without appending a filename or copying any supplied MIME parameters.
    pub fn plan_preview(&self, file: PreviewFile<'_>) -> Result<DownloadPlan, Denial> {
        if self.channel.tenant_id <= 0
            || self.channel.channel_id <= 0
            || file.channel != self.channel
        {
            return Err(Denial::AccessDenied);
        }
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&self.max_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=self.max_bytes).contains(&file.size_bytes)
            || usize::try_from(file.size_bytes) != Ok(file.body.len())
        {
            return Err(Denial::InvalidSize);
        }

        // All documents (including every PDF), archives, unknown types and
        // conflicting signals take the same non-rendering path.
        let inline = inline_type(file);
        Ok(DownloadPlan {
            content_type: inline.unwrap_or("application/octet-stream"),
            content_disposition: if inline.is_some() {
                "inline"
            } else {
                "attachment"
            },
            x_content_type_options: "nosniff",
        })
    }
}

fn inline_type(file: PreviewFile<'_>) -> Option<&'static str> {
    if file.filename.len() > 255 || file.mime_type.len() > 127 {
        return None;
    }
    let (stem, ext) = file.filename.rsplit_once('.')?;
    // One unambiguous extension. Reject paths, disguised double extensions,
    // controls and invisible formatting without rewriting the supplied name.
    if stem.is_empty()
        || stem.trim() != stem
        || !stem
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '(' | ')'))
    {
        return None;
    }

    let is = |mime: &str, suffix: &str| {
        file.mime_type.eq_ignore_ascii_case(mime) && ext.eq_ignore_ascii_case(suffix)
    };
    let body = file.body;
    if is("image/png", "png")
        && body.len() >= 45
        && body.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && body.ends_with(b"\0\0\0\0IEND\xaeB\x60\x82")
    {
        Some("image/png")
    } else if is("image/jpeg", "jpg") || is("image/jpeg", "jpeg") {
        crate::upload_scan_gate::jpeg_framing(body).then_some("image/jpeg")
    } else if is("image/gif", "gif")
        && body.len() >= 24
        && matches!(body.first_chunk::<6>()?, b"GIF87a" | b"GIF89a")
        && body.ends_with(b"\0;")
    {
        Some("image/gif")
    } else if is("image/webp", "webp") || is("audio/wav", "wav") {
        let detected = riff_type(body)?;
        file.mime_type
            .eq_ignore_ascii_case(detected)
            .then_some(detected)
    } else if is("audio/mp4", "m4a") || is("video/mp4", "mp4") {
        let detected = mp4_type(body)?;
        file.mime_type
            .eq_ignore_ascii_case(detected)
            .then_some(detected)
    } else if is("audio/webm", "webm") || is("audio/webm;codecs=opus", "webm") {
        // Strip the Chat recorder's exact codec parameter on output.
        webm(body).map(|()| "audio/webm")
    } else if is("video/webm", "webm") {
        webm(body).map(|()| "video/webm")
    } else {
        None
    }
}

fn sized_payload(bytes: &[u8]) -> Option<&[u8]> {
    let (size, payload) = bytes.split_first_chunk::<4>()?;
    (usize::try_from(u32::from_le_bytes(*size)).ok()? == payload.len()).then_some(payload)
}

// After the FourCC, the chunk length excludes the zero pad on odd-sized data.
// The enclosing RIFF length includes that pad.
fn riff_chunk(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (size, bytes) = bytes.split_first_chunk::<4>()?;
    let size = usize::try_from(u32::from_le_bytes(*size)).ok()?;
    let (data, rest) = bytes.split_at_checked(size)?;
    let rest = if size.is_multiple_of(2) {
        rest
    } else {
        rest.strip_prefix(b"\0")?
    };
    Some((data, rest))
}

fn riff_type(body: &[u8]) -> Option<&'static str> {
    let payload = sized_payload(body.strip_prefix(b"RIFF")?)?;
    if payload.starts_with(b"WAVEfmt \x10\0\0\0\x01\0") {
        // PCM with the standard 16-byte fmt chunk and one data chunk.
        let (data, rest) = riff_chunk(payload.get(28..)?.strip_prefix(b"data")?)?;
        return (!data.is_empty() && rest.is_empty()).then_some("audio/wav");
    }
    let (kind, rest) = payload.strip_prefix(b"WEBP")?.split_first_chunk::<4>()?;
    let (first, mut rest) = riff_chunk(rest)?;
    match kind {
        b"VP8 " if first.len() >= 10 && first.get(3..6)? == b"\x9d\x01\x2a" => {}
        b"VP8L" if first.len() >= 5 && first.starts_with(b"\x2f") => {}
        b"VP8X" if first.len() == 10 && rest.len() > 8 => {}
        _ => return None,
    }
    while !rest.is_empty() {
        (_, rest) = riff_chunk(rest.get(4..)?)?;
    }
    Some("image/webp")
}

// A leading ftyp box alone also occurs in non-video formats such as HEIF.
// Require a known major brand, complete top-level boxes and actual media data.
fn mp4_type(body: &[u8]) -> Option<&'static str> {
    let mut rest = body;
    let mut mime = None;
    let mut movie = false;
    let mut data = false;
    for _ in 0..256 {
        let size = usize::try_from(u32::from_be_bytes(*rest.first_chunk()?)).ok()?;
        let (atom, next) = rest.split_at_checked(size)?;
        let kind = atom.get(4..8)?;
        if mime.is_none() {
            if kind != b"ftyp" || size < 16 || !size.is_multiple_of(4) {
                return None;
            }
            mime = Some(match atom.get(8..12)? {
                b"M4A " => "audio/mp4",
                b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" => "video/mp4",
                _ => return None,
            });
        } else {
            match kind {
                b"moov" if !movie && atom.get(12..16)? == b"mvhd" => movie = true,
                b"mdat" if size > 8 => data = true,
                b"free" | b"skip" | b"moof" | b"sidx" => {}
                _ => return None,
            }
        }
        if next.is_empty() {
            return if movie && data { mime } else { None };
        }
        rest = next;
    }
    None
}

// WebM and Matroska share EBML magic. Only accept a short header with a
// single explicit WebM DocType followed by a Segment.
fn webm(body: &[u8]) -> Option<()> {
    let (mut header, segment) = ebml_value(body.strip_prefix(b"\x1a\x45\xdf\xa3")?)?;
    let mut found = false;
    while !header.is_empty() {
        let (id, rest) = header.split_first_chunk::<2>()?;
        let (value, next) = ebml_value(rest)?;
        match id {
            b"\x42\x82" if !found && value == b"webm" => found = true,
            b"\x42\x86" | b"\x42\xf7" | b"\x42\xf2" | b"\x42\xf3" | b"\x42\x87" | b"\x42\x85" => {}
            _ => return None,
        }
        header = next;
    }
    let content = segment_payload(segment.strip_prefix(b"\x18\x53\x80\x67")?)?;
    (found
        && content.len() > 5
        && matches!(
            content.first_chunk::<4>()?,
            b"\x15\x49\xa9\x66" | b"\x11\x4d\x9b\x74"
        ))
    .then_some(())
}

// The Segment uses a variable-width EBML size. Require exact length for saved
// clips, also recognizing MediaRecorder's eight-byte unknown length marker.
fn segment_payload(bytes: &[u8]) -> Option<&[u8]> {
    if let Some(rest) = bytes.strip_prefix(b"\x01\xff\xff\xff\xff\xff\xff\xff") {
        return Some(rest);
    }
    let (&first, rest) = bytes.split_first()?;
    let extra = first.leading_zeros();
    let marker = 0x80_u8.checked_shr(extra)?;
    let (tail, payload) = rest.split_at_checked(usize::try_from(extra).ok()?)?;
    let high = first ^ marker;
    if high == marker.checked_sub(1)? && tail.iter().all(|&b| b == 0xff) {
        return None;
    }
    let size = tail.iter().try_fold(usize::from(high), |n, &b| {
        n.checked_mul(256)?.checked_add(usize::from(b))
    })?;
    (size == payload.len()).then_some(payload)
}

fn ebml_value(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&size, rest) = bytes.split_first()?;
    if !(0x80..0xff).contains(&size) {
        return None;
    }
    rest.split_at_checked(usize::from(size & 0x7f))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: Channel = Channel {
        tenant_id: 7,
        channel_id: 11,
    };
    const GUARD: FilePreviewMimeGuard = FilePreviewMimeGuard {
        channel: CHANNEL,
        max_bytes: MAX_ATTACHMENT_BYTES,
    };
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x04\0\0\0\
        \xb5\x1c\x0c\x02\0\0\0\x0bIDATx\xdac\x64\xf8\x0f\0\x01\x05\x01\x01\x27\x18\xe3\x66\
        \0\0\0\0IEND\xaeB\x60\x82";
    // Minimal framing fixtures exercise the signature checks without decoding.
    const JPEG: &[u8] = b"\xff\xd8\xff\xe0\0\x07JFIF\0\xff\xdb\0\x03\0\xff\xd9";
    const GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\
        \x01\0\x01\0\0\x02\x02D\x01\0;";
    const WEBP: &[u8] = b"RIFF\x12\0\0\0WEBPVP8L\x06\0\0\0\x2f\0\0\0\0\0";
    const WAV: &[u8] = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\
        \x80\x3e\0\0\x02\0\x10\0data\x02\0\0\0\0\0";
    const MP4: &[u8] = b"\0\0\0\x10ftypisom\0\0\0\0\0\0\0\x10moov\0\0\0\x08mvhd\0\0\0\x09mdat\x01";
    const M4A: &[u8] = b"\0\0\0\x10ftypM4A \0\0\0\0\0\0\0\x10moov\0\0\0\x08mvhd\0\0\0\x09mdat\x01";
    const WEBM: &[u8] =
        b"\x1a\x45\xdf\xa3\x87\x42\x82\x84webm\x18\x53\x80\x67\x86\x15\x49\xa9\x66\x81\0";

    fn file<'a>(filename: &'a str, mime_type: &'a str, body: &'a [u8]) -> PreviewFile<'a> {
        PreviewFile {
            channel: CHANNEL,
            size_bytes: body.len() as u64,
            filename,
            mime_type,
            body,
        }
    }

    fn attachment(input: PreviewFile<'_>) {
        assert_eq!(
            GUARD.plan_preview(input),
            Ok(DownloadPlan {
                content_type: "application/octet-stream",
                content_disposition: "attachment",
                x_content_type_options: "nosniff",
            })
        );
    }

    #[test]
    fn inline_requires_matching_name_declaration_and_complete_signature() {
        for (name, mime, body, canonical) in [
            ("截图 (1).PnG", "ImAgE/PNG", PNG, "image/png"),
            ("a.jpg", "image/jpeg", JPEG, "image/jpeg"),
            ("a.JPEG", "image/jpeg", JPEG, "image/jpeg"),
            ("a.gif", "image/gif", GIF, "image/gif"),
            ("a.webp", "image/webp", WEBP, "image/webp"),
            ("a.wav", "audio/wav", WAV, "audio/wav"),
            ("a.m4a", "audio/mp4", M4A, "audio/mp4"),
            ("a.mp4", "video/mp4", MP4, "video/mp4"),
            ("a.webm", "audio/webm;codecs=opus", WEBM, "audio/webm"),
            ("a.webm", "audio/webm", WEBM, "audio/webm"),
            ("a.webm", "video/webm", WEBM, "video/webm"),
        ] {
            assert_eq!(
                GUARD.plan_preview(file(name, mime, body)),
                Ok(DownloadPlan {
                    content_type: canonical,
                    content_disposition: "inline",
                    x_content_type_options: "nosniff",
                })
            );
            attachment(file("a.svg", mime, body));
            attachment(file(name, "application/octet-stream", body));
            attachment(file(name, mime, b"<script>alert(1)</script>"));
            for len in 1..body.len() {
                attachment(file(name, mime, &body[..len]));
            }
            attachment(file(name, mime, &[body, b"<html>"].concat()));
        }
    }

    #[test]
    fn riff_padding_is_counted_only_in_the_container_length() -> Result<(), Denial> {
        // One unsigned 8-bit PCM sample and an odd-sized lossless image chunk.
        let wav = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\
            \x40\x1f\0\0\x01\0\x08\0data\x01\0\0\0\x80\0";
        let webp = b"RIFF\x12\0\0\0WEBPVP8L\x05\0\0\0\x2f\0\0\0\0\0";
        for (name, mime, body) in [
            ("a.wav", "audio/wav", wav.as_slice()),
            ("a.webp", "image/webp", webp.as_slice()),
        ] {
            let plan = GUARD.plan_preview(file(name, mime, body))?;
            assert_eq!(plan.content_disposition, "inline");
            assert_eq!(plan.content_type, mime);

            let mut invalid = body.to_vec();
            let pad = invalid.len() - 1;
            invalid[pad] = 1;
            attachment(file(name, mime, &invalid));
            invalid.pop();
            invalid[4] -= 1; // Keep the outer length exact despite the missing pad.
            attachment(file(name, mime, &invalid));
        }
        Ok(())
    }

    #[test]
    fn webp_rejects_incomplete_following_chunks_even_with_exact_riff_length() {
        let truncated = b"RIFF\x1c\0\0\0WEBPVP8L\x06\0\0\0\x2f\0\0\0\0\0EXIF\x04\0\0\0ab";
        attachment(file("a.webp", "image/webp", truncated));
    }

    #[test]
    fn webm_segment_size_must_match_or_use_the_recorder_marker() -> Result<(), Denial> {
        let header = b"\x1a\x45\xdf\xa3\x87\x42\x82\x84webm\x18\x53\x80\x67";
        let mut payload = b"\x15\x49\xa9\x66\x81\0".to_vec();
        payload.resize(256, 0);
        for size in [
            b"\x41\0".as_slice(),
            b"\x01\0\0\0\0\0\x01\0",
            b"\x01\xff\xff\xff\xff\xff\xff\xff",
        ] {
            let body = [header.as_slice(), size, &payload].concat();
            let plan = GUARD.plan_preview(file("voice.webm", "audio/webm;codecs=opus", &body))?;
            assert_eq!(plan.content_disposition, "inline");
            assert_eq!(plan.content_type, "audio/webm");
            attachment(file(
                "voice.webm",
                "audio/webm;codecs=opus;text/html",
                &body,
            ));
        }
        for size in [
            b"\0".as_slice(),
            b"\x41\x01",
            b"\x40\xff",
            b"\xff",
            b"\x01\xff\xff\xff\xff\xff\xff\xfe",
        ] {
            let body = [header.as_slice(), size, &payload].concat();
            attachment(file("voice.webm", "audio/webm", &body));
        }
        Ok(())
    }

    #[test]
    fn documents_scripts_archives_and_unknowns_never_render_even_when_disguised() {
        for (name, mime, body) in [
            ("a.html", "text/html", b"<!doctype html>".as_slice()),
            ("a.svg", "image/svg+xml", b"<svg onload='run()'/>"),
            ("a.xml", "application/xml", b"<?xml version='1.0'?><x/>"),
            ("a.js", "text/javascript", b"alert(1)"),
            ("a.mjs", "application/javascript", b"export default 1"),
            (
                "a.pdf",
                "application/pdf",
                b"%PDF-1.7\n/JS /JavaScript\n%%EOF",
            ),
            (
                "a.docm",
                "application/vnd.ms-word.document.macroEnabled.12",
                b"PK\x03\x04vbaProject.bin",
            ),
            (
                "a.xlsm",
                "application/vnd.ms-excel.sheet.macroEnabled.12",
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            ),
            ("a.zip", "application/zip", b"PK\x03\x04"),
            ("a.gz", "application/gzip", b"\x1f\x8b\x08"),
            ("a.bin", "application/octet-stream", b"unknown"),
            ("a.foo", "image/unknown", b"unknown"),
        ] {
            attachment(file(name, mime, body));
            attachment(file(name, "image/png", PNG));
            attachment(file("safe.png", mime, PNG));
            attachment(file("safe.png", "image/png", body));
        }
    }

    #[test]
    fn cross_format_and_malformed_container_signatures_are_download_only() {
        for (name, mime, bytes) in [
            ("a.png", "image/png", JPEG),
            ("a.jpg", "image/jpeg", b"\xff\xd8\xff\xe0<script>\xff\xd9"),
            ("a.webp", "image/webp", WAV),
            ("a.wav", "audio/wav", WEBP),
            ("a.mp4", "video/mp4", M4A),
            ("a.m4a", "audio/mp4", MP4),
            ("a.mp4", "video/mp4", b"\xff\xff\xff\xffftypisom\0\0\0\0"),
            (
                "a.mp4",
                "video/mp4",
                b"\0\0\0\x10ftypisom\0\0\0\0\0\0\0\0mdat",
            ),
            (
                "a.webm",
                "audio/webm",
                b"\x1a\x45\xdf\xa3\x8b\x42\x82\x88matroska\x18\x53\x80\x67\x84webm",
            ),
        ] {
            attachment(file(name, mime, bytes));
        }
    }

    #[test]
    fn ambiguous_names_and_untrusted_header_values_are_never_reflected() {
        for name in [
            "",
            "name",
            ".png",
            " .png",
            "a..png",
            "a.html.png",
            "a.png.exe",
            "a.png ",
            "a .png",
            "a/b.png",
            "a\\b.png",
            "a:b.png",
            "a%00.png",
            "a\".png",
            &format!("{}.png", "a".repeat(252)),
        ] {
            attachment(file(name, "image/png", PNG));
        }
        for mime in [
            "",
            "image/png ",
            "image/png;text/html",
            "image/png; charset=UTF-8",
            "image/png, text/html",
            "image/png\r\nLocation: private",
            &"x".repeat(128),
        ] {
            attachment(file("private.png", mime, PNG));
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            attachment(file(&format!("a{c}b.png"), "image/png", PNG));
            attachment(file("a.png", &format!("image/png{c}"), PNG));
        }
    }

    #[test]
    fn scope_policy_and_length_are_mandatory_even_for_downloads_and_errors_are_opaque() {
        let input = file("private.html", "text/html", b"abc");
        for (tenant_id, channel_id) in [(8, 11), (7, 12), (0, 11), (7, -1)] {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            let other = PreviewFile { channel, ..input };
            assert_eq!(GUARD.plan_preview(other), Err(Denial::AccessDenied));
            if tenant_id <= 0 || channel_id <= 0 {
                let guard = FilePreviewMimeGuard { channel, ..GUARD };
                assert_eq!(guard.plan_preview(other), Err(Denial::AccessDenied));
            }
        }
        for max_bytes in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            let guard = FilePreviewMimeGuard { max_bytes, ..GUARD };
            assert_eq!(guard.plan_preview(input), Err(Denial::InvalidPolicy));
        }
        for size_bytes in [0, 2, 4, u64::MAX] {
            let result = GUARD.plan_preview(PreviewFile {
                size_bytes,
                ..input
            });
            assert_eq!(result, Err(Denial::InvalidSize));
            assert!(!format!("{result:?}").contains("private"));
        }
        assert_eq!(
            GUARD.plan_preview(file("private.png", "image/png", b"")),
            Err(Denial::InvalidSize)
        );
        let guard = FilePreviewMimeGuard {
            max_bytes: 3,
            ..GUARD
        };
        assert!(guard.plan_preview(input).is_ok());
        assert_eq!(
            guard.plan_preview(file("private.html", "text/html", b"abcd")),
            Err(Denial::InvalidSize)
        );
    }
}
