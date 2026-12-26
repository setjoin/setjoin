//! Preflight one transfer-decoded inline part. Require unique, unfolded
//! Content-ID and Content-Type field values from the same MIME entity.
//! Match references only within that message and reject duplicate bindings.
//! Never use a CID or a supplied filename as a path or a response header.
//!
//! Accept PNG, JPEG, single-frame GIF, simple WebP and static SVG shapes.
//! SVG requires explicit positive integer width and height (optionally px).
//! Its independent parser limits are 512 KiB, 32 levels and 4096 elements.
//!
//! Raster checks cover framing, dimensions and polyglot markers. They do
//! not decode pixels. Keep decoder resource limits and serve only the
//! canonical image type with nosniff. Never insert SVG into an HTML document.
#![forbid(unsafe_code)]

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_LINE_BYTES};

/// Inclusive limits on decoded part bytes, each axis and total pixels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_bytes: usize,
    pub max_width: u32,
    pub max_height: u32,
    pub max_pixels: u64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_bytes: 16 << 20,
        max_width: 8192,
        max_height: 8192,
        max_pixels: 32 << 20,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_bytes).contains(&self.max_bytes)
            || !(1..=Self::MAX.max_width).contains(&self.max_width)
            || !(1..=Self::MAX.max_height).contains(&self.max_height)
            || !(1..=Self::MAX.max_pixels).contains(&self.max_pixels)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn dimensions(self, (width, height): Dimensions) -> Result<(), Error> {
        let pixels = u64::from(width)
            .checked_mul(u64::from(height))
            .ok_or(Error::Dimensions)?;
        if !(1..=self.max_width).contains(&width)
            || !(1..=self.max_height).contains(&height)
            || pixels > self.max_pixels
        {
            return Err(Error::Dimensions);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_bytes: 5 << 20,
            max_width: 4096,
            max_height: 4096,
            max_pixels: 12 << 20,
        }
    }
}

type Dimensions = (u32, u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub content_type: &'static str,
    pub bytes: usize,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidContentId,
    InvalidContentType,
    ByteLimit,
    Dimensions,
    InvalidImage,
    UnsafeContent,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "inline image rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

const MAX_ID_BYTES: usize = 254;

// Strict ASCII msg-id subset. No quoted strings, comments, domain literals,
// empty atoms, URI delimiters, percent escapes or path separators.
fn content_id(field: &[u8]) -> Result<&str, Error> {
    use Error::InvalidContentId;
    if field.len() > MAX_LINE_BYTES {
        return Err(InvalidContentId);
    }
    let id = std::str::from_utf8(field)
        .map_err(|_| InvalidContentId)?
        .trim_matches([' ', '\t'])
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .ok_or(InvalidContentId)?;
    let (local, domain) = id.split_once('@').ok_or(InvalidContentId)?;
    if id.len() > MAX_ID_BYTES
        || local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-+".contains(&b))
        })
        || domain.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(InvalidContentId);
    }
    Ok(id)
}

/// Compare a literal cid: URL to a validated header, folding ASCII case
/// including the local part. No URL decoding, unescaping or path resolution.
pub fn matches_cid(field: &[u8], url: &str) -> bool {
    if url.len() > MAX_ID_BYTES + "cid:".len() {
        return false;
    }
    let Some((scheme, id)) = url.split_at_checked(4) else {
        return false;
    };
    scheme.eq_ignore_ascii_case("cid:")
        && content_id(field).is_ok_and(|expected| expected.eq_ignore_ascii_case(id))
}

/// Pass the decoded image bytes unchanged. Parameters cannot select a
/// format. Discard a MIME name after one RFC 2231 parse, never RFC 2047.
pub fn inspect(
    content_id_field: &[u8],
    content_type: &[u8],
    decoded: &[u8],
    policy: Policy,
) -> Result<Report, Error> {
    use Error::*;
    policy.validate()?;
    if decoded.is_empty() || decoded.len() > policy.max_bytes {
        return Err(ByteLimit);
    }
    content_id(content_id_field)?;
    if content_type.len() > MAX_LINE_BYTES || content_type.trim_ascii_end().ends_with(b";") {
        return Err(InvalidContentType);
    }
    let (kind, params) = crate::parse_media_type(content_type).map_err(|_| InvalidContentType)?;
    for (key, value) in params {
        match key.as_slice() {
            b"name" => validate_unfolded_value(
                std::str::from_utf8(&value).map_err(|_| InvalidContentType)?,
            )
            .map_err(|_| InvalidContentType)?,
            b"charset" if kind == b"image/svg+xml" && value.eq_ignore_ascii_case(b"utf-8") => {}
            _ => return Err(InvalidContentType),
        }
    }
    let (canonical, dimensions) = match kind.as_slice() {
        b"image/png" => ("image/png", png(decoded).ok_or(InvalidImage)?),
        b"image/jpeg" => ("image/jpeg", jpeg(decoded).ok_or(InvalidImage)?),
        b"image/gif" => ("image/gif", gif(decoded).ok_or(InvalidImage)?),
        b"image/webp" => ("image/webp", webp(decoded).ok_or(InvalidImage)?),
        b"image/svg+xml" => ("image/svg+xml", svg(decoded, policy)?),
        _ => return Err(InvalidContentType),
    };
    policy.dimensions(dimensions)?;
    if canonical != "image/svg+xml" && polyglot(decoded) {
        return Err(UnsafeContent);
    }
    Ok(Report {
        content_type: canonical,
        bytes: decoded.len(),
        width: dimensions.0,
        height: dimensions.1,
    })
}

// Look inside segments and compressed data too. Checking only the first
// signature and final trailer would miss markup in a JPEG comment, etc.
fn polyglot(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| {
        matches!(
            w,
            b"\x7fELF"
                | b"PE\0\0"
                | b"MZ\x90\0"
                | b"MZ\0\0"
                | b"PK\x03\x04"
                | b"%PDF"
                | b"#!/b"
                | b"#!/u"
                | b"\xcf\xfa\xed\xfe"
                | b"\xca\xfe\xba\xbe"
        )
    }) || bytes.split(|b| *b == b'<').skip(1).any(markup)
}

fn markup(tail: &[u8]) -> bool {
    let tag = tail.strip_prefix(b"/").unwrap_or(tail);
    if tag.starts_with(b"!--")
        || tag
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"!doctype"))
        || tag
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"?php"))
    {
        return true;
    }
    if !tag.first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    // Short byte pairs such as "<a" occur frequently in pixel data.
    // Recognize active elements even with binary in their attributes.
    let name = tag
        .split(|b| !b.is_ascii_alphanumeric())
        .next()
        .unwrap_or_default();
    const ACTIVE: &[&str] = &[
        "html",
        "head",
        "body",
        "script",
        "iframe",
        "object",
        "embed",
        "svg",
        "img",
        "style",
        "link",
        "meta",
        "form",
        "input",
        "video",
        "audio",
        "math",
        "base",
        "details",
        "marquee",
        "foreignobject",
    ];
    if ACTIVE
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s.as_bytes()))
    {
        return true;
    }
    let Some(end) = tag.iter().position(|b| *b == b'>') else {
        return false;
    };
    let Some(attributes) = tag.get(name.len()..end) else {
        return false;
    };
    if attributes.is_empty() {
        return name.len() >= 3;
    }
    attributes
        .first()
        .is_some_and(|b| b.is_ascii_whitespace() || *b == b'/')
        && attributes
            .iter()
            .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (part, rest) = bytes.split_at_checked(len)?;
    *bytes = rest;
    Some(part)
}

fn fixed<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    take(bytes, N)?.try_into().ok()
}

fn png(bytes: &[u8]) -> Option<Dimensions> {
    let mut rest = bytes.strip_prefix(b"\x89PNG\r\n\x1a\n")?;
    let mut dimensions = None;
    let mut data = false;
    for _ in 0..4096 {
        let size = u32::from_be_bytes(fixed::<4>(&mut rest)?);
        let kind = take(&mut rest, 4)?;
        let mut chunk = take(&mut rest, usize::try_from(size).ok()?)?;
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(chunk);
        if crc.sum() != u32::from_be_bytes(fixed::<4>(&mut rest)?) {
            return None;
        }
        match kind {
            b"IHDR" if dimensions.is_none() && size == 13 => {
                let width = u32::from_be_bytes(fixed::<4>(&mut chunk)?);
                let height = u32::from_be_bytes(fixed::<4>(&mut chunk)?);
                if !matches!(
                    chunk,
                    [1 | 2 | 4 | 8, 0 | 3, 0, 0, 0 | 1] | [8 | 16, 0 | 2 | 4 | 6, 0, 0, 0 | 1]
                ) {
                    return None;
                }
                dimensions = Some((width, height));
            }
            _ if dimensions.is_none() => return None,
            b"IDAT" => {
                // PNG IDAT begins with a zlib CMF byte (deflate, window <= 32 KiB).
                if !data && chunk.first().is_some_and(|cmf| cmf & 0x8f != 8) {
                    return None;
                }
                data |= size != 0;
            }
            b"IEND" if data && size == 0 && rest.is_empty() => return dimensions,
            b"PLTE" | b"tRNS" | b"sRGB" | b"gAMA" | b"cHRM" | b"pHYs" | b"bKGD" if !data => {}
            _ => return None, // Includes APNG, compressed metadata and duplicate IHDR.
        }
    }
    None
}

// Only 8-bit sequential or progressive DCT with one frame. Walk through
// entropy-coded scans so a second frame or late height override cannot hide.
fn jpeg(bytes: &[u8]) -> Option<Dimensions> {
    let mut rest = bytes.strip_prefix(b"\xff\xd8")?;
    let mut dimensions = None;
    let mut scanned = false;
    for _ in 0..4096 {
        rest = rest.strip_prefix(b"\xff")?;
        while let Some(tail) = rest.strip_prefix(b"\xff") {
            rest = tail;
        }
        let marker = *rest.split_off_first()?;
        if marker == 0xd9 && scanned && rest.is_empty() {
            return dimensions;
        }
        let len = u16::from_be_bytes(fixed::<2>(&mut rest)?);
        let mut segment = take(&mut rest, usize::from(len.checked_sub(2)?))?;
        match marker {
            0xc0..=0xc2 if dimensions.is_none() => {
                segment = segment.strip_prefix(&[8])?;
                let height = u16::from_be_bytes(fixed::<2>(&mut segment)?);
                let width = u16::from_be_bytes(fixed::<2>(&mut segment)?);
                let components = *segment.split_off_first()?;
                if !(1..=4).contains(&components)
                    || segment.len() != usize::from(components).checked_mul(3)?
                {
                    return None;
                }
                dimensions = Some((width.into(), height.into()));
            }
            0xda if dimensions.is_some() => {
                let count = *segment.split_off_first()?;
                if !(1..=4).contains(&count)
                    || segment.len() != usize::from(count).checked_mul(2)?.checked_add(3)?
                {
                    return None;
                }
                let start = rest.len();
                loop {
                    rest = rest.get(rest.iter().position(|b| *b == 0xff)?..)?;
                    if !matches!(rest.get(1), Some(0 | 0xd0..=0xd7)) {
                        break;
                    }
                    rest = rest.get(2..)?;
                }
                if rest.len() == start {
                    return None;
                }
                scanned = true;
            }
            // Check short signatures at metadata boundaries. Searching
            // all compressed bytes for "MZ" alone would reject ordinary photos.
            0xe0..=0xef | 0xfe if segment.starts_with(b"MZ") || segment.starts_with(b"#!") => {
                return None;
            }
            0xc4 | 0xdb | 0xdd | 0xe0..=0xef | 0xfe => {}
            _ => return None,
        }
    }
    None
}

fn gif_palette(bytes: &mut &[u8], flags: u8) -> Option<()> {
    if flags & 0x80 != 0 {
        take(bytes, 6usize.checked_shl(u32::from(flags & 7))?)?;
    }
    Some(())
}

// Static GIF only. Check both the logical screen and the actual frame.
fn gif(bytes: &[u8]) -> Option<Dimensions> {
    let mut rest = bytes
        .strip_prefix(b"GIF89a")
        .or_else(|| bytes.strip_prefix(b"GIF87a"))?;
    let width = u16::from_le_bytes(fixed::<2>(&mut rest)?);
    let height = u16::from_le_bytes(fixed::<2>(&mut rest)?);
    let [flags, _, _] = fixed::<3>(&mut rest)?;
    gif_palette(&mut rest, flags)?;
    if let Some(control) = rest.strip_prefix(b"\x21\xf9\x04") {
        rest = control.get(4..)?.strip_prefix(&[0])?;
    }
    rest = rest.strip_prefix(b",")?;
    let x = u16::from_le_bytes(fixed::<2>(&mut rest)?);
    let y = u16::from_le_bytes(fixed::<2>(&mut rest)?);
    let w = u16::from_le_bytes(fixed::<2>(&mut rest)?);
    let h = u16::from_le_bytes(fixed::<2>(&mut rest)?);
    let frame_flags = *rest.split_off_first()?;
    if w == 0
        || h == 0
        || x.checked_add(w)? > width
        || y.checked_add(h)? > height
        || (flags | frame_flags) & 0x80 == 0
    {
        return None;
    }
    gif_palette(&mut rest, frame_flags)?;
    if !matches!(rest.split_off_first()?, 2..=8) || rest.first() == Some(&0) {
        return None;
    }
    loop {
        let length = *rest.split_off_first()?;
        if length == 0 {
            return (rest == b";").then_some((width.into(), height.into()));
        }
        take(&mut rest, usize::from(length))?;
    }
}

// Simple WebP has exactly one padded VP8 or VP8L chunk, no second canvas.
fn webp(bytes: &[u8]) -> Option<Dimensions> {
    let mut rest = bytes.strip_prefix(b"RIFF")?;
    let size = u32::from_le_bytes(fixed::<4>(&mut rest)?);
    if usize::try_from(size).ok()? != rest.len() {
        return None;
    }
    rest = rest.strip_prefix(b"WEBP")?;
    let kind = take(&mut rest, 4)?;
    let len = u32::from_le_bytes(fixed::<4>(&mut rest)?);
    let frame = take(&mut rest, usize::try_from(len).ok()?)?;
    if (len % 2 == 0 && !rest.is_empty()) || (len % 2 == 1 && rest != [0]) {
        return None;
    }
    match (kind, frame) {
        (b"VP8 ", [flags, _, _, 0x9d, 1, 0x2a, a, b, c, d, _, ..]) if flags & 1 == 0 => {
            let width = u16::from_le_bytes([*a, *b]) & 0x3fff;
            let height = u16::from_le_bytes([*c, *d]) & 0x3fff;
            Some((width.into(), height.into()))
        }
        (b"VP8L", [0x2f, a, b, c, d, _, ..]) if d & 0xe0 == 0 => {
            let bits = u32::from_le_bytes([*a, *b, *c, *d]);
            Some((
                (bits & 0x3fff).checked_add(1)?,
                ((bits >> 14) & 0x3fff).checked_add(1)?,
            ))
        }
        _ => None,
    }
}

// Bound parser work independently from the raster budget. Reject all
// declarations and references before the XML reader can process a DTD.
const MAX_SVG_BYTES: usize = 512 << 10;
const MAX_SVG_DEPTH: usize = 32;
const MAX_SVG_ELEMENTS: usize = 4096;

fn svg(bytes: &[u8], policy: Policy) -> Result<Dimensions, Error> {
    use Error::*;
    if bytes.len() > MAX_SVG_BYTES {
        return Err(ByteLimit);
    }
    let xml = std::str::from_utf8(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
        .map_err(|_| InvalidImage)?;
    let xml = xml
        .strip_prefix(r#"<?xml version="1.0" encoding="UTF-8"?>"#)
        .or_else(|| xml.strip_prefix(r#"<?xml version="1.0"?>"#))
        .unwrap_or(xml);
    if xml.contains('&')
        || xml.contains("<!")
        || xml.contains("<?")
        || !xml
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
    {
        return Err(UnsafeContent);
    }
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut remaining = MAX_SVG_ELEMENTS;
    let mut dimensions = None;
    loop {
        let event = reader.read_event().map_err(|_| InvalidImage)?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) => {
                remaining = remaining.checked_sub(1).ok_or(UnsafeContent)?;
                if depth >= MAX_SVG_DEPTH || (depth == 0 && dimensions.is_some()) {
                    return Err(UnsafeContent);
                }
                if let Some(size) = svg_element(tag, depth == 0, policy)? {
                    dimensions = Some(size);
                }
                if matches!(event, Event::Start(_)) {
                    depth = depth.checked_add(1).ok_or(UnsafeContent)?;
                }
            }
            Event::End(_) => depth = depth.checked_sub(1).ok_or(InvalidImage)?,
            Event::Text(text) if text.iter().all(u8::is_ascii_whitespace) => {}
            Event::Eof if depth == 0 => return dimensions.ok_or(InvalidImage),
            _ => return Err(UnsafeContent),
        }
    }
}

fn positive(value: &str) -> Result<u32, Error> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Dimensions);
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or(Error::Dimensions)
}

fn color(value: &str) -> bool {
    matches!(
        value,
        "none" | "black" | "white" | "red" | "green" | "blue" | "currentColor"
    ) || value.strip_prefix('#').is_some_and(|hex| {
        matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

// Match qualified names exactly. No namespace overrides, style, animation,
// event attributes, links (including fragments), images or paint servers.
fn svg_element(
    tag: &BytesStart<'_>,
    root: bool,
    policy: Policy,
) -> Result<Option<Dimensions>, Error> {
    use Error::*;
    let name = tag.name();
    let name = name.as_ref();
    if !(matches!(name, b"svg") && root
        || !root
            && matches!(
                name,
                b"g" | b"path"
                    | b"rect"
                    | b"circle"
                    | b"ellipse"
                    | b"line"
                    | b"polygon"
                    | b"polyline"
            ))
    {
        return Err(UnsafeContent);
    }
    let mut width = None;
    let mut height = None;
    // quick-xml tolerates adjacent quoted attributes. No value in this
    // subset can itself contain either quote character.
    if tag
        .attributes_raw()
        .split(|b| matches!(b, b'"' | b'\''))
        .step_by(2)
        .any(|gap| !gap.is_empty() && !gap.first().is_some_and(u8::is_ascii_whitespace))
    {
        return Err(InvalidImage);
    }
    for (index, attr) in tag.attributes().enumerate() {
        if index >= 16 {
            return Err(UnsafeContent);
        }
        let attr = attr.map_err(|_| InvalidImage)?;
        let value = std::str::from_utf8(&attr.value).map_err(|_| InvalidImage)?;
        match attr.key.as_ref() {
            b"xmlns" if root && value == "http://www.w3.org/2000/svg" => {}
            b"version" if root && matches!(value, "1.0" | "1.1" | "2.0") => {}
            b"width" | b"height" if root || name == b"rect" => {
                let n = positive(value.strip_suffix("px").unwrap_or(value))?;
                if attr.key.as_ref() == b"width" {
                    width = Some(n);
                } else {
                    height = Some(n);
                }
            }
            b"viewBox" if root => {
                let mut fields = value.split_ascii_whitespace();
                if fields.next() != Some("0") || fields.next() != Some("0") {
                    return Err(Dimensions);
                }
                let w = positive(fields.next().ok_or(Dimensions)?)?;
                let h = positive(fields.next().ok_or(Dimensions)?)?;
                if fields.next().is_some() {
                    return Err(Dimensions);
                }
                policy.dimensions((w, h))?;
            }
            b"fill" | b"stroke" if color(value) => {}
            b"fill-rule" if matches!(value, "evenodd" | "nonzero") => {}
            b"x" | b"y" | b"x1" | b"y1" | b"x2" | b"y2" | b"cx" | b"cy" | b"r" | b"rx" | b"ry"
            | b"stroke-width"
                if value
                    .parse::<u32>()
                    .is_ok_and(|n| n <= Policy::MAX.max_width) => {}
            b"d" if name == b"path"
                && value.starts_with(['M', 'm'])
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b"MmZzLlHhVvCcSsQqTtAa., +-".contains(&b)) => {}
            b"points"
                if matches!(name, b"polygon" | b"polyline")
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b"., +-".contains(&b)) => {}
            _ => return Err(UnsafeContent),
        }
    }
    if root || name == b"rect" {
        let size = (width.ok_or(Dimensions)?, height.ok_or(Dimensions)?);
        policy.dimensions(size)?;
        return Ok(root.then_some(size));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const CID: &[u8] = b"<Logo.1+blue@Mail.example>";
    const SVG: &[u8] =
        br##"<svg xmlns="http://www.w3.org/2000/svg" width="3px" height="2" viewBox="0 0 3 2">
        <g fill="#abc"><rect width="3" height="2"/><path d="M0 0L3 2Z"/></g>
    </svg>"##;

    fn check(kind: &[u8], bytes: &[u8]) -> Result<Report, Error> {
        inspect(CID, kind, bytes, Policy::default())
    }

    // Grayscale 1x1 JPEG with one quantization table and one-symbol DC/AC tables.
    fn jpeg_sample(comment: &[u8]) -> Vec<u8> {
        let mut image = b"\xff\xd8\xff\xfe".to_vec();
        image.extend_from_slice(&(u16::try_from(comment.len()).unwrap() + 2).to_be_bytes());
        image.extend_from_slice(comment);
        image.extend_from_slice(b"\xff\xdb\0C\0");
        image.extend_from_slice(&[1; 64]);
        image.extend_from_slice(b"\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0");
        for class in [0, 0x10] {
            image.extend_from_slice(&[0xff, 0xc4, 0, 20, class, 1]);
            image.extend_from_slice(&[0; 16]);
        }
        image.extend_from_slice(b"\xff\xda\0\x08\x01\x01\0\0\x3f\0\x3f\xff\xd9");
        image
    }

    fn rasters() -> [(&'static str, Vec<u8>); 5] {
        [
            ("image/png", STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=").unwrap()),
            ("image/jpeg", jpeg_sample(b"plain")),
            ("image/gif", STANDARD.decode("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAkQBADs=").unwrap()),
            ("image/webp", STANDARD.decode("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==").unwrap()),
            ("image/webp", STANDARD.decode("UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA").unwrap()),
        ]
    }

    #[test]
    fn validates_every_container_and_rejects_truncation_mismatch_and_trailing_bytes() {
        for (kind, mut bytes) in rasters() {
            assert_eq!(
                check(kind.as_bytes(), &bytes),
                Ok(Report {
                    content_type: kind,
                    width: 1,
                    height: 1,
                    bytes: bytes.len(),
                })
            );
            for end in 0..bytes.len() {
                assert!(check(kind.as_bytes(), &bytes[..end]).is_err());
            }
            for other in [
                "image/png",
                "image/jpeg",
                "image/gif",
                "image/webp",
                "image/svg+xml",
            ] {
                if kind != other {
                    assert!(check(other.as_bytes(), &bytes).is_err());
                }
            }
            bytes.extend_from_slice(b"<html>");
            assert!(check(kind.as_bytes(), &bytes).is_err());
        }
        assert!(check(b"image/png", SVG).is_err());
        assert!(check(b"image/png", b"MZ\x90\0").is_err());
        assert!(check(b"image/svg+xml", b"<html><svg/></html>").is_err());
    }

    #[test]
    fn rejects_embedded_polyglots_even_with_valid_magic_lengths_and_trailer() {
        for payload in [
            b"<ScRiPt>alert(1)</sCrIpT>".as_slice(),
            b"<!DoCtYpE html>",
            b"<hTmL>",
            b"<img/src=x onerror=x>",
            b"<a\tonclick='x'>",
            b"<svg onload='x'>",
            b"\x7fELF",
            b"PE\0\0",
            b"PK\x03\x04",
        ] {
            let bytes = jpeg_sample(payload);
            assert_eq!(jpeg(&bytes), Some((1, 1)));
            assert_eq!(check(b"image/jpeg", &bytes), Err(UnsafeContent));
        }
        for payload in [b"MZ\x90\0".as_slice(), b"MZpayload", b"#!/bin/sh"] {
            assert!(check(b"image/jpeg", &jpeg_sample(payload)).is_err());
        }
    }

    #[test]
    fn rejects_corrupt_framing_and_hidden_or_oversized_dimensions() {
        let [(_, mut png), (_, mut jpeg), (_, mut gif), (_, mut lossless), (_, mut lossy)] =
            rasters();
        png[20] ^= 1; // bad IHDR checksum
        assert_eq!(check(b"image/png", &png), Err(InvalidImage));
        jpeg.splice(2..2, [0xff, 0xe0, 0, 1]);
        assert_eq!(check(b"image/jpeg", &jpeg), Err(InvalidImage));
        gif[24] = 2; // frame wider than canvas
        assert_eq!(check(b"image/gif", &gif), Err(InvalidImage));
        gif[20..22].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(check(b"image/gif", &gif), Err(InvalidImage));
        lossless[21..25].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
        assert_eq!(check(b"image/webp", &lossless), Err(Dimensions));
        lossy[26..28].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(check(b"image/webp", &lossy), Err(Dimensions));
    }

    #[test]
    fn valid_checksum_cannot_override_raster_policy_or_conceal_a_second_frame() {
        let [(_, mut png), (_, mut jpeg), (_, mut gif), ..] = rasters();
        for (width, height) in [(0u32, 1u32), (u32::MAX, u32::MAX), (4096, 4096)] {
            png[16..20].copy_from_slice(&width.to_be_bytes());
            png[20..24].copy_from_slice(&height.to_be_bytes());
            let mut crc = flate2::Crc::new();
            crc.update(&png[12..29]);
            png[29..33].copy_from_slice(&crc.sum().to_be_bytes());
            assert_eq!(check(b"image/png", &png), Err(Dimensions));
        }
        let second_frame = b"\xff\xc0\0\x0b\x08\xff\xff\xff\xff\x01\x01\x11\0";
        jpeg.splice(jpeg.len() - 2..jpeg.len() - 2, second_frame.iter().copied());
        assert_eq!(check(b"image/jpeg", &jpeg), Err(InvalidImage));
        gif.pop();
        gif.extend_from_within(19..);
        gif.push(b';');
        assert_eq!(check(b"image/gif", &gif), Err(InvalidImage));
    }

    #[test]
    fn validates_policy_before_fields_and_honors_exact_limits() {
        let max = Policy::MAX;
        for policy in [
            Policy {
                max_bytes: 0,
                ..max
            },
            Policy {
                max_bytes: max.max_bytes + 1,
                ..max
            },
            Policy {
                max_width: 0,
                ..max
            },
            Policy {
                max_width: max.max_width + 1,
                ..max
            },
            Policy {
                max_height: 0,
                ..max
            },
            Policy {
                max_height: max.max_height + 1,
                ..max
            },
            Policy {
                max_pixels: 0,
                ..max
            },
            Policy {
                max_pixels: max.max_pixels + 1,
                ..max
            },
        ] {
            assert_eq!(inspect(b"", b"", b"", policy), Err(InvalidPolicy));
        }
        let exact = Policy {
            max_bytes: SVG.len(),
            max_width: 3,
            max_height: 2,
            max_pixels: 6,
        };
        let run = |p| inspect(CID, b"image/svg+xml", SVG, p);
        assert!(run(max).is_ok());
        assert!(run(exact).is_ok());
        assert_eq!(
            run(Policy {
                max_bytes: SVG.len() - 1,
                ..exact
            }),
            Err(ByteLimit)
        );
        for p in [
            Policy {
                max_width: 2,
                ..exact
            },
            Policy {
                max_height: 1,
                ..exact
            },
            Policy {
                max_pixels: 5,
                ..exact
            },
        ] {
            assert_eq!(run(p), Err(Dimensions));
        }
        assert_eq!(check(b"image/png", b""), Err(ByteLimit));
    }

    #[test]
    fn literal_cid_only_no_path_or_secondary_decoding() {
        assert!(matches_cid(
            b"\t<Logo.1+blue@Mail.example> ",
            "CID:logo.1+blue@mail.example"
        ));
        for url in [
            "",
            "cid:../logo.1+blue@mail.example",
            "cid:logo%2E1+blue@mail.example",
            "cid:logo.1+blue@mail.example#id",
            "cid:logo.1+blue@mail.example?x",
            "cid:logo.1+blue@mail.example\r\n",
            "https:logo.1+blue@mail.example",
        ] {
            assert!(!matches_cid(CID, url));
        }
        for field in [
            "",
            "<>",
            "<@a>",
            "<a@>",
            "<a>",
            "a@b",
            "<a@@b>",
            "<<a@b>>",
            "<a@b> <c@d>",
            "<a@b>\r\nX: hidden",
            "<a@b>\n",
            "<a..b@c>",
            "<a@b..c>",
            "<a@-b>",
            "<a@b->",
            "<a b@c>",
            "<a\tb@c>",
            "<cid:a@b>",
            "<../a@b>",
            "<a\\b@c>",
            "<a%2fb@c>",
            "<a%252fb@c>",
            "<a@b?c>",
            "<a#b@c>",
            "<a@b/..>",
        ] {
            assert_eq!(
                inspect(field.as_bytes(), b"image/svg+xml", SVG, Policy::default()),
                Err(InvalidContentId)
            );
        }
        for c in [
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{200d}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                content_id(format!("<a{c}b@c>").as_bytes()),
                Err(InvalidContentId)
            );
        }
        assert!(content_id(b"<\xff@b>").is_err());
        assert!(content_id(format!("<{}@b>", "a".repeat(65)).as_bytes()).is_err());
        assert!(content_id(format!("<a@{}>", "b".repeat(64)).as_bytes()).is_err());
        assert!(content_id(&[b' '; MAX_LINE_BYTES + 1]).is_err());
    }

    #[test]
    fn accepts_only_unambiguous_declarations_and_never_reports_header_data() {
        let id = b"<private-id@example.test>";
        let kind = b"IMAGE/SVG+XML;\tcharset=UTF-8; name*=utf-8''private%20file.svg";
        let report = inspect(id, kind, SVG, Policy::default()).unwrap();
        assert_eq!(
            report,
            Report {
                content_type: "image/svg+xml",
                width: 3,
                height: 2,
                bytes: SVG.len()
            }
        );
        for invalid in [
            b"text/html".as_slice(),
            b"application/octet-stream",
            b"image/*",
            b"image/svg",
            b"image/svg+xml; charset=utf-16",
            b"image/svg+xml; name=x; name=y",
            b"image/svg+xml; name=x; name*=utf-8''y",
            b"image/svg+xml; name*=utf-8''%0A",
            b"image/svg+xml; name*=utf-8''%E2%80%AE",
            b"image/svg+xml;",
            b"image/svg+xml\r\nX-private: value",
            b"image/svg+xml, text/html",
        ] {
            assert_eq!(check(invalid, SVG), Err(InvalidContentType));
        }
        let err = inspect(id, kind, b"<svg onload='private'/>", Policy::default()).unwrap_err();
        let diagnostics = format!("{report:?} {err} {err:?}");
        for secret in [
            "private",
            "example.test",
            "name*",
            "file.svg",
            "UTF-8",
            "onload",
        ] {
            assert!(!diagnostics.contains(secret));
        }
    }

    #[test]
    fn rejects_scriptable_svg_including_namespaces_css_and_references() {
        for child in [
            "<script/>",
            "<ScRiPt/>",
            "<x:script xmlns:x='http://www.w3.org/2000/svg'/>",
            "<foreignObject><body/></foreignObject>",
            "<g oNlOaD = 'x'/>",
            "<g onpointerenter='x'/>",
            "<g href='//example.test'/>",
            "<g xlink:href='https://example.test/'/>",
            "<use href='#loop'/>",
            "<image href='data:image/png;base64,AA=='/>",
            "<g href='jav&#x61;script:x'/>",
            "<g fill='url(https://example.test)'/>",
            "<g stroke='url(data:text/html,x)'/>",
            "<g style='fill:u\\72l(x)'/>",
            "<style>@import 'x'</style>",
            "<animate attributeName='href'/>",
            "<set/>",
            "<g xml:base='file:///x'/>",
            "<g xmlns='http://www.w3.org/1999/xhtml'/>",
            "<svg width='1' height='1'/>",
            "<![CDATA[<script/>]]>",
            "&amp;",
            "&#x41;",
            "<!--hidden-->",
            "<g>",
            "</svg><svg>",
        ] {
            let xml = format!("<svg width='3' height='2'>{child}</svg>");
            assert!(check(b"image/svg+xml", xml.as_bytes()).is_err());
        }
        for declaration in [
            "<!DOCTYPE svg>",
            "<!DOCTYPE svg SYSTEM 'https://example.test/xxe'>",
            "<!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///x'>]>",
            "<!DOCTYPE svg [<!ENTITY x 'x'><!ENTITY y '&x;&x;'>]>",
            "<!ENTITY x 'x'>",
            "<?xml-stylesheet href='x'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
        ] {
            let xml = format!("{declaration}<svg width='1' height='1'/>");
            assert_eq!(check(b"image/svg+xml", xml.as_bytes()), Err(UnsafeContent));
        }
    }

    #[test]
    fn enforces_one_well_formed_root_explicit_sizes_and_parser_budgets() {
        for attrs in [
            "",
            "viewBox='0 0 1 1'",
            "width='1'",
            "width=1 height='1'",
            "width='1'height='1'",
            "width='1' width='2' height='1'",
            "onload='x' width='1' height='1'",
            "width='1' height='1' viewBox='0 0 99999 1'",
            "width='1' height='1' viewBox='0 0 1 1 1'",
        ] {
            assert!(check(b"image/svg+xml", format!("<svg {attrs}/>").as_bytes()).is_err());
        }
        for n in [
            "0",
            "-0.0",
            "-1",
            "1.5",
            "50%",
            "NaN",
            "inf",
            "1e2",
            "8193",
            "4294967296",
        ] {
            assert!(check(
                b"image/svg+xml",
                format!("<svg width='{n}' height='1'/>").as_bytes()
            )
            .is_err());
        }
        for xml in [
            "<svg width='1' height='1'>",
            "<svg width='1' height='1'><g></svg>",
            "<svg width='1' height='1'/><svg width='1' height='1'/>",
            "<svg width='1' height='1'/>tail",
            "<svg width='1' height='1'/>\0",
        ] {
            assert!(check(b"image/svg+xml", xml.as_bytes()).is_err());
        }
        let mut padded = b"\xef\xbb\xbf<?xml version=\"1.0\"?><svg width='1' height='1'/>".to_vec();
        padded.resize(MAX_SVG_BYTES, b' ');
        assert!(check(b"image/svg+xml", &padded).is_ok());
        padded.push(b' ');
        assert_eq!(check(b"image/svg+xml", &padded), Err(ByteLimit));
        for count in [MAX_SVG_DEPTH - 1, MAX_SVG_DEPTH] {
            let xml = format!(
                "<svg width='1' height='1'>{}{}</svg>",
                "<g>".repeat(count),
                "</g>".repeat(count)
            );
            assert_eq!(
                check(b"image/svg+xml", xml.as_bytes()).is_ok(),
                count < MAX_SVG_DEPTH
            );
        }
        for count in [MAX_SVG_ELEMENTS - 1, MAX_SVG_ELEMENTS] {
            let xml = format!("<svg width='1' height='1'>{}</svg>", "<g/>".repeat(count));
            assert_eq!(
                check(b"image/svg+xml", xml.as_bytes()).is_ok(),
                count < MAX_SVG_ELEMENTS
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256, max_shrink_iters: 1024, failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0063),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_suffixes_never_extend_a_complete_raster_or_supply_a_second_root(
            suffix in proptest::collection::vec(any::<u8>(), 1..256)
        ) {
            for (kind, mut bytes) in rasters() {
                bytes.extend_from_slice(&suffix);
                prop_assert!(check(kind.as_bytes(), &bytes).is_err());
                let _ = check(kind.as_bytes(), &suffix);
            }
            let mut xml = SVG.to_vec();
            xml.extend_from_slice(b"<svg");
            xml.extend_from_slice(&suffix);
            prop_assert!(check(b"image/svg+xml",&xml).is_err());
            let _ = check(b"image/svg+xml", &suffix);
            let _ = inspect(&suffix, &suffix, SVG, Policy::default());
        }
    }
}
