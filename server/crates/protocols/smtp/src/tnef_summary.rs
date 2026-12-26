//! Bounded metadata reader for a transfer-decoded MS-OXTNEF stream.
//! Payloads stay in the input slice. Embedded objects are never opened.
//! Names and media types are display hints and confer no trust in the content.
#![forbid(unsafe_code)]

pub const SIGNATURE: u32 = 0x223e_9f78;
pub const MAX_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ATTRIBUTES: usize = 4096;
pub const MAX_ATTACHMENTS: usize = 256;
const MAX_MAPI_ITEMS: usize = 65_536;
const MAX_TEXT_BYTES: usize = 1024;

const ATT_DATA: u16 = 0x800f;
const ATT_TITLE: u16 = 0x8010;
const ATT_TRANSPORT_NAME: u16 = 0x9001;
const ATT_RENDDATA: u16 = 0x9002;
const ATT_MAPI_PROPS: u16 = 0x9003;
const ATT_RECIP_TABLE: u16 = 0x9004;
const ATT_ATTACHMENT: u16 = 0x9005;
const ATT_OEM_CODEPAGE: u16 = 0x9007;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TnefSummary {
    pub legacy_key: u16,
    pub attributes: Vec<Attribute>,
    pub mapi_property_count: usize,
    pub attachments: Vec<Attachment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Message,
    Attachment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute {
    pub level: Level,
    pub id: u16,
    pub attribute_type: u16,
    pub length: usize,
    pub checksum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub filename: Option<String>,
    /// Length of the inline data, falling back to PR_ATTACH_SIZE if absent.
    pub size_bytes: Option<usize>,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TnefError {
    TooLarge,
    BadSignature,
    KeyMismatch,
    Truncated,
    InvalidAttribute,
    BadChecksum,
    TooManyAttributes,
    TooManyAttachments,
    TooManyMapiItems,
    InvalidProperty,
}

use TnefError::*;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TnefError> {
        let (bytes, rest) = self.0.split_at_checked(n).ok_or(Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn word(&mut self) -> Result<u16, TnefError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| Truncated)?,
        ))
    }

    fn dword(&mut self) -> Result<u32, TnefError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Truncated)?,
        ))
    }

    fn length(&mut self) -> Result<usize, TnefError> {
        usize::try_from(self.dword()?).map_err(|_| TooLarge)
    }

    fn padded_value(&mut self) -> Result<&'a [u8], TnefError> {
        let len = self.length()?;
        let padded = len.checked_next_multiple_of(4).ok_or(TooLarge)?;
        self.take(padded)?.get(..len).ok_or(Truncated)
    }

    fn attribute(&mut self) -> Result<(Attribute, &'a [u8]), TnefError> {
        let level = match self.take(1)? {
            [1] => Level::Message,
            [2] => Level::Attachment,
            _ => return Err(InvalidAttribute),
        };
        let id = self.word()?;
        let attribute_type = self.word()?;
        let length = self.length()?;
        let data = self.take(length)?;
        let checksum = self.word()?;
        // MS-OXTNEF sums only the data octets, modulo 2^16.
        let sum = data
            .iter()
            .fold(0u16, |sum, &b| sum.wrapping_add(u16::from(b)));
        if sum != checksum {
            return Err(BadChecksum);
        }
        Ok((
            Attribute {
                level,
                id,
                attribute_type,
                length,
                checksum,
            },
            data,
        ))
    }
}

/// Parse a complete stream. The two-byte legacy key is sender-selected.
pub fn parse(bytes: &[u8]) -> Result<TnefSummary, TnefError> {
    parse_with_key(bytes, None)
}

/// Also verify the key when a caller has an independent expected value.
pub fn parse_with_key(bytes: &[u8], expected: Option<u16>) -> Result<TnefSummary, TnefError> {
    if bytes.len() > MAX_BYTES {
        return Err(TooLarge);
    }
    let mut input = Reader(bytes);
    if input.dword()? != SIGNATURE {
        return Err(BadSignature);
    }
    let legacy_key = input.word()?;
    if expected.is_some_and(|key| key != legacy_key) {
        return Err(KeyMismatch);
    }
    if input.0.is_empty() {
        return Err(Truncated);
    }

    let mut attributes = Vec::new();
    let mut attachments = Vec::new();
    let mut current = None;
    let mut mapi = Mapi::default();
    while !input.0.is_empty() {
        if attributes.len() >= MAX_ATTRIBUTES {
            return Err(TooManyAttributes);
        }
        let (attr, data) = input.attribute()?;
        match (attr.level, attr.id, attr.attribute_type) {
            (Level::Message, ATT_OEM_CODEPAGE, 6) if data.len() == 8 => {
                mapi.codepage = Reader(data).dword()?;
            }
            (Level::Message, ATT_MAPI_PROPS | ATT_RECIP_TABLE, 6) => {
                mapi.decode(data, attr.id == ATT_RECIP_TABLE, None)?;
            }
            (Level::Attachment, ATT_RENDDATA, 6) if data.len() == 14 => {
                if let Some(previous) = current.replace(Pending::default()) {
                    attachments.push(previous.finish());
                }
                if attachments.len() >= MAX_ATTACHMENTS {
                    return Err(TooManyAttachments);
                }
            }
            (Level::Attachment, ATT_DATA, 6) => {
                current.as_mut().ok_or(InvalidAttribute)?.data(data.len())?;
            }
            (Level::Attachment, ATT_TITLE, 1) | (Level::Attachment, ATT_TRANSPORT_NAME, 6) => {
                let attachment = current.as_mut().ok_or(InvalidAttribute)?;
                let rank = if attr.id == ATT_TITLE { 2 } else { 1 };
                attachment.name(rank, decode_text(data, false, mapi.codepage));
            }
            (Level::Attachment, ATT_ATTACHMENT, 6) => {
                mapi.decode(data, false, Some(current.as_mut().ok_or(InvalidAttribute)?))?;
            }
            // Unknown attributes are self-framing. Known IDs must have their
            // specified level, type and (for fixed structures) length.
            (
                _,
                ATT_DATA | ATT_TITLE | ATT_TRANSPORT_NAME | ATT_RENDDATA | ATT_MAPI_PROPS
                | ATT_RECIP_TABLE | ATT_ATTACHMENT | ATT_OEM_CODEPAGE,
                _,
            ) => return Err(InvalidAttribute),
            _ => {}
        }
        attributes.push(attr);
    }
    if let Some(last) = current {
        attachments.push(last.finish());
    }
    Ok(TnefSummary {
        legacy_key,
        attributes,
        mapi_property_count: mapi.properties,
        attachments,
    })
}

// Count rows, properties and values together across all attributes. In
// particular, a zero-width value must never allow an unbounded loop.
#[derive(Default)]
struct Mapi {
    items: usize,
    properties: usize,
    codepage: u32,
}

impl Mapi {
    fn charge(&mut self, count: usize) -> Result<(), TnefError> {
        self.items = self
            .items
            .checked_add(count)
            .filter(|&n| n <= MAX_MAPI_ITEMS)
            .ok_or(TooManyMapiItems)?;
        Ok(())
    }

    fn decode(
        &mut self,
        data: &[u8],
        recipients: bool,
        mut target: Option<&mut Pending>,
    ) -> Result<(), TnefError> {
        let mut input = Reader(data);
        let rows = if recipients { input.length()? } else { 1 };
        self.charge(rows)?;
        for _ in 0..rows {
            let count = input.length()?;
            self.charge(count)?;
            self.properties = self.properties.checked_add(count).ok_or(TooManyMapiItems)?;
            for _ in 0..count {
                self.property(&mut input, target.as_deref_mut())?;
            }
        }
        if !input.0.is_empty() {
            return Err(InvalidProperty);
        }
        Ok(())
    }

    fn property(
        &mut self,
        input: &mut Reader<'_>,
        target: Option<&mut Pending>,
    ) -> Result<(), TnefError> {
        let tag_type = input.word()?;
        let id = input.word()?;
        if id >= 0x8000 {
            input.take(16)?; // property set GUID
            match input.dword()? {
                0 => {
                    input.dword()?;
                } // numeric name
                1 => {
                    input.padded_value()?;
                } // UTF-16 name
                _ => return Err(InvalidProperty),
            }
        }
        let multi = tag_type & 0x1000 != 0;
        let kind = tag_type & !0x1000;
        // Fixed-width scalars occupy a whole number of DWORDs, including
        // PT_I2 and PT_BOOLEAN. Variable-width values carry individual lengths.
        let width = match kind {
            0x0001 => Some(0),
            0x0002..=0x0004 | 0x000a | 0x000b => Some(4),
            0x0005..=0x0007 | 0x0014 | 0x0040 => Some(8),
            0x0048 => Some(16),
            0x000d | 0x001e | 0x001f | 0x0102 => None,
            _ => return Err(InvalidProperty),
        };
        let count = if multi || width.is_none() {
            input.length()?
        } else {
            1
        };
        if !multi && count != 1 {
            return Err(InvalidProperty);
        }
        self.charge(count)?;
        let bytes = match width {
            Some(n) => input.take(count.checked_mul(n).ok_or(TooLarge)?)?,
            None if multi => {
                for _ in 0..count {
                    input.padded_value()?;
                }
                return Ok(());
            }
            None => input.padded_value()?,
        };
        if let (false, Some(attachment)) = (multi, target) {
            attachment.property(id, kind, bytes, self.codepage)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Pending {
    filename: Option<(u8, String)>,
    mime_type: Option<String>,
    data_size: Option<usize>,
    reported_size: Option<usize>,
}

impl Pending {
    fn data(&mut self, size: usize) -> Result<(), TnefError> {
        if self.data_size.replace(size).is_some() {
            return Err(InvalidAttribute);
        }
        Ok(())
    }

    fn name(&mut self, rank: u8, text: Option<String>) {
        if self
            .filename
            .as_ref()
            .is_none_or(|(current, _)| rank > *current)
        {
            if let Some(name) = text.as_deref().and_then(safe_filename) {
                self.filename = Some((rank, name));
            }
        }
    }

    fn property(
        &mut self,
        id: u16,
        kind: u16,
        bytes: &[u8],
        codepage: u32,
    ) -> Result<(), TnefError> {
        match (id, kind) {
            (0x3701, 0x0102) => self.data(bytes.len())?, // PR_ATTACH_DATA_BIN
            (0x0e20, 0x0003) => {
                let n = Reader(bytes).dword()?;
                if i32::try_from(n).is_ok() {
                    self.reported_size = usize::try_from(n).ok();
                }
            }
            (0x3001 | 0x3704 | 0x3707 | 0x370e, 0x001e | 0x001f) => {
                let unicode = kind == 0x001f;
                let text = decode_text(bytes, unicode, codepage);
                match id {
                    0x370e => self.mime_type = text.as_deref().and_then(media_type),
                    0x3707 => self.name(if unicode { 6 } else { 5 }, text), // long filename
                    0x3704 => self.name(if unicode { 4 } else { 3 }, text), // short filename
                    _ => self.name(0, text),                                // display name
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(self) -> Attachment {
        Attachment {
            filename: self.filename.map(|(_, name)| name),
            size_bytes: self.data_size.or(self.reported_size),
            mime_type: self.mime_type,
        }
    }
}

/// Bound conversion before allocating. For unsupported legacy code pages
/// retain only ASCII. Unicode properties are always little-endian.
fn decode_text(bytes: &[u8], unicode: bool, codepage: u32) -> Option<String> {
    if bytes.len() > MAX_TEXT_BYTES {
        return None;
    }
    let mut text = if unicode {
        let (units, tail) = bytes.as_chunks::<2>();
        if !tail.is_empty() {
            return None;
        }
        char::decode_utf16(units.iter().copied().map(u16::from_le_bytes))
            .collect::<Result<String, _>>()
            .ok()?
    } else {
        match codepage {
            1252 => windows_1252(bytes),
            0 => std::str::from_utf8(bytes).map_or_else(|_| windows_1252(bytes), str::to_owned),
            65001 => std::str::from_utf8(bytes).ok()?.to_owned(),
            _ if bytes.is_ascii() => std::str::from_utf8(bytes).ok()?.to_owned(),
            _ => return None,
        }
    };
    if text.ends_with('\0') {
        text.pop();
    }
    Some(text)
}

fn windows_1252(bytes: &[u8]) -> String {
    // Only 0x80..=0x9f differ from Latin-1. Leave undefined controls
    // for the filename filter or media type validator to discard.
    const EXTENDED: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    bytes
        .iter()
        .map(|&byte| {
            byte.checked_sub(0x80)
                .and_then(|i| EXTENDED.get(usize::from(i)).copied())
                .unwrap_or(char::from(byte))
        })
        .collect()
}

fn safe_filename(text: &str) -> Option<String> {
    let leaf = text.rsplit(['/', '\\', ':']).next()?;
    let clean: String = leaf
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    '<' | '>' | '"' | '|' | '?' | '*' | '%' | '\u{061c}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
                )
        })
        .collect();
    let name = clean.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if name.is_empty() || name.len() > 255 {
        return None;
    }
    // Windows treats device names specially even when followed by an extension.
    let stem = name.split('.').next()?.trim_end().to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| matches!(n.as_bytes(), [b'0'..=b'9']) || matches!(n, "¹" | "²" | "³"))
    {
        return None;
    }
    Some(name.to_owned())
}

fn media_type(text: &str) -> Option<String> {
    // RFC 6838 restricted names only. Never copy parameters into a hint.
    fn valid(s: &str) -> bool {
        s.len() <= 127
            && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    }
    let (top, sub) = text.split_once('/')?;
    (valid(top) && valid(sub)).then(|| text.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &[u8] = &[0x78, 0x9f, 0x3e, 0x22, 0x34, 0x12];

    fn attr(out: &mut Vec<u8>, level: u8, tag: u32, data: &[u8]) {
        out.push(level);
        out.extend(tag.to_le_bytes());
        out.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        out.extend(data);
        let sum: u32 = data.iter().map(|&b| u32::from(b)).sum();
        out.extend((sum as u16).to_le_bytes());
    }

    fn start(out: &mut Vec<u8>) {
        attr(
            out,
            2,
            0x0006_9002,
            &[1, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0],
        );
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn value(out: &mut Vec<u8>, data: &[u8]) {
        out.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        out.extend(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn verifies_wire_header_key_checksum_and_all_frame_boundaries() {
        // attTnefVersion, 0x00010000
        let mut raw = HEADER.to_vec();
        raw.extend([1, 6, 0x90, 6, 0, 4, 0, 0, 0, 0, 0, 1, 0, 1, 0]);
        let summary = parse_with_key(&raw, Some(0x1234)).unwrap();
        assert_eq!(summary.legacy_key, 0x1234);
        assert_eq!(
            summary.attributes,
            [Attribute {
                level: Level::Message,
                id: 0x9006,
                attribute_type: 6,
                length: 4,
                checksum: 1
            }]
        );
        assert!(summary.attachments.is_empty());
        assert_eq!(parse_with_key(&raw, Some(1)), Err(KeyMismatch));
        for n in 0..raw.len() {
            assert_eq!(parse(&raw[..n]), Err(Truncated), "prefix {n}");
        }
        for trailer in [0, 1, 2, 255] {
            let mut bad = raw.clone();
            bad.push(trailer);
            assert!(parse(&bad).is_err());
        }
        for (offset, error) in [
            (0, BadSignature),
            (6, InvalidAttribute),
            (15, BadChecksum),
            (20, BadChecksum),
        ] {
            let mut bad = raw.clone();
            bad[offset] ^= 1;
            assert_eq!(parse(&bad), Err(error));
        }
        raw[11..15].fill(255);
        assert_eq!(parse(&raw), Err(Truncated));
    }

    #[test]
    fn separates_attachments_and_prefers_unicode_and_actual_data() {
        let mut raw = HEADER.to_vec();
        attr(&mut raw, 1, 0x0006_9007, &words(&[1252, 0]));
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, &[255; 258]);
        attr(&mut raw, 2, 0x0001_8010, b"SHORT.TXT\0");
        let mut props = words(&[4, 0x3707_001f, 1]);
        value(&mut props, &wide("../..\\inbox\\账单\r\n\u{202e}.txt"));
        props.extend(words(&[0x3704_001e, 1]));
        value(&mut props, b"short.txt\0");
        props.extend(words(&[0x370e_001e, 1]));
        value(&mut props, b"Text/Plain\0");
        props.extend(words(&[0x0e20_0003, 999]));
        attr(&mut raw, 2, 0x0006_9005, &props);

        start(&mut raw);
        attr(&mut raw, 2, 0x0001_8010, b"..\\caf\xe9\x01.pdf\0");
        let mut props = words(&[2, 0x3701_0102, 1]);
        value(&mut props, &[0, 255, 0]);
        props.extend(words(&[0x370e_001f, 1]));
        value(&mut props, &wide("text/plain\r\nX: injected"));
        attr(&mut raw, 2, 0x0006_9005, &props);

        let summary = parse(&raw).unwrap();
        assert_eq!(summary.attributes[2].checksum, 254);
        assert_eq!(summary.mapi_property_count, 6);
        assert_eq!(
            summary.attachments,
            [
                Attachment {
                    filename: Some("账单.txt".into()),
                    size_bytes: Some(258),
                    mime_type: Some("text/plain".into())
                },
                Attachment {
                    filename: Some("café.pdf".into()),
                    size_bytes: Some(3),
                    mime_type: None
                },
            ]
        );
    }

    #[test]
    fn consumes_named_multi_valued_and_recipient_properties_in_scope() {
        let mut raw = HEADER.to_vec();
        let mut message = words(&[1, 0x3707_001e, 1]);
        value(&mut message, b"not-an-attachment\0");
        attr(&mut raw, 1, 0x0006_9003, &message);
        attr(
            &mut raw,
            1,
            0x0006_9004,
            &words(&[2, 0, 1, 0x0e20_0003, 88]),
        );
        start(&mut raw);
        let mut props = words(&[4, 0x8000_000b, 0, 0, 0, 0, 1]);
        value(&mut props, &wide("ab"));
        props.extend(words(&[1, 0x3001_101f, 2]));
        value(&mut props, &wide("a"));
        value(&mut props, &wide("bb"));
        props.extend(words(&[
            0x8001_1003,
            0,
            0,
            0,
            0,
            0,
            123,
            2,
            42,
            43,
            0x0e20_0003,
            100,
        ]));
        attr(&mut raw, 2, 0x0006_9005, &props);
        let summary = parse(&raw).unwrap();
        assert_eq!(summary.mapi_property_count, 6);
        assert_eq!(
            summary.attachments,
            [Attachment {
                filename: None,
                size_bytes: Some(100),
                mime_type: None,
            }]
        );
    }

    #[test]
    fn rejects_bad_mapi_counts_lengths_padding_and_trailers() {
        let check = |data: &[u8]| {
            let mut raw = HEADER.to_vec();
            start(&mut raw);
            attr(&mut raw, 2, 0x0006_9005, data);
            parse(&raw)
        };
        let mut props = words(&[1, 0x3701_0102, 1]);
        value(&mut props, b"x");
        for n in 0..props.len() {
            assert!(check(&props[..n]).is_err(), "prefix {n}");
        }
        assert_eq!(check(&props).unwrap().attachments[0].size_bytes, Some(1));
        props.push(0);
        assert_eq!(check(&props), Err(InvalidProperty));
        assert_eq!(check(&words(&[1, 0x3707_001f, 2])), Err(InvalidProperty));
        assert_eq!(check(&words(&[1, 0x3707_ffff])), Err(InvalidProperty));
        assert!(check(&words(&[1, 0x3707_001e, 1, u32::MAX])).is_err());
        assert_eq!(check(&words(&[u32::MAX])), Err(TooManyMapiItems));
        assert_eq!(
            check(&words(&[1, 0x3001_101f, u32::MAX])),
            Err(TooManyMapiItems)
        );
    }

    #[test]
    fn enforces_limits_without_truncating_the_result() {
        assert_eq!(parse(&vec![0; MAX_BYTES + 1]), Err(TooLarge));
        let mut raw = HEADER.to_vec();
        for _ in 0..MAX_ATTRIBUTES {
            attr(&mut raw, 1, 0x0006_7777, b"");
        }
        assert_eq!(parse(&raw).unwrap().attributes.len(), MAX_ATTRIBUTES);
        attr(&mut raw, 1, 0x0006_7777, b"");
        assert_eq!(parse(&raw), Err(TooManyAttributes));

        let mut raw = HEADER.to_vec();
        for _ in 0..MAX_ATTACHMENTS {
            start(&mut raw);
        }
        assert_eq!(parse(&raw).unwrap().attachments.len(), MAX_ATTACHMENTS);
        start(&mut raw);
        assert_eq!(parse(&raw), Err(TooManyAttachments));
    }

    #[test]
    fn rejects_misframed_and_ambiguous_attachment_data() {
        for (level, tag) in [
            (1, 0x0006_800f),
            (2, 0x0006_800f),
            (2, 0x0006_9002),
            (2, 0x0001_9005),
        ] {
            let mut raw = HEADER.to_vec();
            attr(&mut raw, level, tag, b"");
            assert_eq!(parse(&raw), Err(InvalidAttribute));
        }
        let mut raw = HEADER.to_vec();
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, b"");
        assert_eq!(parse(&raw).unwrap().attachments[0].size_bytes, Some(0));
        attr(&mut raw, 2, 0x0006_800f, b"x");
        assert_eq!(parse(&raw), Err(InvalidAttribute));
    }

    #[test]
    fn distinguishes_legacy_encodings_and_bounds_mapi_work_across_frames() {
        assert_eq!(
            decode_text(b"\x80.txt\0", false, 1252).as_deref(),
            Some("€.txt")
        );
        assert_eq!(decode_text(b"\x80.txt\0", false, 65001), None);
        assert_eq!(decode_text(b"\x80.txt\0", false, 932), None);
        assert_eq!(
            decode_text(b"x.txt\0", false, 932).as_deref(),
            Some("x.txt")
        );

        let mut raw = HEADER.to_vec();
        let mut props = words(&[1, 0x1234_1003, 32_767]);
        props.extend([0; 32_767 * 4]);
        attr(&mut raw, 1, 0x0006_9003, &props);
        assert_eq!(parse(&raw).unwrap().mapi_property_count, 1);
        attr(&mut raw, 1, 0x0006_9003, &props);
        assert_eq!(parse(&raw), Err(TooManyMapiItems));
    }

    #[test]
    fn excludes_unsafe_or_oversize_hints() {
        for name in [
            "../",
            "..\\.. ",
            " ...",
            "NUL.txt",
            "cOm1 .bin",
            "\0\r\n",
            "LPT²",
        ] {
            assert_eq!(safe_filename(name), None);
        }
        assert_eq!(safe_filename("..\\../a:b.txt. ").as_deref(), Some("b.txt"));
        assert_eq!(safe_filename(&"a".repeat(256)), None);
        assert_eq!(decode_text(&[0; MAX_TEXT_BYTES + 1], false, 0), None);
        assert_eq!(decode_text(&[1], true, 0), None);
        assert_eq!(decode_text(&[0, 216], true, 0), None);
        for mime in [
            "text/",
            "*/plain",
            "text/x/y",
            "a/b\0",
            "text/html; charset=x",
            "image/\npng",
        ] {
            assert_eq!(media_type(mime), None);
        }
        assert_eq!(
            media_type("Image/SVG+xml").as_deref(),
            Some("image/svg+xml")
        );
    }
}
