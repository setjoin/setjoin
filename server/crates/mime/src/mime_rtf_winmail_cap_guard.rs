//! Preflight a complete, transfer-decoded application/ms-tnef (winmail.dat).
//! Check MS-OXTNEF frames, embedded messages and MS-OXRTFCP token lengths.
//! Inspection returns counters only. Opt-in extraction borrows ordinary files
//! from the input. Attachments and RTF still require content scanning before use.
#![forbid(unsafe_code)]

use crate::attachment_filename_guard::{validate_attachment_filename, MAX_FILENAME_BYTES};
use std::collections::HashSet;

const SIGNATURE: u32 = 0x223e_9f78;
const BINARY: u16 = 0x0102;
const OBJECT: u16 = 0x000d;
const STRING8: u16 = 0x001e;
const UNICODE: u16 = 0x001f;
const RTF_COMPRESSED: u16 = 0x1009;
const ATTACH_DATA: u16 = 0x3701;

/// Positive, inclusive limits. All siblings and descendants share one budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    /// The outer TNEF stream is level one.
    pub max_depth: usize,
    /// TNEF attributes, MAPI properties, recipient rows and multivalue entries.
    pub max_attributes: usize,
    /// Leaf value bytes, including uncompressed RTF, excluding container framing.
    pub max_expanded_bytes: usize,
    /// Per RTF stream, relative to its payload without the 16-byte header.
    pub max_expansion_ratio: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: 32 << 20,
        max_depth: 16,
        max_attributes: 4096,
        max_expanded_bytes: 64 << 20,
        max_expansion_ratio: 100,
    };

    fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        for (value, ceiling) in [
            (self.max_wire_bytes, max.max_wire_bytes),
            (self.max_depth, max.max_depth),
            (self.max_attributes, max.max_attributes),
            (self.max_expanded_bytes, max.max_expanded_bytes),
            (self.max_expansion_ratio, max.max_expansion_ratio),
        ] {
            if !(1..=ceiling).contains(&value) {
                return Err(Error::InvalidPolicy);
            }
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_expanded_bytes: 32 << 20,
            max_expansion_ratio: 8,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub depth: usize,
    pub attributes: usize,
    pub expanded_bytes: usize,
}

/// A top-level file with its original, unpadded bytes. The sender's media type
/// is only a hint. Keep filenames and payloads out of diagnostics.
pub struct ByValueAttachment<'a> {
    pub filename: Option<String>,
    pub mime_type: Option<String>,
    pub data: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    WireLimit,
    DepthLimit,
    AttributeLimit,
    ExpandedLimit,
    RatioLimit,
    BadSignature,
    Truncated,
    BadChecksum,
    InvalidAttribute,
    DuplicateAttribute,
    InvalidProperty,
    InvalidRtf,
    UnsafeFilename,
    Overflow,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TNEF preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check the supplied bytes regardless of the sender's filename or media type.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    preflight(raw, policy, None)
}

/// Return ordinary by-value files in wire order only after complete preflight.
/// Embedded messages, nested TNEF, encoded files, OLE and metadata-only entries
/// are excluded. Retain the original stream for those cases.
pub fn extract_attachments(
    raw: &[u8],
    policy: Policy,
) -> Result<Vec<ByValueAttachment<'_>>, Error> {
    let mut files = Vec::new();
    preflight(raw, policy, Some(&mut files))?;
    Ok(files)
}

fn preflight<'a>(
    raw: &'a [u8],
    policy: Policy,
    files: Option<&mut Vec<ByValueAttachment<'a>>>,
) -> Result<Report, Error> {
    policy.validate()?;
    if raw.len() > policy.max_wire_bytes {
        return Err(Error::WireLimit);
    }
    let mut guard = Guard {
        policy,
        report: Report::default(),
    };
    guard.stream(raw, 1, files)?;
    Ok(guard.report)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (value, rest) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Truncated)
    }

    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn dword(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn length(&mut self) -> Result<usize, Error> {
        usize::try_from(self.dword()?).map_err(|_| Error::Overflow)
    }

    fn padded(&mut self) -> Result<&'a [u8], Error> {
        let len = self.length()?;
        let aligned = len.checked_next_multiple_of(4).ok_or(Error::Overflow)?;
        self.take(aligned)?.get(..len).ok_or(Error::Truncated)
    }
}

fn unique(seen: &mut HashSet<u16>, id: u16) -> Result<(), Error> {
    seen.try_reserve(1).map_err(|_| Error::Allocation)?;
    if !seen.insert(id) {
        return Err(Error::DuplicateAttribute);
    }
    Ok(())
}

#[derive(Default)]
enum AttachmentData<'a> {
    #[default]
    Missing,
    Nested,
    Bytes(&'a [u8]),
}

#[derive(Default)]
struct Attachment<'a> {
    seen: HashSet<u16>,
    expects_tnef: bool,
    plain_file: bool,
    filename: Option<(u8, String)>,
    mime_type: Option<String>,
    data: AttachmentData<'a>,
}

impl<'a> Attachment<'a> {
    fn finish(self, files: Option<&mut Vec<ByValueAttachment<'a>>>) -> Result<(), Error> {
        let data = match self.data {
            AttachmentData::Nested => return Ok(()),
            _ if self.expects_tnef => return Err(Error::BadSignature),
            AttachmentData::Bytes(data) if self.plain_file => data,
            _ => return Ok(()),
        };
        if let Some(files) = files {
            files.try_reserve(1).map_err(|_| Error::Allocation)?;
            files.push(ByValueAttachment {
                filename: self.filename.map(|(_, name)| name),
                mime_type: self.mime_type,
                data,
            });
        }
        Ok(())
    }

    fn filename(&mut self, id: u16, name: String) -> Result<(), Error> {
        validate_attachment_filename(&name).map_err(|_| Error::UnsafeFilename)?;
        if name.split('.').skip(1).any(active_extension) {
            return Err(Error::UnsafeFilename);
        }
        self.expects_tnef |= name.eq_ignore_ascii_case("winmail.dat");
        // Match SMTP summary precedence, but validate even unused aliases.
        let rank = match id {
            0x3707 => 4, // Long filename
            0x3704 => 3, // Short filename
            0x8010 => 2, // Legacy title
            0x9001 => 1, // Legacy transport name
            0x3001 => 0, // Display name
            _ => return Ok(()),
        };
        if self.filename.as_ref().is_none_or(|(old, _)| rank > *old) {
            self.filename = Some((rank, name));
        }
        Ok(())
    }
}

struct Guard {
    policy: Policy,
    report: Report,
}

impl Guard {
    fn charge_attributes(&mut self, count: usize) -> Result<(), Error> {
        self.report.attributes = self
            .report
            .attributes
            .checked_add(count)
            .filter(|&n| n <= self.policy.max_attributes)
            .ok_or(Error::AttributeLimit)?;
        Ok(())
    }

    fn charge_bytes(&mut self, count: usize) -> Result<(), Error> {
        self.report.expanded_bytes = self
            .report
            .expanded_bytes
            .checked_add(count)
            .filter(|&n| n <= self.policy.max_expanded_bytes)
            .ok_or(Error::ExpandedLimit)?;
        Ok(())
    }

    fn stream<'a>(
        &mut self,
        raw: &'a [u8],
        depth: usize,
        mut files: Option<&mut Vec<ByValueAttachment<'a>>>,
    ) -> Result<(), Error> {
        if depth > self.policy.max_depth {
            return Err(Error::DepthLimit);
        }
        let mut input = Reader(raw);
        if input.dword()? != SIGNATURE {
            return Err(Error::BadSignature);
        }
        input.word()?; // Sender-selected legacy key.
        if input.0.is_empty() {
            return Err(Error::Truncated);
        }
        self.report.depth = self.report.depth.max(depth);
        let mut message = HashSet::new();
        let mut current = None;
        let mut codepage = 0;
        while !input.0.is_empty() {
            self.charge_attributes(1)?;
            let [level] = input.array()?;
            let id = input.word()?;
            let kind = input.word()?;
            let len = input.length()?;
            let data = input.take(len)?;
            let checksum = input.word()?;
            // MS-OXTNEF defines addition modulo 2^16 over the value only.
            if data
                .iter()
                .fold(0u16, |sum, &b| sum.wrapping_add(u16::from(b)))
                != checksum
            {
                return Err(Error::BadChecksum);
            }
            if level == 2 && id == 0x9002 && kind == 6 && len == 14 {
                // attAttachRendData begins a new attachment scope.
                let attachment = Attachment {
                    // File type 1 with no encoding flags (e.g. MacBinary).
                    plain_file: matches!(data, [1, 0, .., 0, 0, 0, 0]),
                    ..Attachment::default()
                };
                if let Some(previous) = current.replace(attachment) {
                    previous.finish(files.as_deref_mut())?;
                }
                self.charge_bytes(len)?;
                continue;
            }
            match level {
                1 if current.is_none() => unique(&mut message, id)?,
                2 => unique(
                    &mut current.as_mut().ok_or(Error::InvalidAttribute)?.seen,
                    id,
                )?,
                _ => return Err(Error::InvalidAttribute),
            }
            match (level, id, kind) {
                (1, 0x9006, 8) if len == 4 && data == 0x0001_0000u32.to_le_bytes() => {
                    self.charge_bytes(len)?
                }
                (1, 0x9007, 6) if len == 8 => {
                    codepage = Reader(data).dword()?;
                    self.charge_bytes(len)?;
                }
                (1, 0x9003 | 0x9004, 6) | (2, 0x9005, 6) => {
                    self.mapi(data, id == 0x9004, current.as_mut(), depth, codepage)?;
                }
                (2, 0x800f, 6) => {
                    self.attachment_data(
                        current.as_mut().ok_or(Error::InvalidAttribute)?,
                        data,
                        depth,
                    )?;
                }
                (2, 0x8010, 1) | (2, 0x9001, 6) => {
                    self.charge_bytes(len)?;
                    let name = text(data, STRING8, codepage)?;
                    current
                        .as_mut()
                        .ok_or(Error::InvalidAttribute)?
                        .filename(id, name)?;
                }
                // Never skip a known attribute disguised by another type or level.
                (_, 0x800f | 0x8010 | 0x9001..=0x9007, _) => return Err(Error::InvalidAttribute),
                (_, _, 0..=8) => self.charge_bytes(len)?,
                _ => return Err(Error::InvalidAttribute),
            }
        }
        if let Some(last) = current {
            last.finish(files)?;
        }
        Ok(())
    }

    fn attachment_data<'a>(
        &mut self,
        attachment: &mut Attachment<'a>,
        data: &'a [u8],
        depth: usize,
    ) -> Result<(), Error> {
        // Legacy attAttachData and PR_ATTACH_DATA share a single slot.
        if !matches!(attachment.data, AttachmentData::Missing) {
            return Err(Error::DuplicateAttribute);
        }
        attachment.data = if data.starts_with(&SIGNATURE.to_le_bytes()) {
            self.stream(data, depth.checked_add(1).ok_or(Error::Overflow)?, None)?;
            AttachmentData::Nested
        } else {
            self.charge_bytes(data.len())?;
            AttachmentData::Bytes(data)
        };
        Ok(())
    }

    fn mapi<'a>(
        &mut self,
        data: &'a [u8],
        recipients: bool,
        mut attachment: Option<&mut Attachment<'a>>,
        depth: usize,
        codepage: u32,
    ) -> Result<(), Error> {
        let mut input = Reader(data);
        let rows = if recipients {
            let count = input.length()?;
            self.charge_attributes(count)?;
            count
        } else {
            1
        };
        for _ in 0..rows {
            let properties = input.length()?;
            self.charge_attributes(properties)?;
            let mut seen = HashSet::new();
            for _ in 0..properties {
                let kind = input.word()?;
                let id = input.word()?;
                if kind == OBJECT && id != ATTACH_DATA {
                    return Err(Error::InvalidProperty);
                }
                if id >= 0x8000 {
                    input.take(16)?; // Named property set GUID.
                    match input.dword()? {
                        0 => {
                            input.dword()?;
                        }
                        1 => self.charge_bytes(input.padded()?.len())?,
                        _ => return Err(Error::InvalidProperty),
                    }
                } else {
                    // A change of type (including String8 vs Unicode) cannot
                    // create a second identity for the same property.
                    unique(&mut seen, id)?;
                }
                let value = self.property_value(&mut input, kind)?;
                match id {
                    RTF_COMPRESSED if kind == BINARY && !recipients && attachment.is_none() => {
                        self.rtf(value)?;
                    }
                    ATTACH_DATA if matches!(kind, BINARY | OBJECT) => {
                        let target = attachment.as_deref_mut().ok_or(Error::InvalidProperty)?;
                        let data = if kind == OBJECT {
                            // Only an embedded IMessage is supported, never arbitrary OLE.
                            const IID_MESSAGE: &[u8] =
                                &[7, 3, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
                            target.expects_tnef = true;
                            value
                                .strip_prefix(IID_MESSAGE)
                                .ok_or(Error::InvalidProperty)?
                        } else {
                            value
                        };
                        self.attachment_data(target, data, depth)?;
                    }
                    RTF_COMPRESSED | ATTACH_DATA => return Err(Error::InvalidProperty),
                    _ => {
                        self.charge_bytes(value.len())?;
                        if let Some(target) = attachment.as_deref_mut() {
                            target.property(id, kind, value, codepage)?;
                        } else if (0x3700..=0x3714).contains(&id) {
                            return Err(Error::InvalidProperty);
                        }
                    }
                }
            }
        }
        if !input.0.is_empty() {
            return Err(Error::InvalidProperty);
        }
        Ok(())
    }

    fn property_value<'a>(&mut self, input: &mut Reader<'a>, kind: u16) -> Result<&'a [u8], Error> {
        let multi = kind & 0x1000 != 0;
        let width = match kind & !0x1000 {
            1 => Some(0),
            2..=4 | 10 | 11 => Some(4),
            5..=7 | 0x14 | 0x40 => Some(8),
            0x48 => Some(16),
            OBJECT if !multi => None,
            STRING8 | UNICODE | BINARY => None,
            _ => return Err(Error::InvalidProperty),
        };
        let count = if multi {
            let n = input.length()?;
            self.charge_attributes(n)?;
            n
        } else {
            1
        };
        if let Some(width) = width {
            return input.take(count.checked_mul(width).ok_or(Error::Overflow)?);
        }
        if !multi {
            if input.length()? != 1 {
                return Err(Error::InvalidProperty);
            }
            return input.padded();
        }
        // Critical properties require scalar types. Consume and charge all
        // other variable-width entries without collecting their values.
        for _ in 0..count {
            self.charge_bytes(input.padded()?.len())?;
        }
        Ok(&[])
    }

    fn rtf(&mut self, value: &[u8]) -> Result<(), Error> {
        let mut input = Reader(value);
        let size = input.length()?;
        if size != input.0.len() {
            return Err(Error::InvalidRtf);
        }
        let expanded = input.length()?;
        let compression = input.array::<4>()?;
        let crc = input.dword()?;
        let payload = input.0;
        if payload.is_empty() || expanded == 0 {
            return Err(Error::InvalidRtf);
        }
        let limit = payload
            .len()
            .checked_mul(self.policy.max_expansion_ratio)
            .ok_or(Error::Overflow)?;
        if expanded > limit {
            return Err(Error::RatioLimit);
        }
        self.charge_bytes(expanded)?;
        match &compression {
            b"MELA" if crc == 0 && expanded == payload.len() => Ok(()),
            b"LZFu" if crc == rtf_crc(payload) => check_tokens(input, expanded),
            _ => Err(Error::InvalidRtf),
        }
    }
}

// MS-OXRTFCP uses the reflected CRC-32 polynomial with zero initial
// accumulator and no final XOR.
fn rtf_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    crc
}

// A reference produces 2..=17 octets regardless of dictionary contents.
// Track the write position and initialized prefix without materializing RTF.
fn check_tokens(mut input: Reader<'_>, expanded: usize) -> Result<(), Error> {
    const PRELOAD: usize = 207;
    let mut produced = 0usize;
    loop {
        let [flags] = input.array()?;
        for bit in 0..8 {
            let count = if flags & (1 << bit) == 0 {
                input.take(1)?;
                1
            } else {
                let token = usize::from(u16::from_be_bytes(input.array()?));
                let offset = token >> 4;
                let position = PRELOAD.checked_add(produced).ok_or(Error::Overflow)?;
                if offset == position % 4096 {
                    return if produced == expanded && input.0.is_empty() {
                        Ok(())
                    } else {
                        Err(Error::InvalidRtf)
                    };
                }
                if offset > position {
                    return Err(Error::InvalidRtf);
                }
                (token & 15) + 2
            };
            produced = produced
                .checked_add(count)
                .filter(|&n| n <= expanded)
                .ok_or(Error::InvalidRtf)?;
        }
    }
}

impl Attachment<'_> {
    fn property(&mut self, id: u16, kind: u16, data: &[u8], codepage: u32) -> Result<(), Error> {
        match id {
            // Display, extension, short, long, path and transport aliases.
            0x3001 | 0x3703 | 0x3704 | 0x3707 | 0x3708 | 0x370c | 0x370d => {
                let name = text(data, kind, codepage)?;
                if id == 0x3703 {
                    let ext = name.strip_prefix('.').unwrap_or(&name);
                    if ext.is_empty()
                        || !ext.bytes().all(|b| b.is_ascii_alphanumeric())
                        || active_extension(ext)
                    {
                        return Err(Error::UnsafeFilename);
                    }
                } else {
                    self.filename(id, name)?;
                }
            }
            // PR_ATTACH_ENCODING may also signal an encoded payload.
            0x3702 if kind != BINARY || !data.is_empty() => self.plain_file = false,
            0x3705 => match (kind, Reader(data).dword()?) {
                (3, 1) => {} // By value.
                (3, 5) => self.expects_tnef = true,
                _ => return Err(Error::InvalidProperty),
            },
            0x370e => {
                let mut mime = text(data, kind, codepage)?;
                let (top, subtype) = mime.split_once('/').ok_or(Error::InvalidProperty)?;
                if [top, subtype].iter().any(|s| {
                    s.is_empty()
                        || !s
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
                }) {
                    return Err(Error::InvalidProperty);
                }
                self.expects_tnef |= mime.eq_ignore_ascii_case("application/ms-tnef")
                    || mime.eq_ignore_ascii_case("application/x-ms-tnef");
                // Only expose RFC 6838 restricted names as media type hints.
                if [top, subtype].iter().all(|s| {
                    s.len() <= 127 && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                }) {
                    mime.make_ascii_lowercase();
                    self.mime_type = Some(mime);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

// These are already MAPI strings. Never apply MIME parameter or encoded-word decoding.
fn text(bytes: &[u8], kind: u16, codepage: u32) -> Result<String, Error> {
    if bytes.len() > 2 * (MAX_FILENAME_BYTES + 1) {
        return Err(Error::UnsafeFilename);
    }
    let mut result = String::new();
    // Leave room for a full Windows-1252 scalar at the UTF-8 byte boundary.
    result
        .try_reserve(MAX_FILENAME_BYTES + 3)
        .map_err(|_| Error::Allocation)?;
    match kind {
        STRING8 => {
            let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
            if bytes.len() > MAX_FILENAME_BYTES {
                return Err(Error::UnsafeFilename);
            }
            if codepage == 1252 {
                let mut decoder = encoding_rs::WINDOWS_1252.new_decoder_without_bom_handling();
                let (status, read) =
                    decoder.decode_to_string_without_replacement(bytes, &mut result, true);
                if status != encoding_rs::DecoderResult::InputEmpty
                    || read != bytes.len()
                    || result.len() > MAX_FILENAME_BYTES
                {
                    return Err(Error::UnsafeFilename);
                }
            } else if matches!(codepage, 0 | 65001) || bytes.is_ascii() {
                result.push_str(std::str::from_utf8(bytes).map_err(|_| Error::UnsafeFilename)?);
            } else {
                return Err(Error::UnsafeFilename);
            }
        }
        UNICODE => {
            let (units, tail) = bytes.as_chunks::<2>();
            if !tail.is_empty() {
                return Err(Error::UnsafeFilename);
            }
            let units = units.strip_suffix(&[[0, 0]]).unwrap_or(units);
            for scalar in char::decode_utf16(units.iter().copied().map(u16::from_le_bytes)) {
                let c = scalar.map_err(|_| Error::UnsafeFilename)?;
                if result
                    .len()
                    .checked_add(c.len_utf8())
                    .is_none_or(|n| n > MAX_FILENAME_BYTES)
                {
                    return Err(Error::UnsafeFilename);
                }
                result.push(c);
            }
        }
        _ => return Err(Error::InvalidProperty),
    }
    Ok(result)
}

// The shared basename guard filters disguised executables. Here even a
// single executable or script extension is disallowed, including PR_ATTACH_EXTENSION.
fn active_extension(part: &str) -> bool {
    const BLOCKED: &str = concat!(
        "exe dll com scr pif cpl msi msp mst bat cmd ps1 psm1 psd1 vbs vbe js jse mjs wsf wsh ",
        "hta lnk url reg inf jar jnlp sh bash zsh csh ksh py pl rb php app dmg pkg apk ipa elf ",
        "bin run so wasm html htm xhtml mht mhtml chm svg docm dotm xlsm xlam xll pptm ppsm ",
        "potm cjs sct scf ws wsc ps1xml ps2 pyw vb vba deb rpm dylib sys drv iso img cab vhd ",
        "vhdx msix appx desktop command application gadget msc msixbundle appxbundle ",
        "adp ade bas htc ins isp jsh msh msh1 msh2 psc1 psc2 pyc pyo php3 php4 php5 phtml ",
        "shb shs vbscript vxd xlsb xsl xslt fish tcl lua coffee ts ps2xml vsmacros action workflow",
    );
    let part = part.trim();
    BLOCKED
        .split_ascii_whitespace()
        .any(|ext| part.eq_ignore_ascii_case(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    const HEADER: &[u8] = &[0x78, 0x9f, 0x3e, 0x22, 0x34, 0x12];
    const VERSION: &[u8] = &[
        0x78, 0x9f, 0x3e, 0x22, 0x34, 0x12, 1, 6, 0x90, 8, 0, 4, 0, 0, 0, 0, 0, 1, 0, 1, 0,
    ];

    fn attr(raw: &mut Vec<u8>, level: u8, tag: u32, data: &[u8]) {
        raw.push(level);
        raw.extend(tag.to_le_bytes());
        raw.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        raw.extend(data);
        let sum: u32 = data.iter().map(|&b| u32::from(b)).sum();
        raw.extend((sum as u16).to_le_bytes());
    }

    fn start(raw: &mut Vec<u8>) {
        attr(
            raw,
            2,
            0x0006_9002,
            &[1, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0],
        );
    }

    fn nested(data: &[u8]) -> Vec<u8> {
        let mut raw = HEADER.to_vec();
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, data);
        raw
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn wide(name: &str) -> Vec<u8> {
        name.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn props(values: &[(u32, &[u8])]) -> Vec<u8> {
        let mut bytes = words(&[values.len() as u32]);
        for &(tag, value) in values {
            bytes.extend(words(&[tag, 1, value.len() as u32]));
            bytes.extend(value);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
        }
        bytes
    }

    fn attachment(values: &[(u32, &[u8])]) -> Vec<u8> {
        let mut raw = HEADER.to_vec();
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_9005, &props(values));
        raw
    }

    fn rtf(kind: &[u8; 4], expanded: u32, crc: u32, payload: &[u8]) -> Vec<u8> {
        let mut value = words(&[
            12 + payload.len() as u32,
            expanded,
            u32::from_le_bytes(*kind),
            crc,
        ]);
        value.extend(payload);
        let mut raw = HEADER.to_vec();
        attr(&mut raw, 1, 0x0006_9003, &props(&[(0x1009_0102, &value)]));
        raw
    }

    fn check(raw: &[u8]) -> Result<Report, Error> {
        inspect(raw, Policy::default())
    }

    #[test]
    fn validates_policy_before_reading_input_without_clamping() {
        let max = Policy::MAX;
        assert!(inspect(VERSION, max).is_ok());
        for n in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_depth: n,
                    ..max
                },
                Policy {
                    max_attributes: n,
                    ..max
                },
                Policy {
                    max_wire_bytes: n,
                    ..max
                },
                Policy {
                    max_expanded_bytes: n,
                    ..max
                },
                Policy {
                    max_expansion_ratio: n,
                    ..max
                },
            ] {
                assert_eq!(inspect(&[], policy), Err(Error::InvalidPolicy));
            }
        }
    }

    #[test]
    fn requires_complete_signature_key_frames_and_checksums() {
        for n in 0..VERSION.len() {
            assert_eq!(check(&VERSION[..n]), Err(Error::Truncated));
        }
        for (offset, error) in [
            (0, Error::BadSignature),
            (6, Error::InvalidAttribute),
            (9, Error::InvalidAttribute),
            (11, Error::Truncated),
            (17, Error::BadChecksum),
            (20, Error::BadChecksum),
        ] {
            let mut raw = VERSION.to_vec();
            raw[offset] ^= 0xff;
            assert_eq!(check(&raw), Err(error));
        }
        assert!(check(&[VERSION, &[1]].concat()).is_err());
        assert_eq!(check(&nested(HEADER)), Err(Error::Truncated));
        assert_eq!(check(&nested(&[255; 258])).unwrap().expanded_bytes, 272);
    }

    #[test]
    fn applies_exact_inclusive_limits_across_siblings_and_descendants() {
        let mut raw = nested(&nested(VERSION));
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, VERSION);
        let exact = Policy {
            max_depth: 3,
            max_attributes: 8,
            max_wire_bytes: raw.len(),
            max_expanded_bytes: 50,
            max_expansion_ratio: 1,
        };
        assert_eq!(
            inspect(&raw, exact),
            Ok(Report {
                depth: 3,
                attributes: 8,
                expanded_bytes: 50
            })
        );
        for (policy, error) in [
            (
                Policy {
                    max_depth: 2,
                    ..exact
                },
                Error::DepthLimit,
            ),
            (
                Policy {
                    max_attributes: 7,
                    ..exact
                },
                Error::AttributeLimit,
            ),
            (
                Policy {
                    max_wire_bytes: raw.len() - 1,
                    ..exact
                },
                Error::WireLimit,
            ),
            (
                Policy {
                    max_expanded_bytes: 49,
                    ..exact
                },
                Error::ExpandedLimit,
            ),
        ] {
            assert_eq!(inspect(&raw, policy), Err(error));
        }
        let mut deep = VERSION.to_vec();
        for _ in 1..Policy::MAX.max_depth {
            deep = nested(&deep);
        }
        assert_eq!(
            inspect(&deep, Policy::MAX).unwrap().depth,
            Policy::MAX.max_depth
        );
        assert_eq!(inspect(&nested(&deep), Policy::MAX), Err(Error::DepthLimit));
    }

    #[test]
    fn validates_embedded_messages_even_when_names_are_missing_or_late() {
        let mut object = vec![7, 3, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
        object.extend(VERSION);
        for (kind, value) in [(0x3701_000d, object.as_slice()), (0x3701_0102, VERSION)] {
            let raw = attachment(&[(kind, value), (0x3707_001f, &wide("WINMAIL.DAT"))]);
            assert_eq!(check(&raw).unwrap().depth, 2);
            assert!(extract_attachments(&raw, Policy::default())
                .unwrap()
                .is_empty());
            assert_eq!(
                inspect(
                    &raw,
                    Policy {
                        max_depth: 1,
                        ..Policy::MAX
                    }
                ),
                Err(Error::DepthLimit)
            );
        }
        assert_eq!(
            check(&attachment(&[(0x1234_000d, &object)])),
            Err(Error::InvalidProperty)
        );
        object[0] = 0;
        assert_eq!(
            check(&attachment(&[(0x3701_000d, &object)])),
            Err(Error::InvalidProperty)
        );
        let mut raw = nested(b"bad!");
        attr(&mut raw, 2, 0x0001_8010, b"WinMail.Dat\0");
        start(&mut raw);
        assert_eq!(check(&raw), Err(Error::BadSignature));
        let raw = attachment(&[
            (0x370e_001e, b"Application/MS-TNEF\0"),
            (0x3701_0102, b"bad!"),
        ]);
        assert_eq!(check(&raw), Err(Error::BadSignature));
    }

    #[test]
    fn checks_every_alias_including_legacy_names_extensions_and_utf16() {
        let safe = wide("résumé.pdf");
        assert!(check(&attachment(&[(0x3707_001f, &safe)])).is_ok());
        for name in [
            "a.ExE",
            "a.ps1",
            "a.Js.pdf",
            "a.sh ",
            "foo.cmd\0.txt",
            "ab\u{202e}fdp.txt",
            "a\u{c}b",
            "a\u{80}",
            "a\u{a0}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "../a.txt",
            "a.pYw",
            "x.lnk",
        ] {
            for tag in [0x0001_8010, 0x0006_9001] {
                let mut raw = nested(b"abc");
                attr(&mut raw, 2, tag, name.as_bytes());
                assert_eq!(check(&raw), Err(Error::UnsafeFilename));
            }
            for id in [0x3001u32, 0x3704, 0x3708, 0x370c, 0x370d] {
                let raw = attachment(&[(0x3707_001f, &safe), ((id << 16) | 0x1f, &wide(name))]);
                assert_eq!(check(&raw), Err(Error::UnsafeFilename));
            }
        }
        for value in [&[1][..], &[0, 0xd8], &[0; 514]] {
            assert_eq!(
                check(&attachment(&[(0x3707_001f, value)])),
                Err(Error::UnsafeFilename)
            );
        }
        assert_eq!(
            check(&attachment(&[(0x3703_001e, b".VbS\0")])),
            Err(Error::UnsafeFilename)
        );
    }

    #[test]
    fn extracts_legacy_and_mapi_files_in_order_after_checking_all_aliases() {
        let mut raw = VERSION.to_vec();
        attr(&mut raw, 1, 0x0006_9007, &words(&[1252, 0]));
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, b"%PDF-\0");
        attr(&mut raw, 2, 0x0001_8010, b"caf\xe9.pdf\0");
        attr(&mut raw, 2, 0x0006_9005, &words(&[1, 0x3705_0003, 1]));
        start(&mut raw);
        let properties = props(&[
            (0x3701_0102, &[0, 255, 0]),
            (0x3707_001e, b"price-\x80.txt\0"),
            (0x370e_001f, &wide("Text/Plain")),
        ]);
        attr(&mut raw, 2, 0x0006_9005, &properties);
        attr(&mut raw, 2, 0x0001_8010, b"SHORT.TXT\0");

        assert!(check(&raw).is_ok());
        let files = extract_attachments(&raw, Policy::default()).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].filename.as_deref(), Some("café.pdf"));
        assert_eq!(files[0].data, b"%PDF-\0");
        assert_eq!(files[1].filename.as_deref(), Some("price-€.txt"));
        assert_eq!(files[1].mime_type.as_deref(), Some("text/plain"));
        assert_eq!(files[1].data, &[0, 255, 0]);

        attr(&mut raw, 2, 0x0006_9001, b"caf\xe9.exe\0");
        assert!(matches!(
            extract_attachments(&raw, Policy::default()),
            Err(Error::UnsafeFilename)
        ));
        *raw.last_mut().unwrap() ^= 1;
        assert!(matches!(
            extract_attachments(&raw, Policy::default()),
            Err(Error::BadChecksum)
        ));
    }

    #[test]
    fn string8_checks_decoded_bytes_and_never_guesses_a_legacy_codepage() {
        let mut name = vec![0x80; MAX_FILENAME_BYTES / 3];
        assert_eq!(
            text(&name, STRING8, 1252).unwrap().len(),
            MAX_FILENAME_BYTES
        );
        name.push(b'x');
        assert_eq!(text(&name, STRING8, 1252), Err(Error::UnsafeFilename));
        for codepage in [0, 65001, 932] {
            assert_eq!(
                text(b"caf\xe9.pdf\0", STRING8, codepage),
                Err(Error::UnsafeFilename)
            );
        }
        for name in [
            b"bad\x81.txt\0".as_slice(),
            b"..\\caf\xe9.pdf\0",
            b"x\0y.pdf\0",
        ] {
            let mut raw = VERSION.to_vec();
            attr(&mut raw, 1, 0x0006_9007, &words(&[1252, 0]));
            start(&mut raw);
            attr(&mut raw, 2, 0x0001_8010, name);
            assert_eq!(check(&raw), Err(Error::UnsafeFilename));
        }
    }

    #[test]
    fn extraction_excludes_containers_and_encoded_files_but_charges_their_bytes() {
        let mut raw = nested(&nested(b"inner"));
        start(&mut raw);
        attr(&mut raw, 2, 0x0001_8010, b"metadata-only.txt\0");
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, b"encoded");
        attr(&mut raw, 2, 0x0006_9005, &props(&[(0x3702_0102, b"oid")]));
        let mut ole = [0; 14];
        ole[0] = 2;
        attr(&mut raw, 2, 0x0006_9002, &ole);
        attr(&mut raw, 2, 0x0006_800f, b"object");
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, b"");
        let files = extract_attachments(&raw, Policy::default()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].data.is_empty());
        let policy = Policy {
            max_expanded_bytes: check(&raw).unwrap().expanded_bytes - 1,
            ..Policy::default()
        };
        assert!(matches!(
            extract_attachments(&raw, policy),
            Err(Error::ExpandedLimit)
        ));
    }

    #[test]
    fn rejects_duplicate_critical_ids_within_the_correct_scope() {
        let mut raw = HEADER.to_vec();
        for _ in 0..2 {
            attr(&mut raw, 1, 0x0006_9003, &words(&[0]));
        }
        assert_eq!(check(&raw), Err(Error::DuplicateAttribute));
        let mut raw = HEADER.to_vec();
        let mut body = words(&[16, 4, u32::from_le_bytes(*b"MELA"), 0]);
        body.extend(b"body");
        attr(
            &mut raw,
            1,
            0x0006_9003,
            &props(&[(0x1009_0102, &body), (0x1009_0102, &body)]),
        );
        assert_eq!(check(&raw), Err(Error::DuplicateAttribute));
        let raw = attachment(&[(0x3707_001e, b"a.txt"), (0x3707_001f, &wide("b.txt"))]);
        assert_eq!(check(&raw), Err(Error::DuplicateAttribute));
        let mut raw = nested(b"one");
        attr(&mut raw, 2, 0x0006_9005, &props(&[(0x3701_0102, b"two")]));
        assert_eq!(check(&raw), Err(Error::DuplicateAttribute));
        let mut raw = HEADER.to_vec();
        for _ in 0..2 {
            start(&mut raw);
            attr(&mut raw, 2, 0x0006_9005, &props(&[(0x3707_001e, b"a.txt")]));
        }
        assert!(check(&raw).is_ok());
    }

    #[test]
    fn bounds_mapi_counts_and_rejects_ambiguous_or_truncated_properties() {
        for fields in [
            vec![u32::MAX],
            vec![1, 0x1000_1001, u32::MAX],
            vec![1, 0x1000_1102, u32::MAX],
        ] {
            let mut raw = HEADER.to_vec();
            attr(&mut raw, 1, 0x0006_9003, &words(&fields));
            assert_eq!(check(&raw), Err(Error::AttributeLimit));
        }
        let mut raw = HEADER.to_vec();
        attr(
            &mut raw,
            1,
            0x0006_9004,
            &words(&[2, 1, 0x3001_0003, 0, 1, 0x3001_0003, 1]),
        );
        assert_eq!(check(&raw).unwrap().attributes, 5);
        for data in [
            words(&[0, 1]),
            words(&[1, 0x3707_001e, 2]),
            words(&[1, 0x3707_001e, 1, u32::MAX]),
            words(&[1, 0x3707_101e, 0]),
            words(&[1, 0x3701_0003, 42]),
            words(&[1, 0x8001_0002, 0]),
            words(&[1, 0x3707_001e, 1, 1, 0])[..17].to_vec(),
        ] {
            let mut raw = HEADER.to_vec();
            start(&mut raw);
            attr(&mut raw, 2, 0x0006_9005, &data);
            assert!(check(&raw).is_err());
        }
    }

    #[test]
    fn charges_named_and_multivalued_properties_without_losing_alignment() {
        let mut raw = HEADER.to_vec();
        start(&mut raw);
        // Named binary array with numeric name and two padded values,
        // followed by a fixed-width array and a by-value attachment.
        let mut data = words(&[
            3,
            0x8000_1102,
            0,
            0,
            0,
            0,
            0,
            42,
            2,
            1,
            65,
            2,
            66,
            0x1234_1003,
            2,
            1,
            2,
            0x3705_0003,
            1,
        ]);
        attr(&mut raw, 2, 0x0006_9005, &data);
        assert_eq!(
            check(&raw),
            Ok(Report {
                depth: 1,
                attributes: 9,
                expanded_bytes: 29
            })
        );
        assert_eq!(
            inspect(
                &raw,
                Policy {
                    max_attributes: 8,
                    ..Policy::MAX
                }
            ),
            Err(Error::AttributeLimit)
        );
        data[0] = 4;
        data.extend(&props(&[(0x3707_001f, &wide("run.cmd"))])[4..]);
        let mut raw = HEADER.to_vec();
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_9005, &data);
        assert_eq!(check(&raw), Err(Error::UnsafeFilename));
    }

    #[test]
    fn rtf_ratio_uses_only_the_compressed_payload_and_the_output_budget_is_shared() {
        // Copy 15 bytes from offset zero then terminate at dictionary position 222.
        let raw = rtf(b"LZFu", 15, 0x5adc_75b6, &[3, 0, 13, 0x0d, 0xe0]);
        let exact = Policy {
            max_expansion_ratio: 3,
            max_expanded_bytes: 15,
            ..Policy::MAX
        };
        assert_eq!(
            inspect(&raw, exact),
            Ok(Report {
                depth: 1,
                attributes: 2,
                expanded_bytes: 15
            })
        );
        let low = Policy {
            max_expansion_ratio: 2,
            ..Policy::MAX
        };
        assert_eq!(inspect(&raw, low), Err(Error::RatioLimit));
        let mut padded = nested(&raw);
        start(&mut padded);
        attr(&mut padded, 2, 0x0006_800f, &[0; 1024]);
        assert_eq!(inspect(&padded, low), Err(Error::RatioLimit));
        assert_eq!(
            inspect(
                &nested(&raw),
                Policy {
                    max_expanded_bytes: 28,
                    ..exact
                }
            ),
            Err(Error::ExpandedLimit)
        );
        assert_eq!(
            check(&rtf(b"MELA", 4, 0, b"body")).unwrap().expanded_bytes,
            4
        );
        let literals = [2, b'x', 0x0d, 0];
        assert!(check(&rtf(b"LZFu", 1, rtf_crc(&literals), &literals)).is_ok());
    }

    #[test]
    fn lzfu_end_marker_tracks_dictionary_wrap_across_flag_groups() {
        let mut tokens = vec![0; 512 * 9]; // 4096 literals and 512 flag bytes.
        tokens.extend([1, 0x0c, 0xf0]);
        let raw = rtf(b"LZFu", 4096, rtf_crc(&tokens), &tokens);
        assert_eq!(check(&raw).unwrap().expanded_bytes, 4096);
        let mut bad = HEADER.to_vec();
        let value = words(&[13, 4, u32::from_le_bytes(*b"MELA"), 0, 0]);
        attr(&mut bad, 1, 0x0006_9003, &props(&[(0x1009_0102, &value)]));
        assert_eq!(check(&bad), Err(Error::InvalidRtf));
    }

    #[test]
    fn refuses_forged_rtf_lengths_bad_crc_and_invalid_backreferences() {
        for raw in [
            rtf(b"MELA", 1, 0, b"two"),
            rtf(b"MELA", 1, 1, b"x"),
            rtf(b"XXXX", 1, 0, b"x"),
            rtf(b"LZFu", 1, 0, b""),
            rtf(b"LZFu", 15, 0, &[3, 0, 13, 0x0d, 0xe0]),
            rtf(b"LZFu", u32::MAX, 0, b"x"),
        ] {
            assert!(check(&raw).is_err());
        }
        for tokens in [
            &[3, 0, 13, 0x0d, 0xe0][..], // more output than declared
            &[1, 0x0c, 0xf0],            // premature end
            &[2, b'x', 0x0d, 0, 1],      // trailing bytes
            &[1, 0xff, 0xf0],            // uninitialized dictionary
            &[0, b'x'],
            &[1, 0],
        ] {
            assert!(check(&rtf(b"LZFu", 1, rtf_crc(tokens), tokens)).is_err());
        }
    }

    #[test]
    fn diagnostics_and_results_do_not_echo_input() {
        let mut raw = rtf(b"MELA", 12, 0, b"private-body");
        start(&mut raw);
        attr(&mut raw, 2, 0x0006_800f, b"private-attachment");
        attr(&mut raw, 2, 0x0001_8010, b"private-name.txt");
        let report = check(&raw).unwrap();
        attr(&mut raw, 2, 0x0006_9001, b"private-script.js");
        let error = check(&raw).unwrap_err();
        assert!(!format!("{report:?} {error:?} {error}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x223e_9f78_1009_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_octets_at_each_framing_layer(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = check(&bytes);
            let _ = check(&[HEADER, &bytes].concat());
            let _ = check(&nested(&bytes));
            let mut raw = HEADER.to_vec();
            attr(&mut raw, 1, 0x0006_9003, &bytes);
            let _ = check(&raw);
            let _ = check(&rtf(b"LZFu", bytes.len() as u32, rtf_crc(&bytes), &bytes));
            let _ = check(&attachment(&[(0x3707_001f, &bytes)]));
        }
    }

    #[test]
    fn tnef_version_requires_atp_dword_0x00010000() {
        let mut wrong_kind = VERSION.to_vec();
        wrong_kind[9] = 6;
        assert_eq!(check(&wrong_kind), Err(Error::InvalidAttribute));
        let mut wrong_ver = VERSION.to_vec();
        wrong_ver[16] = 2;
        wrong_ver[19] = 3;
        assert_eq!(check(&wrong_ver), Err(Error::InvalidAttribute));
        assert!(check(VERSION).is_ok());
    }
}
