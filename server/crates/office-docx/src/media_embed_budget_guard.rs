//! Read-only budget for a complete DOCX ZIP, including unreferenced media.
//! Accepts XML and relationship parts plus flat raster and audio files under
//! word/media/. Checks signatures without decoding images or playing audio.
//! XML semantics, relationships and macro declarations need separate checks
//! such as [crate::macro_activex_guard]. No filenames or data leave this guard.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use flate2::{Crc, Decompress, FlushDecompress, Status};
use zip::CompressionMethod;

pub use crate::drawing_rel_guard::{MAX_MEDIA_BYTES, MAX_MEDIA_PART_BYTES};
use crate::package::{self, CONTENT_TYPES_PART, DOCUMENT_PART, PACKAGE_RELS_PART};
use crate::{Limits, OpenError};

pub const MAX_MEDIA_PARTS: usize = 256;
pub const MAX_COMPRESSED_PART_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INFLATION_RATIO: usize = 100;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub media_parts: usize,
    pub compressed_media_bytes: usize,
    pub media_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidPackage,
    InvalidName,
    UnsupportedPart,
    InvalidMedia,
    CountLimit,
    SizeLimit,
    InflationRatio,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DOCX media refused ({self:?})")
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Apply the default [Limits] to the whole ZIP. Enforce the ratio on every
/// entry and both media byte limits before inflating any part. Return media
/// totals only after verifying exact input and output lengths and CRCs.
pub fn inspect(bytes: &[u8]) -> Result<Report> {
    let limits = Limits::default();
    let mut archive = package::open_archive(bytes, &limits).map_err(|err| match err {
        OpenError::PackageTooLarge { .. } => Error::SizeLimit,
        OpenError::TooManyEntries { .. } => Error::CountLimit,
        _ => Error::InvalidPackage,
    })?;
    if archive.offset() != 0
        || archive.validate_header_consistency().is_err()
        || [CONTENT_TYPES_PART, PACKAGE_RELS_PART, DOCUMENT_PART]
            .iter()
            .any(|name| archive.index_for_name_raw(name.as_bytes()).is_none())
    {
        return Err(Error::InvalidPackage);
    }

    let mut names = HashSet::new();
    names
        .try_reserve(archive.len())
        .map_err(|_| Error::SizeLimit)?;
    let mut parts = Vec::new();
    parts
        .try_reserve_exact(archive.len())
        .map_err(|_| Error::SizeLimit)?;
    let mut report = Report::default();
    let mut total = 0;
    for index in 0..archive.len() {
        let file = archive
            .by_index_raw(index)
            .map_err(|_| Error::InvalidPackage)?;
        if !file.is_file() || file.encrypted() {
            return Err(Error::InvalidPackage);
        }
        let compressed = count(file.compressed_size())?;
        let size = count(file.size())?;
        total = add(total, size, limits.max_total_uncompressed_bytes)?;
        check_ratio(compressed, size)?;
        let name = file.name().map_err(|_| Error::InvalidName)?;
        if name.len() > 512 || name.as_bytes() != file.name_raw() {
            return Err(Error::InvalidName);
        }
        let lower = name.to_ascii_lowercase();
        let media = classify(&name, &lower)?;
        if media.is_some() {
            report = report.with_asset(compressed, size)?;
        }
        if !names.insert(lower) {
            return Err(Error::InvalidName);
        }

        let start = count(file.data_start().ok_or(Error::InvalidPackage)?)?;
        let end = start.checked_add(compressed).ok_or(Error::SizeLimit)?;
        parts.push(Part {
            data: bytes.get(start..end).ok_or(Error::InvalidPackage)?,
            method: file.compression(),
            size,
            crc: file.crc32(),
            media,
        });
    }
    for part in parts {
        part.verify()?;
    }
    Ok(report)
}

fn count(value: u64) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::SizeLimit)
}

fn check_ratio(compressed: usize, size: usize) -> Result<()> {
    let limit = compressed
        .checked_mul(MAX_INFLATION_RATIO)
        .ok_or(Error::SizeLimit)?;
    if size > limit {
        return Err(Error::InflationRatio);
    }
    Ok(())
}

fn add(total: usize, size: usize, limit: usize) -> Result<usize> {
    total
        .checked_add(size)
        .filter(|&n| n <= limit)
        .ok_or(Error::SizeLimit)
}

impl Report {
    fn with_asset(self, compressed: usize, size: usize) -> Result<Self> {
        if compressed == 0 || size == 0 {
            return Err(Error::InvalidMedia);
        }
        if compressed > MAX_COMPRESSED_PART_BYTES || size > MAX_MEDIA_PART_BYTES {
            return Err(Error::SizeLimit);
        }
        Ok(Self {
            media_parts: self
                .media_parts
                .checked_add(1)
                .filter(|&n| n <= MAX_MEDIA_PARTS)
                .ok_or(Error::CountLimit)?,
            compressed_media_bytes: add(self.compressed_media_bytes, compressed, MAX_MEDIA_BYTES)?,
            media_bytes: add(self.media_bytes, size, MAX_MEDIA_BYTES)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Format {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Tiff,
    Wav,
    Mp3,
}

// Use an ASCII subset of OPC names. Never normalize traversal, drive letters,
// escaped separators, alternate streams or case variants of the media root.
fn classify(name: &str, lower: &str) -> Result<Option<Format>> {
    if name == CONTENT_TYPES_PART {
        return Ok(None);
    }
    if let Some(file) = lower.strip_prefix("word/media/") {
        if !name.starts_with("word/media/") || name.len() > 256 {
            return Err(Error::InvalidName);
        }
        let (stem, ext) = file.split_once('.').ok_or(Error::InvalidName)?;
        if stem.is_empty()
            || !stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::InvalidName);
        }
        return Ok(Some(match ext {
            "png" => Format::Png,
            "jpg" | "jpeg" => Format::Jpeg,
            "gif" => Format::Gif,
            "bmp" => Format::Bmp,
            "tif" | "tiff" => Format::Tiff,
            "wav" => Format::Wav,
            "mp3" => Format::Mp3,
            _ => return Err(Error::UnsupportedPart),
        }));
    }
    if lower.split('/').any(|part| {
        part.is_empty()
            || part.ends_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    }) {
        return Err(Error::InvalidName);
    }
    if package::vba_part(lower)
        || lower.contains("activex")
        || !(lower.ends_with(".xml") || lower.ends_with(".rels"))
    {
        return Err(Error::UnsupportedPart);
    }
    Ok(None)
}

impl Format {
    fn matches(self, bytes: &[u8]) -> bool {
        match self {
            Self::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            Self::Jpeg => bytes.starts_with(b"\xff\xd8\xff"),
            Self::Gif => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
            Self::Bmp => bytes.starts_with(b"BM"),
            Self::Tiff => bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*"),
            Self::Wav => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE"),
            Self::Mp3 => {
                bytes.starts_with(b"ID3")
                    || matches!(bytes, [0xff, b, ..] if b & 0xe6 == 0xe2 && b & 0x18 != 0x08)
            }
        }
    }
}

struct Part<'a> {
    data: &'a [u8],
    method: CompressionMethod,
    size: usize,
    crc: u32,
    media: Option<Format>,
}

impl Part<'_> {
    fn verify(&self) -> Result<()> {
        let mut crc = Crc::new();
        match self.method {
            CompressionMethod::Stored if self.data.len() == self.size => {
                self.check_signature(self.data)?;
                crc.update(self.data);
            }
            CompressionMethod::Deflated => self.inflate(&mut crc)?,
            _ => return Err(Error::InvalidPackage),
        }
        if crc.sum() != self.crc {
            return Err(Error::InvalidPackage);
        }
        Ok(())
    }

    fn check_signature(&self, bytes: &[u8]) -> Result<()> {
        if self.media.is_some_and(|format| !format.matches(bytes)) {
            return Err(Error::InvalidMedia);
        }
        Ok(())
    }

    // Require the actual end of the deflate stream at the declared boundary.
    // Trailing padding would otherwise let a bomb buy a lower apparent ratio.
    fn inflate(&self, crc: &mut Crc) -> Result<()> {
        let mut decoder = Decompress::new(false);
        let mut buf = [0; 8192];
        loop {
            let (input, output) = (count(decoder.total_in())?, count(decoder.total_out())?);
            let remaining = self.data.get(input..).ok_or(Error::InvalidPackage)?;
            let allowance = self
                .size
                .checked_sub(output)
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::SizeLimit)?;
            let len = allowance.min(buf.len());
            let destination = buf.get_mut(..len).ok_or(Error::SizeLimit)?;
            let status = decoder
                .decompress(remaining, destination, FlushDecompress::None)
                .map_err(|_| Error::InvalidPackage)?;
            let consumed = count(decoder.total_in())?;
            let produced = count(decoder.total_out())?;
            if produced > self.size {
                return Err(Error::SizeLimit);
            }
            let written = produced.checked_sub(output).ok_or(Error::InvalidPackage)?;
            let chunk = buf.get(..written).ok_or(Error::InvalidPackage)?;
            if output == 0 && written != 0 {
                self.check_signature(chunk)?;
            }
            crc.update(chunk);
            if status == Status::StreamEnd {
                return if consumed == self.data.len() && produced == self.size {
                    Ok(())
                } else {
                    Err(Error::InvalidPackage)
                };
            }
            if consumed == input && written == 0 {
                return Err(Error::InvalidPackage);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{ZipArchive, ZipWriter};

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nprivate payload";
    const IMAGE: &str = "word/media/image1.png";

    fn fixture(extra: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let required: [(&str, &[u8]); 3] = [
            (CONTENT_TYPES_PART, b"<Types/>"),
            (PACKAGE_RELS_PART, b"<Relationships/>"),
            (DOCUMENT_PART, b"<document/>"),
        ];
        for (name, data) in required.into_iter().chain(extra.iter().copied()) {
            writer
                .start_file(
                    name,
                    SimpleFileOptions::default().compression_method(method),
                )
                .unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn scan(extra: &[(&str, &[u8])]) -> Result<Report> {
        inspect(&fixture(extra, CompressionMethod::Stored))
    }

    #[test]
    fn counts_all_media_once_and_excludes_xml() {
        assert_eq!(scan(&[]), Ok(Report::default()));
        let files: &[(&str, &[u8])] = &[
            ("word/header1.xml", b"<header/>"),
            ("word/media/IMG_1.PnG", PNG),
            ("word/media/a-2.jpg", b"\xff\xd8\xff"),
            ("word/media/b.JPEG", b"\xff\xd8\xff"),
            ("word/media/c.gif", b"GIF89a"),
            ("word/media/d.bmp", b"BM"),
            ("word/media/e.tif", b"II*\0"),
            ("word/media/f.tiff", b"MM\0*"),
            ("word/media/g.wav", b"RIFF\x04\0\0\0WAVE"),
            ("word/media/h.MP3", b"ID3"),
            ("word/media/i.mp3", b"\xff\xfb\x90\x64"),
        ];
        let size = files.iter().skip(1).map(|(_, data)| data.len()).sum();
        assert_eq!(
            scan(files),
            Ok(Report {
                media_parts: 10,
                compressed_media_bytes: size,
                media_bytes: size,
            })
        );
        let compressed = inspect(&fixture(files, CompressionMethod::Deflated)).unwrap();
        assert_eq!(compressed.media_parts, 10);
        assert_eq!(compressed.media_bytes, size);
        assert_ne!(compressed.compressed_media_bytes, size);
    }

    #[test]
    fn refuses_active_extensions_and_disguised_payloads() {
        for ext in [
            "exe", "dll", "cmd", "js", "HTML", "htm", "svg", "SvGz", "bin", "docm", "vba", "xml",
            "zip", "exe.png", "png.exe",
        ] {
            assert_eq!(
                scan(&[(&format!("word/media/file.{ext}"), PNG)]),
                Err(Error::UnsupportedPart)
            );
        }
        for data in [
            b"MZ".as_slice(),
            b"<html>",
            b"<svg><script/>",
            b"GIF87a",
            b"\xd0\xcf\x11\xe0",
            b"",
        ] {
            assert_eq!(scan(&[(IMAGE, data)]), Err(Error::InvalidMedia));
        }
        for name in [
            "word/vbaProject.bin",
            "word/vbaData.xml",
            "word/activeX/a.xml",
            "word/embeddings/macro.bin",
        ] {
            assert_eq!(scan(&[(name, PNG)]), Err(Error::UnsupportedPart));
        }
    }

    #[test]
    fn rejects_ambiguous_and_aliased_names() {
        for name in [
            "/word/media/x.png",
            "C:/word/media/x.png",
            r"word\media\x.png",
            "word/media/D:x.png",
            "word/media/c:/x.png",
            "word/media/../x.png",
            "word/./media/x.png",
            "word/media//x.png",
            "word/media/sub/x.png",
            "word/media/%2e%2e%2fx.png",
            "word/media/.png",
            "word/media/x.png:stream",
            "WORD/media/x.png",
            "word/Media/x.png",
            "word/media/x.png ",
            "word/media/x.png?q",
            "word/media/x.png#ref",
            "word/media/x.png/evil.xml",
            "word/../document.xml",
            "C:/path.xml",
        ] {
            assert!(scan(&[(name, PNG)]).is_err(), "{name}");
        }
        assert_eq!(
            scan(&[(IMAGE, PNG), ("word/media/IMAGE1.PNG", PNG)]),
            Err(Error::InvalidName)
        );
        let stem = "x".repeat(256 - "word/media/.png".len());
        assert!(scan(&[(&format!("word/media/{stem}.png"), PNG)]).is_ok());
        assert_eq!(
            scan(&[(&format!("word/media/{stem}x.png"), PNG)]),
            Err(Error::InvalidName)
        );
    }

    #[test]
    fn asset_limit_applies_even_without_relationships() {
        let names: Vec<_> = (0..=MAX_MEDIA_PARTS)
            .map(|i| format!("word/media/{i}.png"))
            .collect();
        let mut files: Vec<_> = names.iter().map(|n| (n.as_str(), PNG)).collect();
        assert_eq!(scan(&files), Err(Error::CountLimit));
        files.pop();
        assert_eq!(scan(&files).unwrap().media_parts, MAX_MEDIA_PARTS);
    }

    #[test]
    fn exact_byte_and_ratio_limits_and_overflow() {
        let empty = Report::default();
        let half = empty
            .with_asset(MAX_COMPRESSED_PART_BYTES, MAX_MEDIA_PART_BYTES)
            .unwrap();
        let full = half
            .with_asset(MAX_COMPRESSED_PART_BYTES, MAX_MEDIA_PART_BYTES)
            .unwrap();
        assert_eq!(full.media_bytes, MAX_MEDIA_BYTES);
        assert_eq!(full.with_asset(1, 1), Err(Error::SizeLimit));
        assert_eq!(
            empty.with_asset(MAX_COMPRESSED_PART_BYTES + 1, 1),
            Err(Error::SizeLimit)
        );
        assert_eq!(
            empty.with_asset(1, MAX_MEDIA_PART_BYTES + 1),
            Err(Error::SizeLimit)
        );
        assert_eq!(empty.with_asset(0, 1), Err(Error::InvalidMedia));
        assert_eq!(add(usize::MAX, 1, usize::MAX), Err(Error::SizeLimit));
        assert_eq!(check_ratio(3, 3 * MAX_INFLATION_RATIO), Ok(()));
        assert_eq!(
            check_ratio(3, 3 * MAX_INFLATION_RATIO + 1),
            Err(Error::InflationRatio)
        );
        assert_eq!(check_ratio(0, 1), Err(Error::InflationRatio));
        assert_eq!(check_ratio(usize::MAX, 1), Err(Error::SizeLimit));
    }

    #[test]
    fn refuses_bombs_including_non_media_before_inflation() {
        let bomb = vec![0; 128 * 1024];
        for name in [IMAGE, "word/settings.xml"] {
            let bytes = fixture(&[(name, &bomb)], CompressionMethod::Deflated);
            assert_eq!(inspect(&bytes), Err(Error::InflationRatio));
        }
    }

    #[test]
    fn checks_actual_size_crc_and_stream_boundary() {
        let mut payload = PNG.to_vec();
        payload.extend((0..=255).cycle().take(20_000));
        let bytes = fixture(&[(IMAGE, &payload)], CompressionMethod::Deflated);
        assert_eq!(inspect(&bytes).unwrap().media_bytes, payload.len());
        let mut archive = ZipArchive::new(Cursor::new(bytes.as_slice())).unwrap();
        let file = archive.by_name(IMAGE).unwrap();
        let local = file.header_start() as usize;
        let central = file.central_header_start() as usize;
        let start = file.data_start().unwrap() as usize;
        let end = start + file.compressed_size() as usize;
        let mut padded = bytes[start..end].to_vec();
        padded.push(0);
        let part = Part {
            data: &padded,
            method: CompressionMethod::Deflated,
            size: payload.len(),
            crc: file.crc32(),
            media: Some(Format::Png),
        };
        assert_eq!(part.verify(), Err(Error::InvalidPackage));
        // Forge both headers so a simple local/central comparison succeeds.
        for size in [1u32, payload.len() as u32 + 1] {
            let mut forged = bytes.clone();
            forged[local + 22..local + 26].copy_from_slice(&size.to_le_bytes());
            forged[central + 24..central + 28].copy_from_slice(&size.to_le_bytes());
            assert!(inspect(&forged).is_err());
        }
        let truncated = Part {
            data: &bytes[start..end - 1],
            ..part
        };
        assert_eq!(truncated.verify(), Err(Error::InvalidPackage));
        let mut stored = fixture(&[(IMAGE, PNG)], CompressionMethod::Stored);
        let pos = stored.windows(PNG.len()).position(|w| w == PNG).unwrap();
        stored[pos + PNG.len() - 1] ^= 1;
        assert_eq!(inspect(&stored), Err(Error::InvalidPackage));
    }

    #[test]
    fn diagnostics_are_fixed_codes() {
        let err = scan(&[("word/media/private.exe", PNG)]).unwrap_err();
        assert_eq!(format!("{err:?}"), "UnsupportedPart");
        assert_eq!(err.to_string(), "DOCX media refused (UnsupportedPart)");
        assert_eq!(inspect(b"private content"), Err(Error::InvalidPackage));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x444f_4358_4d45_4449),
            ..ProptestConfig::default()
        })]

        #[test]
        fn forbidden_characters_never_hide_in_a_stem(
            prefix in "[a-z0-9]{0,32}",
            ch in prop::sample::select(vec![
                '\0', '\t', '\r', '\n', '\u{7f}', '\u{ad}', '\u{34f}', '\u{180e}',
                '\u{200b}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}', '\u{feff}', '\u{e0061}',
            ]),
        ) {
            let name = format!("word/media/{prefix}{ch}file.png");
            prop_assert!(classify(&name, &name.to_ascii_lowercase()).is_err());
        }
    }
}
