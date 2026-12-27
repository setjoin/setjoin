//! Offline screening for one authorized attachment and its extracted files.
//! Supply every container and member, including nested files, in one flat scan.
//! The trusted reader must enforce limits during decoding, validate paths and
//! report encrypted, ambiguous, unsupported or partial scans as unscannable.
//! Literal command markers anywhere in a body count, even in ordinary prose.
//! A pass clears only these indicators. It cannot authorize opening or delivery.
#![forbid(unsafe_code)]

// Match archive screening's expanded inventory ceilings.
pub const MAX_ENTRIES: usize = 256;
pub const MAX_BYTES: usize = 32 << 20;
pub const MAX_FILENAME_BYTES: usize = 255;

/// Positive, inclusive budgets shared across all decoded names and bodies.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy)]
pub enum Scan<'a> {
    Complete {
        /// Independently counted before any filtering.
        entry_count: usize,
        entries: &'a [Entry<'a>],
    },
    Unscannable,
}

/// Never log the name, body, embedded target or arguments.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    /// Strictly decoded basename, before trimming or filesystem cleanup.
    pub filename: &'a str,
    /// Verified decoded length, independent of the inspection buffer.
    pub body_bytes: usize,
    pub body: &'a [u8],
}

/// Fixed internal diagnostics only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    IncompleteScan,
    EntryLimit,
    ByteLimit,
    Capacity,
    UnsafeFilename,
    DoubleExtension,
    TypeMismatch,
    Shortcut,
    DiskImage,
    OneNote,
    Launcher,
    CommandMarker,
}

/// Refuse incomplete inventories and over-budget input before inspecting content.
pub fn inspect(scan: Scan<'_>, limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_ENTRIES).contains(&limits.max_entries)
        || !(1..=MAX_BYTES).contains(&limits.max_bytes)
    {
        return Err(Denial::InvalidLimits);
    }
    let Scan::Complete {
        entry_count,
        entries,
    } = scan
    else {
        return Err(Denial::IncompleteScan);
    };
    if entries.is_empty() || entry_count != entries.len() {
        return Err(Denial::IncompleteScan);
    }
    if entry_count > limits.max_entries {
        return Err(Denial::EntryLimit);
    }
    let mut remaining = limits.max_bytes;
    for entry in entries {
        if entry.body.is_empty() || entry.body_bytes != entry.body.len() {
            return Err(Denial::IncompleteScan);
        }
        remaining = remaining
            .checked_sub(entry.filename.len())
            .and_then(|left| left.checked_sub(entry.body_bytes))
            .ok_or(Denial::ByteLimit)?;
    }

    let mut name = String::new();
    name.try_reserve(MAX_FILENAME_BYTES)
        .map_err(|_| Denial::Capacity)?;
    for entry in entries {
        let raw = entry.filename;
        if raw.is_empty()
            || raw.len() > MAX_FILENAME_BYTES
            || raw.trim() != raw
            || raw.ends_with('.')
            || raw.chars().any(forbidden)
        {
            return Err(Denial::UnsafeFilename);
        }
        name.clear();
        name.push_str(raw);
        name.make_ascii_lowercase();
        check_entry(&name, entry.body)?;
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        // Refuse compatibility spellings of dots, separators and colons.
        || matches!(c, '\u{2024}'..='\u{2026}' | '\u{fe13}' | '\u{fe19}' | '\u{fe52}'
            | '\u{fe55}' | '\u{fe68}' | '\u{ff0e}' | '\u{ff0f}' | '\u{ff1a}' | '\u{ff3c}')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffd}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn blocked(extension: &str) -> Option<Denial> {
    match extension {
        "lnk" => Some(Denial::Shortcut),
        "iso" | "img" | "vhd" | "vhdx" => Some(Denial::DiskImage),
        "one" | "onepkg" | "onetoc" | "onetoc2" => Some(Denial::OneNote),
        "hta" | "chm" | "msc" | "wsf" => Some(Denial::Launcher),
        _ => None,
    }
}

fn check_entry(name: &str, body: &[u8]) -> Result<(), Denial> {
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let denial = blocked(extension);
    // Also catch an active extension buried under one or more benign suffixes.
    if (denial.is_some() && stem.contains('.'))
        || stem.split('.').skip(1).any(|s| blocked(s.trim()).is_some())
    {
        return Err(Denial::DoubleExtension);
    }

    let text_kind = scan_markers(body)?;
    if let Some(kind) = binary_signature(body).or(text_kind) {
        if kind != extension && !(kind == "iso" && extension == "img") {
            return Err(Denial::TypeMismatch);
        }
    }
    // A missing or damaged header never clears a dangerous suffix.
    match denial {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

fn binary_signature(body: &[u8]) -> Option<&'static str> {
    if body.starts_with(b"\x4c\0\0\0") {
        Some("lnk")
    } else if body.starts_with(b"vhdxfile") {
        Some("vhdx")
    } else if body.starts_with(b"conectix")
        || body
            .last_chunk::<512>()
            .is_some_and(|f| f.starts_with(b"conectix"))
    {
        // Fixed VHDs have only a footer. Dynamic images may duplicate it up front.
        Some("vhd")
    } else if matches!(
        body.get(0x8001..0x8006),
        Some(b"CD001" | b"BEA01" | b"NSR02" | b"NSR03")
    ) {
        // Volume descriptor identifier in logical sector 16.
        Some("iso")
    } else if body.get(512..520) == Some(b"EFI PART") || body.get(510..512) == Some(b"\x55\xaa") {
        Some("img")
    } else if body.starts_with(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3")
    {
        Some("one")
    } else if body.starts_with(b"\x43\xff\x2f\xd8\xef\xd9\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f")
    {
        Some("onetoc2")
    } else if body.starts_with(b"ITSF") {
        Some("chm")
    } else {
        None
    }
}

// Match ASCII and unaligned UTF-16LE strings in place. Ignore NUL padding
// conservatively, without copying targets or trusting a ShellLink offset.
fn marker(bytes: &[u8], token: &[u8]) -> bool {
    let mut input = bytes.iter().filter(|&&b| b != 0);
    token
        .iter()
        .all(|b| input.next().is_some_and(|c| c.eq_ignore_ascii_case(b)))
}

fn scan_markers(mut bytes: &[u8]) -> Result<Option<&'static str>, Denial> {
    let mut launcher = None;
    let mut job = false;
    let mut script = false;
    while let Some((&first, rest)) = bytes.split_first() {
        let command = match first.to_ascii_lowercase() {
            b'p' => marker(bytes, b"powershell"),
            b'c' => marker(bytes, b"cmd.exe"),
            b'm' => marker(bytes, b"mshta"),
            b'r' => marker(bytes, b"rundll32") || marker(bytes, b"regsvr32"),
            b'<' => {
                if marker(bytes, b"<hta:application") {
                    launcher = Some("hta");
                } else if marker(bytes, b"<mmc_consolefile") {
                    launcher = Some("msc");
                } else {
                    job |= marker(bytes, b"<job");
                    script |= marker(bytes, b"<script");
                }
                false
            }
            _ => false,
        };
        if command {
            return Err(Denial::CommandMarker);
        }
        bytes = rest;
    }
    Ok(if job && script { Some("wsf") } else { launcher })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_entries: MAX_ENTRIES,
        max_bytes: MAX_BYTES,
    };
    const CLEAN: Entry<'static> = Entry {
        filename: "a.txt",
        body_bytes: 2,
        body: b"ok",
    };

    fn complete<'a>(entries: &'a [Entry<'a>]) -> Scan<'a> {
        Scan::Complete {
            entry_count: entries.len(),
            entries,
        }
    }

    fn check(filename: &str, body: &[u8]) -> Result<(), Denial> {
        inspect(
            complete(&[Entry {
                filename,
                body,
                body_bytes: body.len(),
            }]),
            LIMITS,
        )
    }

    #[test]
    fn invalid_limits_fail_before_scan_validation() {
        for max_entries in [0, MAX_ENTRIES + 1, usize::MAX] {
            let limits = Limits {
                max_entries,
                ..LIMITS
            };
            assert_eq!(
                inspect(Scan::Unscannable, limits),
                Err(Denial::InvalidLimits)
            );
        }
        for max_bytes in [0, MAX_BYTES + 1, usize::MAX] {
            let limits = Limits {
                max_bytes,
                ..LIMITS
            };
            assert_eq!(
                inspect(Scan::Unscannable, limits),
                Err(Denial::InvalidLimits)
            );
        }
    }

    #[test]
    fn refuses_missing_entries_and_truncated_or_empty_bodies() {
        for scan in [
            Scan::Unscannable,
            complete(&[]),
            Scan::Complete {
                entry_count: 2,
                entries: &[CLEAN],
            },
            Scan::Complete {
                entry_count: usize::MAX,
                entries: &[CLEAN],
            },
            complete(&[
                CLEAN,
                Entry {
                    body_bytes: 3,
                    ..CLEAN
                },
            ]),
            complete(&[Entry {
                body_bytes: usize::MAX,
                ..CLEAN
            }]),
        ] {
            assert_eq!(inspect(scan, LIMITS), Err(Denial::IncompleteScan));
        }
        assert_eq!(check("file.txt", b""), Err(Denial::IncompleteScan));
    }

    #[test]
    fn budgets_are_inclusive_and_shared_by_the_entire_inventory() {
        let limits = Limits {
            max_entries: 2,
            max_bytes: 14,
        };
        let scan = complete(&[CLEAN, CLEAN]);
        assert_eq!(inspect(scan, limits), Ok(()));
        assert_eq!(
            inspect(
                scan,
                Limits {
                    max_bytes: 13,
                    ..limits
                }
            ),
            Err(Denial::ByteLimit)
        );
        assert_eq!(
            inspect(
                scan,
                Limits {
                    max_entries: 1,
                    ..limits
                }
            ),
            Err(Denial::EntryLimit)
        );
        assert_eq!(inspect(complete(&[CLEAN; MAX_ENTRIES]), LIMITS), Ok(()));
        assert_eq!(
            inspect(complete(&[CLEAN; MAX_ENTRIES + 1]), LIMITS),
            Err(Denial::EntryLimit)
        );
        let last = Entry {
            filename: "data.LNK",
            ..CLEAN
        };
        assert_eq!(
            inspect(complete(&[CLEAN, last]), LIMITS),
            Err(Denial::Shortcut)
        );
        assert_eq!(
            inspect(complete(&[last, CLEAN]), limits),
            Err(Denial::ByteLimit)
        );
    }

    #[test]
    fn denies_dangerous_suffixes_even_without_a_recognizable_header() {
        for (extensions, reason) in [
            ("LnK", Denial::Shortcut),
            ("ISO iMg VhD vHdX", Denial::DiskImage),
            ("One ONEPKG onetoc OneToc2", Denial::OneNote),
            ("hTa CHM mSc WsF", Denial::Launcher),
        ] {
            for extension in extensions.split_ascii_whitespace() {
                assert_eq!(check(&format!("file.{extension}"), b"?"), Err(reason));
            }
        }
    }

    #[test]
    fn detects_double_extensions_in_both_orders_without_banning_dotted_names() {
        for name in [
            "invoice.PDF.lNk",
            "invoice.LNK.pdf",
            "report.iso .2026.pdf",
            "notes.docx.one",
            "list.csv.wsf",
            "data..vhdx",
        ] {
            assert_eq!(check(name, b"content"), Err(Denial::DoubleExtension));
        }
        for name in [
            "report.v2.pdf",
            "archive.tar.gz",
            "readme",
            "会议 记录.txt",
            "test.lnkx",
        ] {
            assert_eq!(check(name, b"ordinary content"), Ok(()));
        }
        assert_eq!(check(&"a".repeat(MAX_FILENAME_BYTES), b"ok"), Ok(()));
        assert_eq!(
            check(&"a".repeat(MAX_FILENAME_BYTES + 1), b"ok"),
            Err(Denial::UnsafeFilename)
        );
    }

    #[test]
    fn rejects_ambiguous_windows_names_before_normalization() {
        for name in [
            "",
            " ",
            ".",
            "..",
            " file.txt",
            "file.lnk ",
            "file.lnk.",
            "a/b",
            "a\\b",
            "file.txt:stream",
            "a\u{ff0e}lnk",
            "a\u{fffd}b",
        ] {
            assert_eq!(check(name, b"ok"), Err(Denial::UnsafeFilename));
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{200d}', '\u{200f}', '\u{2028}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{3000}',
                '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert_eq!(
                check(&format!("a{c}b.pdf"), b"ok"),
                Err(Denial::UnsafeFilename)
            );
        }
    }

    #[test]
    fn compares_magic_against_the_specific_suffix() {
        for (name, signature, reason) in [
            ("a.lnk", b"\x4c\x00\x00\x00".as_slice(), Denial::Shortcut),
            ("a.vhdx", b"vhdxfile", Denial::DiskImage),
            ("a.vhd", b"conectix", Denial::DiskImage),
            (
                "a.one",
                b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3",
                Denial::OneNote,
            ),
            (
                "a.onetoc2",
                b"\x43\xff\x2f\xd8\xef\xd9\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f",
                Denial::OneNote,
            ),
            ("a.chm", b"ITSF", Denial::Launcher),
            ("a.hta", b"<HTA:APPLICATION>", Denial::Launcher),
            ("a.msc", b"<?xml?><MMC_ConsoleFile>", Denial::Launcher),
            ("a.wsf", b"<job><script/></job>", Denial::Launcher),
        ] {
            assert_eq!(check(name, signature), Err(reason));
            assert_eq!(check("report.pdf", signature), Err(Denial::TypeMismatch));
            assert_eq!(check("report", signature), Err(Denial::TypeMismatch));
        }
        assert_eq!(check("a.vhd", b"vhdxfile"), Err(Denial::TypeMismatch));
        assert_eq!(check("a.lnk", b"ITSF"), Err(Denial::TypeMismatch));
    }

    #[test]
    fn checks_disk_descriptors_boot_sectors_and_fixed_vhd_footer() {
        for (offset, signature, length) in [
            (0x8001, b"CD001".as_slice(), 0x8800),
            (0x8001, b"BEA01", 0x8800),
            (510, b"\x55\xaa", 512),
            (512, b"EFI PART", 1024),
            (1024, b"conectix", 1536),
        ] {
            let mut body = vec![0; length];
            body[offset..offset + signature.len()].copy_from_slice(signature);
            assert_eq!(check("photo.jpg", &body), Err(Denial::TypeMismatch));
        }
        assert_eq!(check("readme", b"CD001"), Ok(()));
    }

    #[test]
    fn scans_even_unaligned_wide_targets_and_arguments_at_end_of_body() {
        for command in ["PoWerShElL", "CMD.EXE", "MsHta", "RunDLL32", "regSVR32"] {
            let mut body = b"\x4c\0\0\0\xff".to_vec();
            body.extend(command.encode_utf16().flat_map(u16::to_le_bytes));
            assert_eq!(check("a.lnk", &body), Err(Denial::CommandMarker));
            let text = format!("prefix\0hidden\\{command}");
            assert_eq!(check("a.txt", text.as_bytes()), Err(Denial::CommandMarker));
        }
        assert_eq!(check("a.txt", b"cmd.ex"), Ok(()));
        assert_eq!(check("a.txt", b"power shell"), Ok(()));
    }

    #[test]
    fn diagnostics_never_contain_names_targets_or_content() {
        let result = check("confidential.lnk", b"\x4c\0\0\0private\\cmd.exe sensitive");
        assert_eq!(format!("{result:?}"), "Err(CommandMarker)");
    }
}
