//! Offline extension policy for one authorized transport evaluation. Supply
//! decoded basenames and complete, bounded server inspections of the same
//! immutable message. Never infer content, counts or encryption from names.
//! This guard neither unpacks bytes nor replaces sandbox and expansion checks.
#![forbid(unsafe_code)]

pub use crate::attachment_sandbox_gate::{
    MAX_ZIP_DEPTH as MAX_ARCHIVE_DEPTH, MAX_ZIP_ENTRIES as MAX_ARCHIVE_ENTRIES,
};

pub const MAX_ATTACHMENTS: usize = 256;
pub const MAX_NAME_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive, counting the outer archive as one. Zero forbids archives.
    pub max_archive_depth: u8,
    /// Even when allowed, every member must have been decrypted and inspected.
    pub allow_encrypted_archives: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_archive_depth: MAX_ARCHIVE_DEPTH,
            allow_encrypted_archives: false,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    /// Independently verified number of direct files, before filtering.
    pub count: usize,
    pub files: &'a [Attachment<'a>],
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub filename: &'a str,
    pub content: Content<'a>,
}

#[derive(Clone, Copy)]
pub enum Content<'a> {
    /// Inspected ordinary file, including verified macro-free documents.
    File,
    Executable,
    MacroCapable,
    /// Includes incomplete scans, unsafe paths and unknown encryption state.
    Uninspected,
    Archive {
        /// True if the container or any direct member was encrypted.
        encrypted: bool,
        members: Inventory<'a>,
    },
}

/// First refusal in message and archive order. Never carry input into diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidInventory,
    TooManyFiles,
    InvalidFilename,
    DoubleExtension,
    Executable,
    MacroCapable,
    UnsupportedExtension,
    Uninspected,
    ArchiveMismatch,
    ArchiveDepth,
    EncryptedArchive,
}

/// Check all attachments together so sibling archives share one member budget.
pub fn evaluate(policy: Policy, attachments: Inventory<'_>) -> Result<(), Error> {
    if policy.max_archive_depth > MAX_ARCHIVE_DEPTH {
        return Err(Error::InvalidPolicy);
    }
    if attachments.count > MAX_ATTACHMENTS {
        return Err(Error::TooManyFiles);
    }
    let mut remaining = MAX_ARCHIVE_ENTRIES;
    inspect(policy, attachments, 0, &mut remaining)
}

fn inspect(
    policy: Policy,
    inventory: Inventory<'_>,
    depth: u8,
    remaining: &mut usize,
) -> Result<(), Error> {
    if inventory.count != inventory.files.len() || (depth != 0 && inventory.count == 0) {
        return Err(Error::InvalidInventory);
    }
    if depth != 0 {
        *remaining = remaining
            .checked_sub(inventory.count)
            .ok_or(Error::TooManyFiles)?;
    }
    for file in inventory.files {
        let extension = check_filename(file.filename)?;
        match (extension, file.content) {
            (_, Content::Executable) => return Err(Error::Executable),
            (_, Content::MacroCapable) => return Err(Error::MacroCapable),
            (_, Content::Uninspected) => return Err(Error::Uninspected),
            (Extension::File, Content::File) => {}
            (Extension::Archive, Content::Archive { encrypted, members }) => {
                let next = depth
                    .checked_add(1)
                    .filter(|&level| level <= policy.max_archive_depth)
                    .ok_or(Error::ArchiveDepth)?;
                if encrypted && !policy.allow_encrypted_archives {
                    return Err(Error::EncryptedArchive);
                }
                inspect(policy, members, next, remaining)?;
            }
            _ => return Err(Error::ArchiveMismatch),
        }
    }
    Ok(())
}

enum Extension {
    File,
    Archive,
}

fn is_tar_compression(ext: &str) -> bool {
    ["gz", "bz2", "xz", "zst"]
        .iter()
        .any(|suffix| ext.eq_ignore_ascii_case(suffix))
}

// Only explicitly supported suffixes pass. These lists distinguish common
// active types from other unsupported extensions for content-free diagnostics.
fn classify(ext: &str) -> Result<Extension, Error> {
    const EXECUTABLE: &[&str] = &[
        "exe", "com", "dll", "scr", "pif", "cpl", "msi", "msp", "mst", "msix", "appx", "sys",
        "drv", "ocx", "jar", "jnlp", "class", "xll", "app", "dmg", "pkg", "apk", "elf", "so",
        "wasm",
    ];
    const SCRIPTS: &[&str] = &[
        "bat", "cmd", "ps1", "ps1xml", "ps2", "ps2xml", "psc1", "psc2", "psm1", "psd1", "vb",
        "vbs", "vba", "vbe", "js", "jse", "mjs", "cjs", "ws", "wsf", "wsh", "wsc", "sh", "bash",
        "csh", "ksh", "zsh", "fish", "py", "pyw", "pl", "rb", "php", "html", "htm", "svg", "xhtml",
    ];
    const SHELL: &[&str] = &[
        "inf", "reg", "sct", "scf", "shb", "shs", "url", "website", "chm", "hlp", "diagcab", "hta",
        "lnk", "msc", "gadget", "command", "desktop",
    ];
    const HANDLERS: &[&str] = &[
        "application",
        "library-ms",
        "search-ms",
        "searchconnector-ms",
        "settingcontent-ms",
    ];
    const MACRO_CAPABLE: &[&str] = &[
        "docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "xlm", "pptm", "potm", "ppam", "ppsm",
        "sldm", "vsdm", "vssm", "vstm", "doc", "dot", "xls", "xlt", "xla", "ppt", "pot", "pps",
        "ppa", "mdb", "mde", "accdb", "accde", "accdr", "accdt", "xlw",
    ];
    const ARCHIVES: &[&str] = &["zip", "7z", "rar", "tar", "tgz", "cab"];
    const FILES: &[&str] = &[
        "pdf", "txt", "csv", "png", "jpg", "jpeg", "gif", "webp", "docx", "xlsx", "pptx",
    ];
    let matches = |suffix: &&str| ext.eq_ignore_ascii_case(suffix);
    if FILES.iter().any(matches) {
        Ok(Extension::File)
    } else if ARCHIVES.iter().any(matches) || is_tar_compression(ext) {
        Ok(Extension::Archive)
    } else if [EXECUTABLE, SCRIPTS, SHELL, HANDLERS]
        .into_iter()
        .flatten()
        .any(matches)
    {
        Err(Error::Executable)
    } else if MACRO_CAPABLE.iter().any(matches) {
        Err(Error::MacroCapable)
    } else {
        Err(Error::UnsupportedExtension)
    }
}

fn check_filename(name: &str) -> Result<Extension, Error> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(forbidden) {
        return Err(Error::InvalidFilename);
    }
    let (stem, ext) = name.rsplit_once('.').ok_or(Error::InvalidFilename)?;
    if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(Error::InvalidFilename);
    }
    // Treat only a terminal .tar.<compression> as one archive suffix.
    let stem = match stem.rsplit_once('.') {
        Some((base, tar)) if tar.eq_ignore_ascii_case("tar") && is_tar_compression(ext) => base,
        _ => stem,
    };
    // Permit numeric versions (report.v2.1), but never assume an unknown
    // intermediate suffix is harmless just because the last one is allowed.
    for (index, part) in stem.split('.').enumerate() {
        if part.is_empty() || part.trim() != part {
            return Err(Error::InvalidFilename);
        }
        if index != 0 {
            let digits = part.strip_prefix(['v', 'V']).unwrap_or(part);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::DoubleExtension);
            }
        }
    }
    classify(ext)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
                | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}'
                | '\u{2024}' | '\u{3002}' | '\u{fe52}' | '\u{ff0e}' | '\u{ff61}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory<'a>(files: &'a [Attachment<'a>]) -> Inventory<'a> {
        Inventory {
            count: files.len(),
            files,
        }
    }

    fn file(filename: &str) -> Attachment<'_> {
        Attachment {
            filename,
            content: Content::File,
        }
    }

    fn archive<'a>(files: &'a [Attachment<'a>], encrypted: bool) -> Attachment<'a> {
        Attachment {
            filename: "files.ZiP",
            content: Content::Archive {
                encrypted,
                members: inventory(files),
            },
        }
    }

    fn check(files: &[Attachment<'_>]) -> Result<(), Error> {
        evaluate(Policy::default(), inventory(files))
    }

    #[test]
    fn accepts_inspected_documents_and_bounds_names_in_bytes() {
        let exact = format!("{}a.pdf", "é".repeat(125));
        assert_eq!(exact.len(), MAX_NAME_BYTES);
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(
            check(&[
                file("résumé.v2.PDF"),
                file("report.V2.1.txt"),
                file("会议记录.docx"),
                file("quarter 1.XLSX"),
                file("slides.pptx"),
                file("image.JPG"),
                file(&exact),
            ]),
            Ok(())
        );
        assert_eq!(
            check(&[file(&format!("a{exact}"))]),
            Err(Error::InvalidFilename)
        );
        assert_eq!(
            check(&[file("notes.unknown")]),
            Err(Error::UnsupportedExtension)
        );
    }

    #[test]
    fn refuses_executables_shell_handlers_and_macros_case_insensitively() {
        for ext in [
            "ExE",
            "Com",
            "DLL",
            "scr",
            "msi",
            "bat",
            "cmd",
            "PS1",
            "js",
            "vbs",
            "wsf",
            "sh",
            "jar",
            "ChM",
            "diagCAB",
            "Library-MS",
            "SEARCH-ms",
            "Xll",
            "HTA",
            "lnK",
        ] {
            assert_eq!(
                check(&[file(&format!("item.{ext}"))]),
                Err(Error::Executable)
            );
        }
        for ext in [
            "dOcM", "DOTM", "xlsm", "xltm", "xlam", "XlsB", "pptm", "potm", "ppam", "ppsm", "sldm",
            "vsdm", "doc", "xls", "ppt",
        ] {
            assert_eq!(
                check(&[file(&format!("item.{ext}"))]),
                Err(Error::MacroCapable)
            );
        }
    }

    #[test]
    fn compressed_tar_requires_a_terminal_pair_and_inspected_members() {
        let members = [file("notes.txt")];
        for filename in [
            "a.tar.gz",
            "a.tar.bz2",
            "a.tar.xz",
            "a.tar.zst",
            "a.v2.TaR.GZ",
        ] {
            let tar = Attachment {
                filename,
                ..archive(&members, false)
            };
            assert_eq!(check(&[tar]), Ok(()));
            assert_eq!(check(&[file(filename)]), Err(Error::ArchiveMismatch));
        }
        let blocked = [file("payload.exe")];
        let tar = Attachment {
            filename: "a.tar.gz",
            ..archive(&blocked, false)
        };
        assert_eq!(check(&[tar]), Err(Error::Executable));
    }

    #[test]
    fn checks_every_suffix_in_both_directions() {
        for name in [
            "invoice.pdf.exe",
            "a.tar.gz.exe",
            "a.pdf.tar.gz",
            "a.tar.tar.gz",
            "a.tar.v2.gz",
            "a.tar.zip",
            "a.zip.gz",
            "invoice.unknown.pdf",
            "letter.eXe.pdf",
            "x.docx.v2.scr",
            "x.Ps1.v1.txt",
            "invoice.XLSM.csv",
            "x.library-ms.pdf",
            "x.7z.png",
            "x.jpg.pdf",
        ] {
            assert_eq!(check(&[file(name)]), Err(Error::DoubleExtension));
        }
    }

    #[test]
    fn rejects_ambiguous_basenames_without_trimming_or_stripping() {
        for name in [
            "",
            ".txt",
            "untitled",
            "a..txt",
            "x.pdf.",
            "x.pdf ",
            "x.exe. ",
            " x.txt",
            "x.exe .txt",
            "x. exe.txt",
            "x.pdf\u{a0}",
            "../x.txt",
            "dir\\x.txt",
            "x:stream.txt",
            "x.pdf:foo",
            "x.\u{ff45}xe",
            "x\u{ff0e}exe.txt",
        ] {
            assert_eq!(check(&[file(name)]), Err(Error::InvalidFilename));
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
        ] {
            assert_eq!(
                check(&[file(&format!("a{c}b.pdf"))]),
                Err(Error::InvalidFilename)
            );
        }
    }

    #[test]
    fn trusted_content_can_veto_an_innocent_suffix() {
        for (content, error) in [
            (Content::MacroCapable, Error::MacroCapable),
            (Content::Executable, Error::Executable),
            (Content::Uninspected, Error::Uninspected),
            (archive(&[], false).content, Error::ArchiveMismatch),
        ] {
            assert_eq!(
                check(&[Attachment {
                    filename: "memo.docx",
                    content
                }]),
                Err(error)
            );
        }
        for name in ["x.zip", "x.7Z", "x.RAR", "x.tar", "x.gz"] {
            assert_eq!(check(&[file(name)]), Err(Error::ArchiveMismatch));
        }
    }

    #[test]
    fn policy_is_validated_before_empty_input_and_depth_is_inclusive() {
        let policy = |max_archive_depth| Policy {
            max_archive_depth,
            ..Policy::default()
        };
        assert_eq!(
            evaluate(policy(u8::MAX), inventory(&[])),
            Err(Error::InvalidPolicy)
        );
        let leaf = [file("note.txt")];
        let one = [archive(&leaf, false)];
        let two = [archive(&one, false)];
        let three = [archive(&two, false)];
        assert_eq!(evaluate(policy(0), inventory(&leaf)), Ok(()));
        assert_eq!(
            evaluate(policy(0), inventory(&one)),
            Err(Error::ArchiveDepth)
        );
        assert_eq!(evaluate(policy(1), inventory(&one)), Ok(()));
        assert_eq!(
            evaluate(policy(1), inventory(&two)),
            Err(Error::ArchiveDepth)
        );
        assert_eq!(check(&three), Ok(()));
        assert_eq!(check(&[archive(&three, false)]), Err(Error::ArchiveDepth));
    }

    #[test]
    fn encrypted_exception_still_requires_full_inspection() {
        let allow = Policy {
            allow_encrypted_archives: true,
            ..Policy::default()
        };
        let leaf = [file("note.txt")];
        let encrypted = [archive(&leaf, true)];
        let outer = [archive(&encrypted, false)];
        assert_eq!(check(&encrypted), Err(Error::EncryptedArchive));
        assert_eq!(check(&outer), Err(Error::EncryptedArchive));
        assert_eq!(evaluate(allow, inventory(&outer)), Ok(()));
        assert_eq!(
            evaluate(allow, inventory(&[archive(&[], true)])),
            Err(Error::InvalidInventory)
        );
        let bad = [file("note.txt"), file("sheet.xlsm")];
        let nested = [archive(&bad, true)];
        assert_eq!(
            evaluate(allow, inventory(&[archive(&nested, false)])),
            Err(Error::MacroCapable)
        );
    }

    #[test]
    fn incomplete_counts_and_excess_work_fail_across_branches() {
        let missing = Inventory {
            count: 1,
            files: &[],
        };
        assert_eq!(
            evaluate(Policy::default(), missing),
            Err(Error::InvalidInventory)
        );
        let partial = Attachment {
            filename: "notes.rar",
            content: Content::Archive {
                encrypted: false,
                members: missing,
            },
        };
        assert_eq!(check(&[partial]), Err(Error::InvalidInventory));
        let note = file("note.txt");
        assert_eq!(check(&[note; MAX_ATTACHMENTS]), Ok(()));
        assert_eq!(
            check(&[note; MAX_ATTACHMENTS + 1]),
            Err(Error::TooManyFiles)
        );
        let full = [note; MAX_ARCHIVE_ENTRIES];
        let zip = archive(&full, false);
        assert_eq!(check(&[zip]), Ok(()));
        assert_eq!(
            check(&[zip, archive(&[note], false)]),
            Err(Error::TooManyFiles)
        );
        assert_eq!(check(&[archive(&[zip], false)]), Err(Error::TooManyFiles));
    }

    #[test]
    fn nested_refusals_do_not_disclose_any_names() {
        let entries = [file("private-customer.pdf.exe")];
        let outer = Attachment {
            filename: "private-case.7z",
            ..archive(&entries, false)
        };
        let result = check(&[outer]);
        assert_eq!(result, Err(Error::DoubleExtension));
        assert_eq!(format!("{result:?}"), "Err(DoubleExtension)");
    }
}
