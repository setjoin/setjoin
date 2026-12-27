//! Reject unsafe attachment basenames and active extensions on one MIME part.
//! Use the exact checked name without further decoding, trimming or rewriting.
//! Success says nothing about the contents of the attachment.
#![forbid(unsafe_code)]

use crate::attachment_filename_guard::{self as filename, FilenameError};
use crate::header_dup_critical_guard as headers;
use crate::header_param_inject_guard as params;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive UTF-8 limit after decoding. The shared basename guard also
    /// limits Unicode scalar count independently of the byte budget.
    pub max_filename_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_filename_bytes: filename::MAX_FILENAME_BYTES,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_filename_bytes).contains(&self.max_filename_bytes) {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::MAX
    }
}

/// Fixed categories only, including errors from MIME parsing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidHeader,
    Filename(FilenameError),
    DangerousExtension,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME attachment filename rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check one already decoded filename, including an assembled RFC 2231 value.
/// Never interpret this input as an RFC 2047 word.
pub fn inspect(name: &str, policy: Policy) -> Result<(), Error> {
    policy.validate()?;
    if name.len() > policy.max_filename_bytes {
        return Err(Error::Filename(FilenameError::TooLong));
    }
    filename::validate_attachment_filename(name).map_err(Error::Filename)?;
    check_extensions(name)
}

/// Supply all unfolded fields in wire order, before any parameter decoding
/// or first-match lookup. Require a filename and exact agreement across all
/// filename/name aliases. Reject encoded words even inside continuations.
pub fn inspect_unfolded(fields: &[(&str, &str)], policy: Policy) -> Result<(), Error> {
    policy.validate()?;
    headers::inspect_unfolded(fields, headers::Policy::MAX).map_err(|_| Error::InvalidHeader)?;
    let mut disposition = None;
    let mut content_type = None;
    for &(key, value) in fields {
        let wire = value.as_bytes();
        if key.eq_ignore_ascii_case("Content-Disposition") {
            if disposition.replace(wire).is_some() || wire.len() > filename::MAX_HEADER_BYTES {
                return Err(Error::InvalidHeader);
            }
            params::inspect_content_disposition(wire, params::Policy::MAX)
                .map_err(|_| Error::InvalidHeader)?;
        } else if key.eq_ignore_ascii_case("Content-Type") {
            if content_type.replace(wire).is_some() || wire.len() > filename::MAX_HEADER_BYTES {
                return Err(Error::InvalidHeader);
            }
            params::inspect_content_type(wire, params::Policy::MAX)
                .map_err(|_| Error::InvalidHeader)?;
        }
    }
    // Use only the original wire values. The shared extractor validates each
    // basename, including path syntax, invisibles, devices and disguises.
    let name = filename::attachment_filename(disposition, content_type).map_err(Error::Filename)?;
    if name.len() > policy.max_filename_bytes {
        return Err(Error::Filename(FilenameError::TooLong));
    }
    check_extensions(&name)
}

// The shared validator permits a lone executable suffix. Apply the stricter
// attachment policy to every component, including one hidden under a decoy.
fn check_extensions(name: &str) -> Result<(), Error> {
    let Some((_, suffixes)) = name.split_once('.') else {
        return Ok(());
    };
    // Borrow lowercase suffixes directly. Fold ASCII in a single bounded
    // scratch buffer only when needed, preserving the original spelling.
    let mut folded = String::new();
    let suffixes = if suffixes.bytes().any(|b| b.is_ascii_uppercase()) {
        folded
            .try_reserve(suffixes.len())
            .map_err(|_| Error::Allocation)?;
        folded.push_str(suffixes);
        folded.make_ascii_lowercase();
        folded.as_str()
    } else {
        suffixes
    };
    if suffixes.split('.').any(|part| dangerous(part.trim_ascii())) {
        return Err(Error::DangerousExtension);
    }
    Ok(())
}

fn dangerous(ext: &str) -> bool {
    // Executables, loadable modules and installers.
    matches!(ext, "exe" | "com" | "scr" | "pif" | "dll" | "cpl" | "sys" | "drv" | "xll")
        || matches!(ext, "msi" | "msp" | "mst" | "msix" | "msixbundle" | "appx" | "appxbundle")
        || matches!(ext, "app" | "pkg" | "apk" | "ipa" | "elf" | "bin" | "run" | "so" | "dylib")
        || matches!(ext, "wasm" | "jar" | "jnlp" | "deb" | "rpm" | "application" | "gadget")
        // Command interpreters, scripts and shell handlers.
        || matches!(ext, "bat" | "cmd" | "ps1" | "ps2" | "ps1xml" | "psm1" | "psd1")
        || matches!(ext, "vb" | "vba" | "vbs" | "vbe" | "js" | "jse" | "mjs" | "cjs")
        || matches!(ext, "ws" | "wsf" | "wsh" | "wsc" | "sct" | "hta" | "msc" | "chm")
        || matches!(ext, "sh" | "bash" | "zsh" | "csh" | "ksh" | "py" | "pyw" | "pl" | "rb" | "php")
        || matches!(ext, "reg" | "inf" | "command" | "desktop" | "lnk" | "url" | "scf")
        || matches!(ext, "website" | "search-ms" | "library-ms")
        // Mountable images and installation cabinets.
        || matches!(ext, "iso" | "img" | "dmg" | "cab" | "vhd" | "vhdx")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    const DISPOSITION: &str = "Content-Disposition";
    const TYPE: &str = "Content-Type";

    #[test]
    fn accepts_visible_names_and_benign_compound_suffixes() {
        for name in [
            "README",
            "résumé Q1.pdf",
            "归档.tar.gz",
            "تقرير.docx",
            "report.v2.PDF",
            "com10.txt",
            "auxiliary.png",
            "execute.exes",
            "js.json",
        ] {
            assert_eq!(inspect(name, Policy::default()), Ok(()));
        }
    }

    #[test]
    fn rejects_paths_streams_and_windows_trimming() {
        for name in [
            "",
            ".",
            "..",
            ".txt",
            "x..y",
            "a/b",
            "a\\b",
            "C:doc",
            "doc:stream",
            "doc.",
            "doc ",
            "doc. ",
            "doc .",
            "doc.exe ",
            "dir%2fdoc",
            "x\u{ff0e}exe",
        ] {
            assert_eq!(
                inspect(name, Policy::MAX),
                Err(Error::Filename(FilenameError::UnsafeName))
            );
        }
    }

    #[test]
    fn checks_the_first_stem_for_reserved_devices() {
        let reserved = Err(Error::Filename(FilenameError::ReservedDevice));
        for stem in ["CoN", "PrN", "aux", "NUL", "CONIN$", "conout$", "lpt²"] {
            assert_eq!(inspect(stem, Policy::MAX), reserved);
            assert_eq!(inspect(&format!("{stem} .v2.txt"), Policy::MAX), reserved);
        }
        for prefix in ["CoM", "LpT"] {
            for number in 1..=9 {
                for suffix in ["", ".pdf", ".tar.gz"] {
                    assert_eq!(
                        inspect(&format!("{prefix}{number}{suffix}"), Policy::MAX),
                        reserved
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_controls_rtl_overrides_isolates_and_blank_glyphs() {
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{2003}',
                '\u{2800}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert_eq!(
                inspect(&format!("a{ch}fdp.txt"), Policy::MAX),
                Err(Error::Filename(FilenameError::UnsafeName))
            );
        }
    }

    #[test]
    fn blocks_active_extensions_in_either_order_without_prefix_matching() {
        for ext in [
            "ExE",
            "sCr",
            "PIF",
            "bat",
            "Ps1",
            "HtA",
            "lnk",
            "Iso",
            "JS",
            "cmd",
            "vbs",
            "url",
            "msi",
            "sh",
            "search-ms",
        ] {
            assert_eq!(
                inspect(&format!("x.{ext}"), Policy::MAX),
                Err(Error::DangerousExtension)
            );
            for name in [
                format!("invoice.pdf.{ext}"),
                format!("letter.docx. {ext}"),
                format!("x.{ext} .v2.pdf"),
            ] {
                assert!(inspect(&name, Policy::MAX).is_err());
            }
        }
    }

    #[test]
    fn validates_policy_before_input_and_counts_decoded_utf8_bytes() {
        let fields = [(DISPOSITION, "attachment;\tfilename*=UTF-8''%E6%96%87.txt")];
        for max_filename_bytes in [0, Policy::MAX.max_filename_bytes + 1, usize::MAX] {
            let policy = Policy { max_filename_bytes };
            assert_eq!(inspect("", policy), Err(Error::InvalidPolicy));
            assert_eq!(inspect_unfolded(&[], policy), Err(Error::InvalidPolicy));
        }
        for (limit, result) in [
            (7, Ok(())),
            (6, Err(Error::Filename(FilenameError::TooLong))),
        ] {
            let policy = Policy {
                max_filename_bytes: limit,
            };
            assert_eq!(inspect("文.txt", policy), result);
            assert_eq!(inspect_unfolded(&fields, policy), result);
        }
        let exact = "文".repeat(85);
        assert_eq!(exact.len(), Policy::MAX.max_filename_bytes);
        assert_eq!(inspect(&exact, Policy::MAX), Ok(()));
        assert_eq!(
            inspect(&(exact + "x"), Policy::MAX),
            Err(Error::Filename(FilenameError::TooLong))
        );
    }

    #[test]
    fn caps_each_unfolded_field_before_parameter_parsing() {
        let prefix = "attachment; filename=ok.txt";
        let exact = format!(
            "{prefix}{}",
            " ".repeat(filename::MAX_HEADER_BYTES - prefix.len())
        );
        assert_eq!(
            inspect_unfolded(&[(DISPOSITION, &exact)], Policy::MAX),
            Ok(())
        );
        assert_eq!(
            inspect_unfolded(&[(DISPOSITION, &(exact + " "))], Policy::MAX),
            Err(Error::InvalidHeader)
        );
        let oversized = "x".repeat(filename::MAX_HEADER_BYTES + 1);
        assert_eq!(
            inspect_unfolded(&[(DISPOSITION, prefix), (TYPE, &oversized)], Policy::MAX),
            Err(Error::InvalidHeader)
        );
    }

    #[test]
    fn checks_the_final_assembled_name_and_requires_agreement() {
        let safe = (DISPOSITION, "attachment;\tfilename=doc.pdf");
        let alias = (TYPE, "application/pdf; name*1*=pdf; NAME*0*=UTF-8''doc%2E");
        assert_eq!(inspect_unfolded(&[safe, alias], Policy::MAX), Ok(()));
        assert_eq!(inspect_unfolded(&[alias], Policy::MAX), Ok(()));
        assert_eq!(
            inspect_unfolded(
                &[(TYPE, "application/octet-stream; name=doc.EXE")],
                Policy::MAX
            ),
            Err(Error::DangerousExtension)
        );
        for other in [
            ("content-disposition", "inline; filename=doc.pdf"),
            (TYPE, "text/plain; name=other.txt"),
            (TYPE, "text/plain; name=doc.exe"),
            (TYPE, "text/plain; name=a; name=b"),
        ] {
            assert!(inspect_unfolded(&[safe, other], Policy::MAX).is_err());
        }
        for field in [
            "attachment",
            "attachment; filename=x; filename*=UTF-8''x",
            "attachment; filename*0*=UTF-8''a%2EE; filename*1*=xE",
            "attachment; filename*0*=UTF-8''q.docx%2E; filename*1*=js",
            "attachment; filename*=utf-8''a%E2%80%AEfdp.txt",
            "attachment; filename*=utf-8''x%00.txt",
            "attachment; filename*=utf-8''x%5Cy",
            "attachment; filename*=utf-8''x%252Fy",
            "attachment; filename=\"a\tb.txt\"",
            "attachment; filename=\"doc.txt \"",
            "attachment; filename=doc.txt\r\nX: bad",
            "attachment; filename=\"=?UTF-8?Q?doc.txt?=\"",
            "attachment; filename*=UTF-8''%3D%3FUTF-8%3FQ%3Fdoc.txt%3F%3D",
            "attachment; filename*0*=UTF-8''%3D; filename*1*=%3FUTF-8%3FQ%3Fx%3F%3D",
        ] {
            assert!(inspect_unfolded(&[(DISPOSITION, field)], Policy::MAX).is_err());
        }
    }

    #[test]
    fn results_and_diagnostics_do_not_echo_names_or_headers() {
        for result in [
            inspect("private_marker.txt", Policy::MAX),
            inspect("private_marker.exe", Policy::MAX),
            inspect("private_marker.pdf.exe", Policy::MAX),
            inspect_unfolded(
                &[(DISPOSITION, "attachment; filename=private_marker%00")],
                Policy::MAX,
            ),
        ] {
            assert!(!format!("{result:?}").contains("private_marker"));
            if let Err(error) = result {
                assert!(!error.to_string().contains("private_marker"));
                assert!(std::error::Error::source(&error).is_none());
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0083_000A),
            ..ProptestConfig::default()
        })]

        #[test]
        fn no_prefix_can_make_an_active_suffix_safe(prefix in ".{0,130}", suffix in "[eE][xX][eE]|[jJ][sS]") {
            let name = format!("{prefix}.{suffix}");
            prop_assert!(inspect(&name, Policy::MAX).is_err());
        }
    }
}
