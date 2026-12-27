//! Screen one attachment basename at a caller-supplied Unix time. Use the
//! checked name verbatim. Further decoding or normalization invalidates the
//! check. Success makes no claim about the attachment contents.
#![forbid(unsafe_code)]

use crate::mime_filename_spoof_ext_guard as extensions;

pub use extensions::{Error as ScreeningError, Policy};

/// Fixed categories only. Neither names nor message fields are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTime,
    Screening(ScreeningError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTime => f.write_str("invalid MIME inspection time"),
            Self::Screening(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

fn check_time(now: i64) -> Result<(), Error> {
    if now < 0 {
        return Err(Error::InvalidTime);
    }
    Ok(())
}

/// Check a fully decoded UTF-8 filename. The shared basename check rejects
/// bidi controls, invisible characters, paths and device names. The extension
/// guard checks every suffix and uses try_reserve for bounded case folding.
pub fn inspect(name: &str, policy: Policy, now: i64) -> Result<(), Error> {
    check_time(now)?;
    extensions::inspect(name, policy).map_err(Error::Screening)
}

/// Supply all unfolded fields of one MIME part in order, before first-match
/// lookup. Require a filename and agreement across aliases after RFC 2231
/// assembly so a split control or disguised extension cannot escape inspection.
pub fn inspect_unfolded(fields: &[(&str, &str)], policy: Policy, now: i64) -> Result<(), Error> {
    check_time(now)?;
    extensions::inspect_unfolded(fields, policy).map_err(Error::Screening)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment_filename_guard::FilenameError;
    use proptest::{prelude::*, test_runner::RngSeed};

    const DISPOSITION: &str = "Content-Disposition";
    const SAFE: (&str, &str) = (DISPOSITION, "attachment; filename=notes.pdf");

    #[test]
    fn checks_time_before_screening_without_retaining_a_clock() {
        for now in [i64::MIN, -1] {
            assert_eq!(inspect("", Policy::MAX, now), Err(Error::InvalidTime));
            assert_eq!(
                inspect_unfolded(&[], Policy::MAX, now),
                Err(Error::InvalidTime)
            );
        }
        for now in [i64::MAX, 0] {
            assert_eq!(inspect("notes.pdf", Policy::MAX, now), Ok(()));
            assert_eq!(inspect_unfolded(&[SAFE], Policy::MAX, now), Ok(()));
        }
    }

    #[test]
    fn accepts_visible_rtl_text_and_benign_compound_names() {
        for name in [
            "تقرير 2026.pdf",
            "סיכום.txt",
            "归档.tar.gz",
            "résumé.v2.PDF",
            "com10.txt",
            "auxiliary",
            "exe.notes",
        ] {
            assert_eq!(inspect(name, Policy::default(), 0), Ok(()));
        }
    }

    #[test]
    fn rejects_bidi_and_invisibles_even_without_an_active_suffix() {
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{2003}', '\u{200b}',
                '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert_eq!(
                inspect(&format!("note{ch}fdp.txt"), Policy::MAX, 0),
                Err(Error::Screening(ScreeningError::Filename(
                    FilenameError::UnsafeName
                )))
            );
        }
    }

    #[test]
    fn rejects_paths_and_case_insensitive_devices_with_or_without_suffixes() {
        for name in [
            "", ".", "..", "a..b", "../a", "a/b", "a\\b", "a:stream", "a. ",
        ] {
            assert!(inspect(name, Policy::MAX, 0).is_err());
        }
        let reserved = Err(Error::Screening(ScreeningError::Filename(
            FilenameError::ReservedDevice,
        )));
        for suffix in ["", ".pdf", " .v2.txt"] {
            for stem in ["CoN", "nuL", "Aux", "pRn"] {
                assert_eq!(
                    inspect(&format!("{stem}{suffix}"), Policy::MAX, 0),
                    reserved
                );
            }
            for prefix in ["CoM", "lpT"] {
                for digit in 1..=9 {
                    assert_eq!(
                        inspect(&format!("{prefix}{digit}{suffix}"), Policy::MAX, 0),
                        reserved
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_active_suffixes_before_and_after_decoys() {
        for ext in ["ExE", "ScR", "Bat", "pS1", "LnK", "IsO", "vHd"] {
            for name in [
                format!("note.{ext}"),
                format!("note.pdf.{ext}"),
                format!("note.{ext}.pdf"),
                format!("note. {ext} .v2.txt"),
            ] {
                assert!(inspect(&name, Policy::MAX, 0).is_err());
            }
        }
    }

    #[test]
    fn applies_inclusive_byte_limits_after_decoding() {
        let fields = [(DISPOSITION, "attachment; filename*=utf-8''%E6%96%87.txt")];
        let too_long = Err(Error::Screening(ScreeningError::Filename(
            FilenameError::TooLong,
        )));
        for (max_filename_bytes, expected) in [(7, Ok(())), (6, too_long)] {
            let policy = Policy { max_filename_bytes };
            assert_eq!(inspect("文.txt", policy, 0), expected);
            assert_eq!(inspect_unfolded(&fields, policy, 0), expected);
        }
        for max_filename_bytes in [0, usize::MAX] {
            let policy = Policy { max_filename_bytes };
            let invalid = Err(Error::Screening(ScreeningError::InvalidPolicy));
            assert_eq!(inspect("a", policy, 0), invalid);
            assert_eq!(inspect_unfolded(&fields, policy, 0), invalid);
        }
        let exact = "文".repeat(85);
        assert_eq!(inspect(&exact, Policy::MAX, 0), Ok(()));
        assert_eq!(inspect(&(exact + "x"), Policy::MAX, 0), too_long);
    }

    #[test]
    fn screens_assembled_parameters_and_requires_unambiguous_headers() {
        let alias = ("Content-Type", "application/pdf; name=notes.pdf");
        assert_eq!(inspect_unfolded(&[SAFE, alias], Policy::MAX, 0), Ok(()));
        assert!(inspect_unfolded(&[SAFE, SAFE], Policy::MAX, 0).is_err());
        for value in [
            "attachment; filename*0*=utf-8''a%E2%80; filename*1*=%AEfdp.txt",
            "attachment; filename*=utf-8''a%E2%81%A6.txt",
            "attachment; filename*0*=utf-8''a.pdf%2EE; filename*1*=xE",
            "attachment; filename*=utf-8''dir%5Cnotes.pdf",
            "attachment; filename*=utf-8''%43ON.pdf",
            "attachment; filename*=utf-8''a%0C.txt",
            "attachment; filename*=utf-8''a%FF.txt",
        ] {
            assert!(inspect_unfolded(&[(DISPOSITION, value)], Policy::MAX, 0).is_err());
        }
        let other = ("Content-Type", "text/plain; name=other.txt");
        assert!(inspect_unfolded(&[SAFE, other], Policy::MAX, 0).is_err());
    }

    #[test]
    fn diagnostics_never_echo_filename_or_sender() {
        let sender = ("From", "sender_marker@example.test");
        for value in [
            "attachment; filename=name_marker.pdf",
            "attachment; filename=name_marker.exe",
            "attachment; filename*=utf-8''name_marker%E2%80%AE.txt",
        ] {
            let result = inspect_unfolded(&[sender, (DISPOSITION, value)], Policy::MAX, 0);
            for marker in ["sender_marker", "name_marker"] {
                assert!(!format!("{result:?}").contains(marker));
                if let Err(error) = result {
                    assert!(!error.to_string().contains(marker));
                    assert!(std::error::Error::source(&error).is_none());
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0093_000B),
            ..ProptestConfig::default()
        })]

        #[test]
        fn rlo_is_rejected_at_every_position(prefix in "[a-z]{0,50}", suffix in "[a-z]{0,50}") {
            let name = format!("{prefix}\u{202e}{suffix}");
            prop_assert!(inspect(&name, Policy::MAX, 0).is_err());
        }
    }
}
