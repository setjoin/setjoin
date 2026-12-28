//! P01 byte preflight. This does not resolve objects or decompress streams.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdfAdmissionLimits {
    pub max_bytes: usize,
    pub header_window: usize,
    pub trailer_window: usize,
}

impl Default for PdfAdmissionLimits {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            header_window: 1024,
            trailer_window: 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfReadOnlyReason {
    Encrypted,
    JavaScript,
    LaunchAction,
    OpenAction,
    XfaForm,
    EmbeddedFiles,
    RichMedia,
    CompressedObjectStream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfRejectionReason {
    Empty,
    Oversized,
    MissingHeader,
    UnsupportedVersion,
    MissingEof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PdfAdmissionOutcome {
    SafeEditable,
    ReadOnly(Vec<PdfReadOnlyReason>),
    Rejected(PdfRejectionReason),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PdfRiskFlags {
    pub encrypted: bool,
    pub javascript: bool,
    pub launch_action: bool,
    pub open_action: bool,
    pub xfa_form: bool,
    pub embedded_files: bool,
    pub rich_media: bool,
    pub compressed_object_stream: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdfAdmissionReport {
    pub outcome: PdfAdmissionOutcome,
    /// Rejected packages skip the name scan.
    pub flags: PdfRiskFlags,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 12 | b'\r' | b' ')
}

fn check_envelope(bytes: &[u8], limits: PdfAdmissionLimits) -> Result<(), PdfRejectionReason> {
    use PdfRejectionReason::*;

    if bytes.is_empty() {
        return Err(Empty);
    }
    if bytes.len() > limits.max_bytes {
        return Err(Oversized);
    }
    let header = &bytes[..bytes.len().min(limits.header_window)];
    let start = header
        .windows(5)
        .position(|w| w == b"%PDF-")
        .ok_or(MissingHeader)?;
    let version = &bytes[start + 5..];
    if !matches!(
        version,
        [b'1', b'.', b'0'..=b'7', ..] | [b'2', b'.', b'0', ..]
    ) || version.get(3).is_some_and(|&b| !whitespace(b))
    {
        return Err(UnsupportedVersion);
    }
    let trailer = bytes
        .len()
        .saturating_sub(limits.trailer_window)
        .max(start + 8);
    // Include one byte of context so a window starting mid-line cannot
    // turn a suffix into a standalone marker. The header precedes the window.
    let has_eof = bytes[trailer - 1..]
        .split(|&b| matches!(b, b'\r' | b'\n'))
        .skip(1)
        .any(|line| line == b"%%EOF");
    if !has_eof {
        return Err(MissingEof);
    }
    Ok(())
}

impl PdfRiskFlags {
    fn scan(bytes: &[u8]) -> Self {
        let mut flags = Self::default();
        // '/' is itself a delimiter, including in compact dictionaries like /S/JS.
        for tail in bytes.split(|&b| b == b'/').skip(1) {
            let end = tail
                .iter()
                .position(|&b| whitespace(b) || b"()<>[]{}%".contains(&b));
            let name = &tail[..end.unwrap_or(tail.len())];
            let mut decoded = [0; b"FileAttachment".len()];
            match decode_name(name, &mut decoded) {
                Some(b"Encrypt") => flags.encrypted = true,
                Some(b"JavaScript" | b"JS") => flags.javascript = true,
                Some(b"Launch") => flags.launch_action = true,
                Some(b"OpenAction") => flags.open_action = true,
                Some(b"XFA") => flags.xfa_form = true,
                Some(b"EmbeddedFiles" | b"EmbeddedFile" | b"EF" | b"FileAttachment" | b"AF") => {
                    flags.embedded_files = true
                }
                Some(b"RichMedia") => flags.rich_media = true,
                // The byte scan cannot inspect names inside compressed objects.
                Some(b"ObjStm") => flags.compressed_object_stream = true,
                _ => {}
            }
        }
        flags
    }

    fn reasons(self) -> Vec<PdfReadOnlyReason> {
        use PdfReadOnlyReason::*;
        [
            (self.encrypted, Encrypted),
            (self.javascript, JavaScript),
            (self.launch_action, LaunchAction),
            (self.open_action, OpenAction),
            (self.xfa_form, XfaForm),
            (self.embedded_files, EmbeddedFiles),
            (self.rich_media, RichMedia),
            (self.compressed_object_stream, CompressedObjectStream),
        ]
        .into_iter()
        .filter_map(|(found, reason)| found.then_some(reason))
        .collect()
    }
}

// PDF names may escape individual bytes as #xx. Bound scratch space by the
// longest recognized name and reject overflow instead of truncating.
fn decode_name<'a>(name: &[u8], buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut bytes = name.iter().copied();
    let mut len = 0;
    while let Some(byte) = bytes.next() {
        let decoded = if byte == b'#' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            byte
        };
        // PDF forbids #00, but C-string readers may interpret the prefix.
        if decoded == 0 {
            break;
        }
        *buf.get_mut(len)? = decoded;
        len += 1;
    }
    buf.get(..len)
}

#[must_use]
pub fn inspect_pdf_package(bytes: &[u8], limits: PdfAdmissionLimits) -> PdfAdmissionReport {
    use PdfAdmissionOutcome::*;
    if let Err(reason) = check_envelope(bytes, limits) {
        return PdfAdmissionReport {
            outcome: Rejected(reason),
            flags: PdfRiskFlags::default(),
        };
    }
    let flags = PdfRiskFlags::scan(bytes);
    let reasons = flags.reasons();
    let outcome = if reasons.is_empty() {
        SafeEditable
    } else {
        ReadOnly(reasons)
    };
    PdfAdmissionReport { outcome, flags }
}

#[cfg(test)]
mod tests {
    use super::{PdfAdmissionOutcome::*, PdfReadOnlyReason::*, PdfRejectionReason::*, *};

    fn inspect(bytes: &[u8]) -> PdfAdmissionOutcome {
        inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome
    }

    #[test]
    fn envelope_and_versions() {
        for version in [
            "1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "2.0",
        ] {
            assert_eq!(
                inspect(format!("%PDF-{version}\r\n%%EOF").as_bytes()),
                SafeEditable
            );
        }
        for version in ["", "1", "1.8", "2.1", "1.70", "2.0x", "9.9"] {
            assert_eq!(
                inspect(format!("%PDF-{version}\n%%EOF").as_bytes()),
                Rejected(UnsupportedVersion)
            );
        }
        assert_eq!(inspect(b""), Rejected(Empty));
        assert_eq!(inspect(b"%PDF"), Rejected(MissingHeader));
        assert_eq!(inspect(b"%PDF-1.7\n/JS"), Rejected(MissingEof));
        assert_eq!(inspect(b"%%EOF\n%PDF-1.7\n"), Rejected(MissingEof));
    }

    #[test]
    fn eof_must_occupy_its_own_line() {
        assert_eq!(
            inspect(b"%PDF-1.7\n1 0 obj (literal %%EOF text) endobj\n"),
            Rejected(MissingEof)
        );
        assert_eq!(inspect(b"%PDF-1.7\n%%EOFF\n"), Rejected(MissingEof));
        assert_eq!(inspect(b"%PDF-1.7\n%%EOF text\n"), Rejected(MissingEof));
        assert_eq!(inspect(b"%PDF-1.7\nendobj %%EOF"), Rejected(MissingEof));
        assert_eq!(inspect(b"%PDF-1.7\r%%EOF\r"), SafeEditable);
        assert_eq!(inspect(b"%PDF-1.7\r\n%%EOF\r\n\0\xff"), SafeEditable);
    }

    #[test]
    fn windows_and_size_are_inclusive_and_bounded() {
        let bytes = b"\xffjunk%PDF-2.0\n%%EOF\n";
        let limits = PdfAdmissionLimits {
            max_bytes: bytes.len(),
            header_window: 10,
            trailer_window: 6,
        };
        assert_eq!(inspect_pdf_package(bytes, limits).outcome, SafeEditable);
        assert_eq!(
            inspect_pdf_package(b"%PDF-2.0\nx%%EOF\n", limits).outcome,
            Rejected(MissingEof)
        );
        for (limits, reason) in [
            (
                PdfAdmissionLimits {
                    max_bytes: bytes.len() - 1,
                    ..limits
                },
                Oversized,
            ),
            (
                PdfAdmissionLimits {
                    header_window: 9,
                    ..limits
                },
                MissingHeader,
            ),
            (
                PdfAdmissionLimits {
                    header_window: 5,
                    ..limits
                },
                MissingHeader,
            ),
            (
                PdfAdmissionLimits {
                    trailer_window: 5,
                    ..limits
                },
                MissingEof,
            ),
        ] {
            assert_eq!(inspect_pdf_package(bytes, limits).outcome, Rejected(reason));
        }
    }

    #[test]
    fn complete_pdf_names_only() {
        for (name, reason) in [
            ("Encrypt", Encrypted),
            ("JavaScript", JavaScript),
            ("JS", JavaScript),
            ("Launch", LaunchAction),
            ("OpenAction", OpenAction),
            ("XFA", XfaForm),
            ("EmbeddedFiles", EmbeddedFiles),
            ("EmbeddedFile", EmbeddedFiles),
            ("EF", EmbeddedFiles),
            ("FileAttachment", EmbeddedFiles),
            ("AF", EmbeddedFiles),
            ("RichMedia", RichMedia),
            ("ObjStm", CompressedObjectStream),
            ("Obj#53tm", CompressedObjectStream),
            ("J#53", JavaScript),
            ("#4aavaScript", JavaScript),
        ] {
            let pdf = format!("%PDF-1.7\n<</S/{name}>>\n%%EOF");
            assert_eq!(inspect(pdf.as_bytes()), ReadOnly(vec![reason]));
            let longer = format!("%PDF-1.7\n/{name}Foo\n%%EOF");
            assert_eq!(inspect(longer.as_bytes()), SafeEditable);
        }
        assert_eq!(
            inspect(b"%PDF-1.7\n/JSFoo /JS#41 /js /JS. /JS\xff\n%%EOF"),
            SafeEditable
        );
    }

    #[test]
    fn escaped_nul_terminates_even_a_full_length_name() {
        for (name, reason) in [
            ("JS#00", JavaScript),
            ("JS#00suffix", JavaScript),
            ("ObjStm#00", CompressedObjectStream),
            ("FileAttachment#00suffix", EmbeddedFiles),
        ] {
            let pdf = format!("%PDF-2.0\n/{name}\n%%EOF");
            assert_eq!(inspect(pdf.as_bytes()), ReadOnly(vec![reason]));
        }
    }

    #[test]
    fn flags_deduplicate_aliases_and_report_in_policy_order() {
        let pdf = b"%PDF-1.7\n/ObjStm/RichMedia[/JS/JavaScript]/XFA%comment\n\
                    /EmbeddedFiles/EF<</OpenAction/Launch/Encrypt\0/JS/Obj#53tm\n%%EOF";
        let report = inspect_pdf_package(pdf, PdfAdmissionLimits::default());
        assert!(report.flags.javascript && report.flags.encrypted);
        assert!(report.flags.embedded_files && report.flags.compressed_object_stream);
        assert_eq!(
            report.outcome,
            ReadOnly(vec![
                Encrypted,
                JavaScript,
                LaunchAction,
                OpenAction,
                XfaForm,
                EmbeddedFiles,
                RichMedia,
                CompressedObjectStream
            ])
        );
    }
}
