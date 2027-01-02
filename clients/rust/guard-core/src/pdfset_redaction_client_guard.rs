//! PdfSet client release checks (#1532, #1533).
//!
//! The native host obtains fresh authorization, P01 admission, signature status
//! and authenticated server evidence for this version independently of the
//! renderer. Release only the returned slice. Neither check authorizes a write
//! to the original version or replaces the server's save checks.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

const MAX_PDF_BYTES: usize = 64 * 1024 * 1024;
const HEADER_LEN: usize = b"%PDF-1.7".len();
const FRAME_WINDOW: usize = 1024;
const MAX_TARGETS: usize = 4096;
const MAX_PROBE_BYTES: usize = 4096;

/// Trusted classification of these exact bytes. Only an unsigned PDF can be
/// SafeEditable. Use Blocked for unknown, rejected or other read-only inputs.
#[derive(Clone, Copy)]
pub enum Pdf<'a> {
    VerifiedSigned(&'a [u8]),
    SafeEditable(&'a [u8]),
    Blocked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPdf,
    UnverifiedEnvelope,
    SignedBytesChanged,
    MissingAudit,
    AuditMismatch,
    IncompleteBurn,
    FauxRedaction,
    RecoverableText,
    ScanLimit,
}

/// Supply the plaintext only after successful authentication of the outer
/// envelope for the expected document. Compare even incremental signatures,
/// line endings and trailing bytes without parsing or reserializing them.
pub fn verify_outer_envelope<'a>(
    original: Pdf<'_>,
    authenticated_plaintext: Option<&'a [u8]>,
) -> Result<&'a [u8], Denial> {
    let Pdf::VerifiedSigned(signed) = original else {
        return Err(Denial::InvalidPdf);
    };
    check_pdf(signed)?;
    let opened = authenticated_plaintext.ok_or(Denial::UnverifiedEnvelope)?;
    if opened != signed {
        return Err(Denial::SignedBytesChanged);
    }
    Ok(opened)
}

/// A positive source object number and a 1–4096 byte content probe.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target<'a> {
    pub object: u32,
    pub probe: &'a [u8],
}

/// Complete server observations after reopening the proposed copy. Empty
/// extraction results must be explicit. Pass no audit if any channel, count
/// or verdict is unavailable, ambiguous or out of range.
pub struct RedactionAudit<'a> {
    pub source_sha256: [u8; 32],
    pub copy_sha256: [u8; 32],
    pub passed: bool,
    pub true_burn: bool,
    pub revision_count: u32,
    pub faux_redaction_count: u64,
    pub recoverable_text_count: u64,
    pub burned: &'a [Target<'a>],
    pub extracted_text: &'a str,
    pub decoded_objects: &'a [u8],
}

/// Require one full rewrite and a successful audit of the exact copy for the
/// 1–4096 independently requested targets, ordered by increasing object number.
pub fn verify_redacted_copy<'a>(
    source: Pdf<'_>,
    copy: Pdf<'a>,
    targets: &[Target<'_>],
    audit: Option<&RedactionAudit<'_>>,
) -> Result<&'a [u8], Denial> {
    let (Pdf::SafeEditable(source), Pdf::SafeEditable(copy)) = (source, copy) else {
        return Err(Denial::InvalidPdf);
    };
    let source_revision = check_pdf(source)?;
    check_pdf(copy)?;
    let audit = audit.ok_or(Denial::MissingAudit)?;
    if !audit.passed || audit.source_sha256 != sha256(source) || audit.copy_sha256 != sha256(copy) {
        return Err(Denial::AuditMismatch);
    }
    if !audit.true_burn || audit.faux_redaction_count != 0 {
        return Err(Denial::FauxRedaction);
    }
    if audit.recoverable_text_count != 0 {
        return Err(Denial::RecoverableText);
    }
    if audit.revision_count != 1
        || !(1..=MAX_TARGETS).contains(&targets.len())
        || targets.len() != audit.burned.len()
    {
        return Err(Denial::IncompleteBurn);
    }

    let mut budget = 4 * MAX_PDF_BYTES;
    let channels = [copy, audit.extracted_text.as_bytes(), audit.decoded_objects];
    // Version and framing whitespace can change without rewriting any object.
    let content = &source_revision[HEADER_LEN..source_revision.len() - b"%%EOF".len()];
    let content = skip_whitespace(content, &mut budget)?;
    let last = content
        .iter()
        .rposition(|byte| !whitespace(byte))
        .ok_or(Denial::IncompleteBurn)?;
    budget = budget
        .checked_sub(content.len() - last - 1)
        .ok_or(Denial::ScanLimit)?;
    let content = &content[..=last];
    // A complete source revision can survive inside a stream even when its
    // text is encoded. Charge full comparisons only at PDF headers.
    for bytes in channels {
        let candidates = bytes.windows(HEADER_LEN + content.len() + b"%%EOF".len());
        budget = budget
            .checked_sub(candidates.len())
            .ok_or(Denial::ScanLimit)?;
        for (offset, window) in candidates.enumerate() {
            if !window.starts_with(b"%PDF-") {
                continue;
            }
            budget = budget.checked_sub(window.len()).ok_or(Denial::ScanLimit)?;
            let candidate = skip_whitespace(&bytes[offset + HEADER_LEN..], &mut budget)?;
            let Some(tail) = candidate.strip_prefix(content) else {
                continue;
            };
            if skip_whitespace(tail, &mut budget)?.starts_with(b"%%EOF") {
                return Err(Denial::IncompleteBurn);
            }
        }
    }

    let mut previous = 0;
    for (target, burned) in targets.iter().zip(audit.burned) {
        if target.object <= previous
            || !(1..=MAX_PROBE_BYTES).contains(&target.probe.len())
            || target != burned
        {
            return Err(Denial::IncompleteBurn);
        }
        previous = target.object;
        for bytes in channels {
            check_probe(bytes, target.probe, &mut budget)?;
        }
    }
    Ok(copy)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// Bound both the scan and repeated comparisons on highly repetitive streams.
fn check_probe(bytes: &[u8], probe: &[u8], budget: &mut usize) -> Result<(), Denial> {
    let (&first, rest) = probe.split_first().ok_or(Denial::IncompleteBurn)?;
    *budget = budget.checked_sub(bytes.len()).ok_or(Denial::ScanLimit)?;
    for window in bytes.windows(probe.len()) {
        if window[0] == first {
            *budget = budget.checked_sub(rest.len()).ok_or(Denial::ScanLimit)?;
            if &window[1..] == rest {
                return Err(Denial::RecoverableText);
            }
        }
    }
    Ok(())
}

fn whitespace(byte: &u8) -> bool {
    matches!(*byte, 0 | b'\t' | b'\n' | 12 | b'\r' | b' ')
}

fn skip_whitespace<'a>(mut bytes: &'a [u8], budget: &mut usize) -> Result<&'a [u8], Denial> {
    while bytes.first().is_some_and(whitespace) {
        *budget = budget.checked_sub(1).ok_or(Denial::ScanLimit)?;
        bytes = &bytes[1..];
    }
    Ok(bytes)
}

// Match the P01 size and framing windows as a sanity check. Object admission
// and signature verification remain upstream.
fn check_pdf(bytes: &[u8]) -> Result<&[u8], Denial> {
    if !(1..=MAX_PDF_BYTES).contains(&bytes.len()) {
        return Err(Denial::InvalidPdf);
    }
    let header = &bytes[..bytes.len().min(FRAME_WINDOW)];
    let start = header
        .windows(5)
        .position(|w| w == b"%PDF-")
        .ok_or(Denial::InvalidPdf)?;
    let [major, b'.', minor, body @ ..] = &bytes[start + 5..] else {
        return Err(Denial::InvalidPdf);
    };
    if !matches!((*major, *minor), (b'1', b'0'..=b'7') | (b'2', b'0'))
        || !body.first().is_some_and(whitespace)
    {
        return Err(Denial::InvalidPdf);
    }
    // Include the preceding line break when the marker starts at the window edge.
    let trailer = &body[body.len().saturating_sub(FRAME_WINDOW + 1)..];
    let last = trailer
        .iter()
        .rposition(|byte| !whitespace(byte))
        .ok_or(Denial::InvalidPdf)?;
    let end = &trailer[..=last];
    if !end.ends_with(b"\n%%EOF") && !end.ends_with(b"\r%%EOF") {
        return Err(Denial::InvalidPdf);
    }
    let trailing = trailer.len() - end.len();
    Ok(&bytes[start..bytes.len() - trailing])
}

#[cfg(test)]
mod tests;
