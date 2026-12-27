//! Offline spam signal for one complete message. Supply decoded attachment
//! lengths and prefixes from the trusted MIME reader, including duplicates.
//! Never retry a denial with fewer parts. This bounded prefix heuristic cannot
//! replace full archive inspection, malware scanning or delivery policy.
#![forbid(unsafe_code)]

pub use crate::header_score_cap_guard::MAX_RULE_WEIGHT as MAX_SCORE;

/// At most 4 MiB of histogram work per message.
pub const MAX_ATTACHMENTS: usize = 64;
pub const MAX_SAMPLE_BYTES: usize = 64 * 1024;
const SYMBOLS: usize = 256;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_attachments: usize,
    /// Inclusive floor for entropy only. Signature checks always run.
    pub min_size_bytes: usize,
    /// Per part. Allow at least one observation of every byte value.
    pub max_sample_bytes: usize,
    /// Inclusive Shannon threshold in bits per byte, in (0, 8].
    pub entropy_threshold: f64,
    /// Inclusive cap on the whole message's contribution to spam scoring.
    pub max_score: f64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ATTACHMENTS).contains(&self.max_attachments)
            || !(SYMBOLS..=MAX_SAMPLE_BYTES).contains(&self.max_sample_bytes)
            || !(1..=self.max_sample_bytes).contains(&self.min_size_bytes)
            || !self.entropy_threshold.is_finite()
            || self.entropy_threshold <= 0.0
            || self.entropy_threshold > 8.0
            || !self.max_score.is_finite()
            || self.max_score <= 0.0
            || self.max_score > MAX_SCORE
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// No filename, digest or raw header is needed. Keep input out of logs.
#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// Parsed type/subtype only, without parameters or surrounding whitespace.
    pub declared_mime: &'a str,
    pub decoded_size: usize,
    /// Exactly the first min(decoded_size, max_sample_bytes) decoded bytes.
    pub sample: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongTenant,
    InvalidPolicy,
    InvalidTime,
    TooManyAttachments,
    InvalidSample,
    InvalidMime,
    MimeMismatch,
    Capacity,
}

#[must_use]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Report {
    pub high_entropy: usize,
    /// High-entropy executables or archives, or explicit ZIP encryption.
    pub packed: usize,
    pub score: f64,
}

/// Keep one serialized instance per verified tenant.
pub struct SpamAttachmentEntropyGuard {
    tenant_id: i64,
    last_now: i64,
}

impl SpamAttachmentEntropyGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongTenant);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
        })
    }

    /// A packed part exhausts the score budget. Other high-entropy parts
    /// contribute one point each, except for expected PNG/PDF compression.
    /// Even at the cap, check every remaining part before advancing time.
    pub fn evaluate(
        &mut self,
        tenant_id: i64,
        policy: Policy,
        now: i64,
        attachments: &[Attachment<'_>],
    ) -> Result<Report, Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        policy.validate()?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        if attachments.len() > policy.max_attachments {
            return Err(Denial::TooManyAttachments);
        }

        let mut report = Report::default();
        let mut histogram = Vec::new();
        for part in attachments {
            if part.sample.len() != part.decoded_size.min(policy.max_sample_bytes) {
                return Err(Denial::InvalidSample);
            }
            let mime = parse_mime(part.declared_mime)?;
            let kind = signature(part.sample)?;
            if mime != Mime::Other && (kind != Kind::Other || contains_binary(part.sample)) {
                return Err(Denial::MimeMismatch);
            }
            let high = part.decoded_size >= policy.min_size_bytes
                && entropy(part.sample, &mut histogram)? >= policy.entropy_threshold;
            if high {
                report.high_entropy = report.high_entropy.checked_add(1).ok_or(Denial::Capacity)?;
            }
            if kind == Kind::EncryptedZip || (high && kind == Kind::ExecutableOrArchive) {
                report.packed = report.packed.checked_add(1).ok_or(Denial::Capacity)?;
                report.score = policy.max_score;
            } else if high {
                match mime {
                    Mime::Png if part.sample.starts_with(b"\x89PNG\r\n\x1a\n") => continue,
                    Mime::Pdf if part.sample.starts_with(b"%PDF-") => continue,
                    Mime::Png | Mime::Pdf => return Err(Denial::MimeMismatch),
                    Mime::Text if part.sample.contains(&0) => return Err(Denial::MimeMismatch),
                    _ => report.score = (report.score + 1.0).min(policy.max_score),
                }
            }
        }
        self.last_now = now;
        Ok(report)
    }
}

/// Reuse a single histogram across the message. The sample bound makes
/// every count and the total exactly representable in f64.
fn entropy(sample: &[u8], histogram: &mut Vec<u32>) -> Result<f64, Denial> {
    if sample.is_empty() || sample.len() > MAX_SAMPLE_BYTES {
        return Err(Denial::InvalidSample);
    }
    histogram.clear();
    histogram
        .try_reserve(SYMBOLS)
        .map_err(|_| Denial::Capacity)?;
    histogram.resize(SYMBOLS, 0);
    for &byte in sample {
        let count = histogram
            .get_mut(usize::from(byte))
            .ok_or(Denial::Capacity)?;
        *count = count.checked_add(1).ok_or(Denial::Capacity)?;
    }
    let total = sample.len() as f64;
    let mut bits = 0.0;
    for &count in histogram.iter().filter(|&&n| n != 0) {
        let p = f64::from(count) / total;
        bits -= p * p.log2();
    }
    if !bits.is_finite() || !(0.0..=8.0).contains(&bits) {
        return Err(Denial::InvalidSample);
    }
    Ok(bits)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mime {
    Text,
    Png,
    Pdf,
    OtherImage,
    Other,
}

fn parse_mime(value: &str) -> Result<Mime, Denial> {
    // RFC 6838 restricted-name. An ASCII allowlist also excludes controls,
    // invisible characters, wildcards and ambiguous parameter spellings.
    fn valid(name: &str) -> bool {
        (1..=127).contains(&name.len())
            && name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    }
    if value.len() > 255 {
        return Err(Denial::InvalidMime);
    }
    let (top, sub) = value.split_once('/').ok_or(Denial::InvalidMime)?;
    if !valid(top) || !valid(sub) {
        return Err(Denial::InvalidMime);
    }
    Ok(if top.eq_ignore_ascii_case("text") {
        Mime::Text
    } else if value.eq_ignore_ascii_case("image/png") {
        Mime::Png
    } else if value.eq_ignore_ascii_case("application/pdf") {
        Mime::Pdf
    } else if top.eq_ignore_ascii_case("image") {
        Mime::OtherImage
    } else {
        Mime::Other
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
    ExecutableOrArchive,
    EncryptedZip,
    Other,
}

// A benign prefix must not hide a second format. As in the inline image
// guard, require longer markers inside a file because short strings such
// as "MZ" occur frequently in ordinary compressed data.
fn binary_marker(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"MZ\x90\0"
            | b"MZ\0\0"
            | b"PE\0\0"
            | b"\x7fELF"
            | b"\xfe\xed\xfa\xce"
            | b"\xce\xfa\xed\xfe"
            | b"\xfe\xed\xfa\xcf"
            | b"\xcf\xfa\xed\xfe"
            | b"\xca\xfe\xba\xbe"
            | b"PK\x03\x04"
    )
}

fn contains_binary(sample: &[u8]) -> bool {
    sample.windows(4).any(binary_marker) || sample.windows(6).any(archive_marker)
}

fn archive_marker(bytes: &[u8]) -> bool {
    matches!(bytes, b"7z\xbc\xaf\x27\x1c" | b"Rar!\x1a\x07")
}

fn signature(sample: &[u8]) -> Result<Kind, Denial> {
    // ZIP local file header, little-endian general purpose flags at offset 6.
    if sample.starts_with(b"PK\x03\x04") {
        let flags = sample.get(6..8).ok_or(Denial::InvalidSample)?;
        let flags = u16::from_le_bytes(flags.try_into().map_err(|_| Denial::InvalidSample)?);
        return Ok(if flags & 0x0001 != 0 {
            Kind::EncryptedZip
        } else {
            Kind::ExecutableOrArchive
        });
    }
    if sample.starts_with(b"MZ")
        || sample.starts_with(b"\x1f\x8b\x08")
        || sample.get(..4).is_some_and(binary_marker)
        || sample.get(..6).is_some_and(archive_marker)
    {
        return Ok(Kind::ExecutableOrArchive);
    }
    Ok(Kind::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 17;
    const POLICY: Policy = Policy {
        max_attachments: 4,
        min_size_bytes: 256,
        max_sample_bytes: 1024,
        entropy_threshold: 7.5,
        max_score: 2.5,
    };
    const BINARY: &str = "application/octet-stream";

    fn part<'a>(mime: &'a str, sample: &'a [u8]) -> Attachment<'a> {
        Attachment {
            declared_mime: mime,
            decoded_size: sample.len(),
            sample,
        }
    }

    fn dense(prefix: &[u8]) -> Vec<u8> {
        let mut data = prefix.to_vec();
        data.extend(
            (0..=255)
                .cycle()
                .take(POLICY.max_sample_bytes - prefix.len()),
        );
        data
    }

    #[test]
    fn shannon_reference_distributions_and_histogram_reuse() -> Result<(), Denial> {
        let mut bins = Vec::new();
        assert_eq!(entropy(&[], &mut bins), Err(Denial::InvalidSample));
        assert_eq!(entropy(&[255; MAX_SAMPLE_BYTES], &mut bins)?, 0.0);
        assert_eq!(entropy(b"abab", &mut bins)?, 1.0);
        assert!((entropy(b"aaab", &mut bins)? - 0.8112781244591328).abs() < 1e-12);
        assert_eq!(entropy(&dense(&[]), &mut bins)?, 8.0);
        assert_eq!(entropy(&[0], &mut bins)?, 0.0);
        Ok(())
    }

    #[test]
    fn size_floor_and_entropy_threshold_are_inclusive() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let full: Vec<u8> = (0..=255).collect();
        let short: Vec<u8> = (0..255).collect();
        assert_eq!(guard.evaluate(TENANT, POLICY, 0, &[])?, Report::default());
        let small = [part(BINARY, &short), part("text/plain", &[])];
        assert_eq!(
            guard.evaluate(TENANT, POLICY, 0, &small)?,
            Report::default()
        );
        let policy = Policy {
            entropy_threshold: 8.0,
            max_sample_bytes: 256,
            ..POLICY
        };
        let report = guard.evaluate(TENANT, policy, 1, &[part(BINARY, &full)])?;
        assert_eq!(
            report,
            Report {
                high_entropy: 1,
                packed: 0,
                score: 1.0
            }
        );
        let balanced = [0, 1].repeat(128);
        let below = Policy {
            entropy_threshold: 1.0_f64.next_up(),
            ..policy
        };
        assert_eq!(
            guard.evaluate(TENANT, below, 1, &[part(BINARY, &balanced)])?,
            Report::default()
        );
        Ok(())
    }

    #[test]
    fn invalid_limits_and_floats_never_advance_time() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let mut reject = |policy| {
            assert_eq!(
                guard.evaluate(TENANT, policy, 100, &[]),
                Err(Denial::InvalidPolicy)
            );
        };
        for value in [
            f64::NAN,
            f64::NEG_INFINITY,
            f64::INFINITY,
            -1.0,
            -0.0,
            0.0,
            f64::MAX,
        ] {
            reject(Policy {
                entropy_threshold: value,
                ..POLICY
            });
            reject(Policy {
                max_score: value,
                ..POLICY
            });
        }
        reject(Policy {
            entropy_threshold: 8.0_f64.next_up(),
            ..POLICY
        });
        reject(Policy {
            max_score: MAX_SCORE.next_up(),
            ..POLICY
        });
        for max_attachments in [0, MAX_ATTACHMENTS + 1, usize::MAX] {
            reject(Policy {
                max_attachments,
                ..POLICY
            });
        }
        for max_sample_bytes in [0, 255, MAX_SAMPLE_BYTES + 1, usize::MAX] {
            reject(Policy {
                min_size_bytes: 1,
                max_sample_bytes,
                ..POLICY
            });
        }
        for min_size_bytes in [0, POLICY.max_sample_bytes + 1, usize::MAX] {
            reject(Policy {
                min_size_bytes,
                ..POLICY
            });
        }
        guard.evaluate(TENANT, POLICY, 0, &[]).map(|_| ())
    }

    #[test]
    fn tenant_and_clock_failures_leave_the_last_success_intact() -> Result<(), Denial> {
        for tenant in [i64::MIN, -1, 0] {
            assert!(matches!(
                SpamAttachmentEntropyGuard::new(tenant),
                Err(Denial::WrongTenant)
            ));
        }
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let _ = guard.evaluate(TENANT, POLICY, 3, &[])?;
        assert_eq!(
            guard.evaluate(18, POLICY, 100, &[]),
            Err(Denial::WrongTenant)
        );
        for now in [i64::MIN, -1, 2, i64::MAX] {
            assert_eq!(
                guard.evaluate(TENANT, POLICY, now, &[]),
                Err(Denial::InvalidTime)
            );
        }
        let _ = guard.evaluate(TENANT, POLICY, 3, &[])?;
        let _ = guard.evaluate(TENANT, POLICY, 4, &[])?;
        assert_eq!(
            guard.evaluate(TENANT, POLICY, 3, &[]),
            Err(Denial::InvalidTime)
        );
        Ok(())
    }

    #[test]
    fn whole_message_and_exact_prefix_budgets() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let policy = Policy {
            max_attachments: MAX_ATTACHMENTS,
            max_sample_bytes: MAX_SAMPLE_BYTES,
            max_score: MAX_SCORE,
            ..POLICY
        };
        let empty = part(BINARY, &[]);
        assert_eq!(
            guard.evaluate(TENANT, policy, 0, &[empty; MAX_ATTACHMENTS])?,
            Report::default()
        );
        for limits in [policy, POLICY] {
            let too_many = vec![empty; limits.max_attachments + 1];
            assert_eq!(
                guard.evaluate(TENANT, limits, 10, &too_many),
                Err(Denial::TooManyAttachments)
            );
        }
        let full = [42; MAX_SAMPLE_BYTES];
        let large = Attachment {
            decoded_size: MAX_SAMPLE_BYTES + 1,
            ..part(BINARY, &full)
        };
        assert_eq!(
            guard.evaluate(TENANT, policy, 1, &[large])?,
            Report::default()
        );
        for invalid in [
            Attachment {
                decoded_size: 1,
                ..empty
            },
            Attachment {
                decoded_size: 2,
                ..part(BINARY, b"x")
            },
            Attachment {
                decoded_size: 0,
                ..part(BINARY, b"x")
            },
            part(BINARY, &[0; 1025]),
            large,
        ] {
            assert_eq!(
                guard.evaluate(TENANT, POLICY, 10, &[invalid]),
                Err(Denial::InvalidSample)
            );
        }
        guard.evaluate(TENANT, POLICY, 1, &[]).map(|_| ())
    }

    #[test]
    fn benign_claims_cannot_hide_executables_or_archives_even_below_floor() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        for magic in [
            b"MZ".as_slice(),
            b"\x7fELF",
            b"PE\0\0",
            b"\xcf\xfa\xed\xfe",
            b"PK\x03\x04\x14\0\x01\0",
            b"7z\xbc\xaf\x27\x1c",
            b"Rar!\x1a\x07\x01\0",
        ] {
            let data = dense(magic);
            for mime in ["TeXt/PlAiN", "image/PNG", "APPLICATION/pdf"] {
                for sample in [magic, &data] {
                    assert_eq!(
                        guard.evaluate(TENANT, POLICY, 1, &[part(mime, sample)]),
                        Err(Denial::MimeMismatch)
                    );
                }
            }
            let report = guard.evaluate(TENANT, POLICY, 0, &[part(BINARY, &data)])?;
            assert_eq!(
                report,
                Report {
                    high_entropy: 1,
                    packed: 1,
                    score: POLICY.max_score
                }
            );
        }
        Ok(())
    }

    #[test]
    fn zip_encryption_is_independent_of_entropy() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let zip = |sample| part("application/zip", sample);
        for short in [b"PK\x03\x04".as_slice(), b"PK\x03\x04\x14\0\x01"] {
            assert_eq!(
                guard.evaluate(TENANT, POLICY, 2, &[zip(short)]),
                Err(Denial::InvalidSample)
            );
        }
        let plain = zip(b"PK\x03\x04\x14\0\x08\x08");
        assert_eq!(
            guard.evaluate(TENANT, POLICY, 1, &[plain])?,
            Report::default()
        );
        let encrypted = zip(b"PK\x03\x04\x14\0\x09\x08");
        assert_eq!(
            guard.evaluate(TENANT, POLICY, 1, &[encrypted])?,
            Report {
                high_entropy: 0,
                packed: 1,
                score: POLICY.max_score
            }
        );
        Ok(())
    }

    #[test]
    fn expected_compression_needs_matching_magic() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        for (mime, prefix) in [
            ("image/png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("application/pdf", b"%PDF-1.7"),
        ] {
            let sample = dense(prefix);
            assert_eq!(
                guard.evaluate(TENANT, POLICY, 0, &[part(mime, &sample)])?,
                Report {
                    high_entropy: 1,
                    packed: 0,
                    score: 0.0
                }
            );
        }
        for mime in ["text/plain", "image/png", "application/pdf"] {
            assert_eq!(
                guard.evaluate(TENANT, POLICY, 0, &[part(mime, &dense(&[]))]),
                Err(Denial::MimeMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn compressed_prefix_cannot_mask_a_second_format() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        for (mime, prefix) in [
            ("image/png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("application/pdf", b"%PDF-1.7"),
        ] {
            for marker in [
                b"PK\x03\x04\x14\0\x01\0".as_slice(),
                b"MZ\x90\0",
                b"\x7fELF",
            ] {
                let mut data = dense(prefix);
                data.splice(100..100 + marker.len(), marker.iter().copied());
                assert_eq!(
                    guard.evaluate(TENANT, POLICY, 10, &[part(mime, &data)]),
                    Err(Denial::MimeMismatch)
                );
            }
            let mut data = dense(prefix);
            data.splice(100..102, *b"MZ");
            assert_eq!(
                guard
                    .evaluate(TENANT, POLICY, 0, &[part(mime, &data)])?
                    .score,
                0.0
            );
        }
        Ok(())
    }

    #[test]
    fn capped_score_does_not_hide_invalid_tail_or_leak_content() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let data = dense(b"private-file.dat private-body private-digest");
        let mut parts = [part(BINARY, &data); 4];
        let report = guard.evaluate(TENANT, POLICY, 0, &parts)?;
        assert_eq!(
            format!("{report:?}"),
            "Report { high_entropy: 4, packed: 0, score: 2.5 }"
        );
        parts[3] = part("text/plain", b"MZprivate-body");
        assert_eq!(
            guard.evaluate(TENANT, POLICY, 100, &parts),
            Err(Denial::MimeMismatch)
        );
        parts[3] = part("text/plain; name=private-file.dat", &data);
        let result = guard.evaluate(TENANT, POLICY, 100, &parts);
        assert_eq!(format!("{result:?}"), "Err(InvalidMime)");
        guard.evaluate(TENANT, POLICY, 0, &[]).map(|_| ())
    }

    #[test]
    fn mime_essence_is_bounded_and_ascii_only() -> Result<(), Denial> {
        let mut guard = SpamAttachmentEntropyGuard::new(TENANT)?;
        let mut check = |mime: &str| {
            assert_eq!(
                guard.evaluate(TENANT, POLICY, 1, &[part(mime, &[])]),
                Err(Denial::InvalidMime)
            );
        };
        for mime in [
            "",
            "plain",
            "/plain",
            "text/",
            " text/plain",
            "text/plain ",
            "text/*",
            "text/plain/foo",
            "text/plain;charset=utf-8",
            "image/.png",
            "text/p\tlain",
        ] {
            check(mime);
        }
        check(&format!("text/{}", "x".repeat(128)));
        check(&"x".repeat(256));
        for ch in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            check(&format!("text/p{ch}lain"));
        }
        let valid = part("application/vnd.example+json", b"{}");
        assert_eq!(
            guard.evaluate(TENANT, POLICY, 0, &[valid])?,
            Report::default()
        );
        Ok(())
    }
}
