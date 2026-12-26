//! Preflight one complete wire message before extracting or rewriting its parts.
//! All budgets and boundary names belong to this call. Only counts escape it.
//! Transfer decoding excludes charset conversion and archive decompression.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD, Engine};

use crate::{decode_quoted_printable, parse_media_type, TransferEncoding};

/// Inclusive limits. Each must be positive and no larger than [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    pub max_depth: usize,
    pub max_parts: usize,
    pub max_message_depth: usize,
    pub max_boundary_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_decoded_bytes: u64,
    pub max_expansion_ratio: u64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: crate::journal_envelope::MAX_ORIGINAL_BYTES,
        max_depth: crate::walk::MAX_NESTING,
        max_parts: 4096,
        max_message_depth: 8,
        max_boundary_bytes: 70,
        max_headers: 8192,
        max_header_bytes: 1 << 20,
        max_decoded_bytes: 512 << 20,
        max_expansion_ratio: 20,
    };

    fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        if !(1..=max.max_wire_bytes).contains(&self.max_wire_bytes)
            || !(1..=max.max_depth).contains(&self.max_depth)
            || !(1..=max.max_parts).contains(&self.max_parts)
            || !(1..=max.max_message_depth).contains(&self.max_message_depth)
            || !(1..=max.max_boundary_bytes).contains(&self.max_boundary_bytes)
            || !(1..=max.max_headers).contains(&self.max_headers)
            || !(1..=max.max_header_bytes).contains(&self.max_header_bytes)
            || !(1..=max.max_decoded_bytes).contains(&self.max_decoded_bytes)
            || !(1..=max.max_expansion_ratio).contains(&self.max_expansion_ratio)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_parts: 1024,
            max_headers: 4096,
            max_expansion_ratio: 8,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// All entities, including the root, containers and encapsulated messages.
    pub parts: usize,
    /// Root depth is zero. Both multipart and message edges add one.
    pub depth: usize,
    /// Greatest number of encapsulated messages on one path.
    pub message_depth: usize,
    /// Logical fields across every entity, excluding continuation lines.
    pub headers: usize,
    /// Wire bytes of those fields including line endings, excluding blank separators.
    pub header_bytes: usize,
    /// Cumulative decoding work. Each container charges its identity body once,
    /// then each child charges its own decoded body. Compared to the original
    /// wire length for the expansion ratio, without rounding down.
    pub decoded_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    WireLimit,
    DepthLimit,
    PartLimit,
    MessageDepthLimit,
    HeaderLimit,
    HeaderBytesLimit,
    InvalidHeaders,
    InvalidMediaType,
    InvalidBoundary,
    DuplicateBoundary,
    InvalidMultipart,
    InvalidTransfer,
    DecodedBytesLimit,
    ExpansionRatioLimit,
    Overflow,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Return a report only after every part and closing delimiter has passed.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    policy.validate()?;
    if raw.len() > policy.max_wire_bytes {
        return Err(Error::WireLimit);
    }
    let ratio_budget = u64::try_from(raw.len())
        .map_err(|_| Error::Overflow)?
        .checked_mul(policy.max_expansion_ratio)
        .ok_or(Error::Overflow)?;
    let mut guard = Guard {
        policy,
        ratio_budget,
        report: Report::default(),
        boundaries: HashSet::new(),
    };
    guard.entity(raw, 0, 0, Parent::Message)?;
    Ok(guard.report)
}

struct Guard {
    policy: Policy,
    ratio_budget: u64,
    report: Report,
    boundaries: HashSet<Vec<u8>>,
}

fn add(value: usize, amount: usize) -> Result<usize, Error> {
    value.checked_add(amount).ok_or(Error::Overflow)
}

impl Guard {
    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        let total = self
            .report
            .decoded_bytes
            .checked_add(u64::try_from(bytes).map_err(|_| Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        if total > self.policy.max_decoded_bytes {
            return Err(Error::DecodedBytesLimit);
        }
        if total > self.ratio_budget {
            return Err(Error::ExpansionRatioLimit);
        }
        self.report.decoded_bytes = total;
        Ok(())
    }

    // Recursion is hard bounded even for alternating multipart/message chains.
    fn entity(
        &mut self,
        raw: &[u8],
        depth: usize,
        messages: usize,
        parent: Parent,
    ) -> Result<(), Error> {
        if depth > self.policy.max_depth {
            return Err(Error::DepthLimit);
        }
        if messages > self.policy.max_message_depth {
            return Err(Error::MessageDepthLimit);
        }
        if self.report.parts >= self.policy.max_parts {
            return Err(Error::PartLimit);
        }
        self.report.parts = add(self.report.parts, 1)?;
        self.report.depth = self.report.depth.max(depth);
        self.report.message_depth = self.report.message_depth.max(messages);

        let (fields, body) = self.headers(raw)?;
        let encoding = match fields.encoding {
            Some(value) if value.trim_ascii().is_empty() => return Err(Error::InvalidTransfer),
            Some(value) => TransferEncoding::parse(&value).map_err(|_| Error::InvalidTransfer)?,
            None => TransferEncoding::Identity,
        };
        let body = match parent {
            Parent::Part { .. } => split_eol(body).0,
            Parent::Message => body,
        };
        // RFC 2046 §5.1.5 changes the default only for direct digest children.
        let default = if matches!(parent, Parent::Part { digest: true }) {
            b"message/rfc822".as_slice()
        } else {
            b"text/plain"
        };
        let (kind, mut params) = parse_media_type(fields.content.as_deref().unwrap_or(default))
            .map_err(|_| Error::InvalidMediaType)?;
        let multipart = kind.starts_with(b"multipart/");
        if !multipart && !matches!(kind.as_slice(), b"message/rfc822" | b"message/global") {
            return self.leaf(body, encoding);
        }
        // Never let an encoded container become an opaque leaf.
        if encoding != TransferEncoding::Identity {
            return Err(Error::InvalidTransfer);
        }
        self.charge(body.len())?;
        let child_depth = add(depth, 1)?;
        if !multipart {
            return self.entity(body, child_depth, add(messages, 1)?, Parent::Message);
        }
        let boundary = params
            .remove(b"boundary".as_slice())
            .ok_or(Error::InvalidBoundary)?;
        // RFC 2046 §5.1.1 bchars, with a non-space final byte.
        if boundary.is_empty()
            || boundary.len() > self.policy.max_boundary_bytes
            || boundary.ends_with(b" ")
            || !boundary
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(b))
        {
            return Err(Error::InvalidBoundary);
        }
        self.boundaries
            .try_reserve(1)
            .map_err(|_| Error::Allocation)?;
        if !self.boundaries.insert(boundary.clone()) {
            return Err(Error::DuplicateBoundary);
        }
        self.multipart(
            body,
            &boundary,
            child_depth,
            messages,
            kind == b"multipart/digest",
        )
    }

    fn headers<'a>(&mut self, raw: &'a [u8]) -> Result<(Fields, &'a [u8]), Error> {
        let mut fields = Fields::default();
        let mut current: Option<&mut Vec<u8>> = None;
        let mut offset = 0;
        let mut ending = None;
        for line in raw.split_inclusive(|b| *b == b'\n') {
            let (text, eol) = split_eol(line);
            if eol.is_empty() || ending.is_some_and(|prev| prev != eol) {
                return Err(Error::InvalidHeaders);
            }
            ending = Some(eol);
            if text.is_empty() {
                let body = raw
                    .get(add(offset, line.len())?..)
                    .ok_or(Error::InvalidHeaders)?;
                return Ok((fields, body));
            }
            let total = add(self.report.header_bytes, line.len())?;
            if total > self.policy.max_header_bytes || text.len() > 998 {
                return Err(Error::HeaderBytesLimit);
            }
            if text.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
                return Err(Error::InvalidHeaders);
            }
            let continuation = matches!(text.first(), Some(b' ' | b'\t'));
            if continuation {
                if offset == 0 {
                    return Err(Error::InvalidHeaders);
                }
                if let Some(ref mut value) = current {
                    append_field(value, b" ")?;
                    append_field(value, text.trim_ascii())?;
                }
            } else {
                if self.report.headers >= self.policy.max_headers {
                    return Err(Error::HeaderLimit);
                }
                self.report.headers = add(self.report.headers, 1)?;
                let mut parts = text.splitn(2, |b| *b == b':');
                let name = parts.next().ok_or(Error::InvalidHeaders)?;
                let value = parts.next().ok_or(Error::InvalidHeaders)?;
                if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
                    return Err(Error::InvalidHeaders);
                }
                current = if name.eq_ignore_ascii_case(b"Content-Type") {
                    Some(start_field(&mut fields.content, value)?)
                } else if name.eq_ignore_ascii_case(b"Content-Transfer-Encoding") {
                    Some(start_field(&mut fields.encoding, value)?)
                } else {
                    None
                };
            }
            self.report.header_bytes = total;
            offset = add(offset, line.len())?;
        }
        Err(Error::InvalidHeaders)
    }

    // Consume one child at a time, without collecting an attacker-sized segment list.
    fn multipart(
        &mut self,
        body: &[u8],
        boundary: &[u8],
        depth: usize,
        messages: usize,
        digest: bool,
    ) -> Result<(), Error> {
        let mut start = None;
        let mut offset = 0;
        let mut previous_eol = None;
        let mut convention = None;
        let mut closed = false;
        for line in body.split_inclusive(|b| *b == b'\n') {
            let (text, eol) = split_eol(line);
            let next = add(offset, line.len())?;
            if let Some(tail) = text
                .strip_prefix(b"--")
                .and_then(|s| s.strip_prefix(boundary))
            {
                let close = tail.starts_with(b"--");
                let padding = tail.strip_prefix(b"--").unwrap_or(tail);
                if closed || padding.iter().any(|b| !matches!(b, b' ' | b'\t')) {
                    return Err(Error::InvalidMultipart);
                }
                let expected = convention.get_or_insert(eol);
                if (!close || !eol.is_empty()) && eol != *expected
                    || previous_eol.is_some_and(|prev| prev != *expected)
                {
                    return Err(Error::InvalidMultipart);
                }
                if let Some(begin) = start {
                    // Leave the framing newline in place until after the headers
                    // so an empty body can share the separator's final CRLF.
                    let part = body.get(begin..offset).ok_or(Error::InvalidMultipart)?;
                    self.entity(part, depth, messages, Parent::Part { digest })?;
                } else if close {
                    return Err(Error::InvalidMultipart);
                }
                closed = close;
                start = Some(next);
            }
            previous_eol = Some(eol);
            offset = next;
        }
        if !closed {
            return Err(Error::InvalidMultipart);
        }
        Ok(())
    }

    fn leaf(&mut self, body: &[u8], encoding: TransferEncoding) -> Result<(), Error> {
        if encoding == TransferEncoding::Identity {
            return self.charge(body.len());
        }
        // Keep allocation and decoding bounded even for millions of short lines.
        // QP batches end on physical lines, base64 batches on whole quartets.
        const BATCH: usize = 4096;
        let mut buf = Vec::new();
        buf.try_reserve(BATCH + 78).map_err(|_| Error::Allocation)?;
        for line in body.split_inclusive(|b| *b == b'\n') {
            let (symbols, _) = split_eol(line);
            if symbols.len() > 76 {
                return Err(Error::InvalidTransfer);
            }
            if encoding == TransferEncoding::QuotedPrintable {
                buf.extend_from_slice(line);
                if buf.len() >= BATCH {
                    self.charge_batch(&buf, encoding)?;
                    buf.clear();
                }
            } else {
                for &byte in symbols {
                    if buf.len() == BATCH {
                        // Padding is legal only in the final batch, even if the
                        // next symbol is separated by empty physical lines.
                        if buf.ends_with(b"=") {
                            return Err(Error::InvalidTransfer);
                        }
                        self.charge_batch(&buf, encoding)?;
                        buf.clear();
                    }
                    buf.push(byte);
                }
            }
        }
        self.charge_batch(&buf, encoding)
    }

    fn charge_batch(&mut self, buf: &[u8], encoding: TransferEncoding) -> Result<(), Error> {
        let count = match encoding {
            TransferEncoding::Base64 => STANDARD
                .decode(buf)
                .map_err(|_| Error::InvalidTransfer)?
                .len(),
            TransferEncoding::QuotedPrintable => decode_quoted_printable(buf)
                .map_err(|_| Error::InvalidTransfer)?
                .len(),
            TransferEncoding::Identity => buf.len(),
        };
        self.charge(count)
    }
}

enum Parent {
    Message,
    Part { digest: bool },
}

#[derive(Default)]
struct Fields {
    content: Option<Vec<u8>>,
    encoding: Option<Vec<u8>>,
}

fn start_field<'a>(field: &'a mut Option<Vec<u8>>, value: &[u8]) -> Result<&'a mut Vec<u8>, Error> {
    if field.is_some() {
        return Err(Error::InvalidHeaders);
    }
    let target = field.insert(Vec::new());
    append_field(target, value)?;
    Ok(target)
}

fn append_field(field: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    // Bound the unfolded declaration before invoking the shared parameter parser.
    if add(field.len(), bytes.len())? > 8192 {
        return Err(Error::HeaderBytesLimit);
    }
    field
        .try_reserve(bytes.len())
        .map_err(|_| Error::Allocation)?;
    field.extend_from_slice(bytes);
    Ok(())
}

fn split_eol(line: &[u8]) -> (&[u8], &'static [u8]) {
    if let Some(text) = line.strip_suffix(b"\r\n") {
        (text, b"\r\n")
    } else if let Some(text) = line.strip_suffix(b"\n") {
        (text, b"\n")
    } else {
        (line, b"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn multipart(boundary: &str, parts: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\n\n");
        for part in parts {
            raw.push_str(&format!("--{boundary}\n{part}\n"));
        }
        raw.push_str(&format!("--{boundary}--"));
        raw
    }

    fn check(raw: &str) -> Result<Report, Error> {
        inspect(raw.as_bytes(), Policy::default())
    }

    #[test]
    fn exact_global_counts_include_folds_wrappers_and_embedded_messages() {
        let outer = "Content-Type:\tMultipart/Mixed;\r\n\tboundary=\"A ?\"\r\n";
        let wrapper = "Content-Type: MeSsAgE/RfC822\r\n";
        let inner = "Subject: one\tword\r\n two\r\n";
        let body =
            format!("preamble\r\n--A ? \t\r\n{wrapper}\r\n{inner}\r\nx\r\n--A ?--\r\nepilogue");
        let raw = format!("{outer}\r\n{body}");
        let limit = Policy {
            max_parts: 3,
            max_depth: 2,
            max_message_depth: 1,
            max_headers: 3,
            max_header_bytes: outer.len() + wrapper.len() + inner.len(),
            max_wire_bytes: raw.len(),
            max_boundary_bytes: 3,
            ..Policy::default()
        };
        assert_eq!(
            inspect(raw.as_bytes(), limit),
            Ok(Report {
                parts: 3,
                depth: 2,
                message_depth: 1,
                headers: 3,
                header_bytes: limit.max_header_bytes,
                decoded_bytes: (body.len() + inner.len() + 3 + 1) as u64,
            })
        );
        for (policy, error) in [
            (
                Policy {
                    max_parts: 2,
                    ..limit
                },
                Error::PartLimit,
            ),
            (
                Policy {
                    max_headers: 2,
                    ..limit
                },
                Error::HeaderLimit,
            ),
            (
                Policy {
                    max_depth: 1,
                    ..limit
                },
                Error::DepthLimit,
            ),
            (
                Policy {
                    max_header_bytes: limit.max_header_bytes - 1,
                    ..limit
                },
                Error::HeaderBytesLimit,
            ),
            (
                Policy {
                    max_wire_bytes: raw.len() - 1,
                    ..limit
                },
                Error::WireLimit,
            ),
            (
                Policy {
                    max_boundary_bytes: 2,
                    ..limit
                },
                Error::InvalidBoundary,
            ),
        ] {
            assert_eq!(inspect(raw.as_bytes(), policy), Err(error));
        }
    }

    #[test]
    fn digest_defaults_and_multipart_do_not_reset_message_depth() {
        let digest =
            "Content-Type: multipart/digest; boundary=d\n\n--d\n\nSubject: x\n\nbody\n--d--";
        let policy = Policy {
            max_message_depth: 1,
            ..Policy::default()
        };
        let siblings = multipart("b", &[digest, "Content-Type: message/rfc822\n\n\nbody"]);
        assert_eq!(
            inspect(siblings.as_bytes(), policy).unwrap().message_depth,
            1
        );
        let nested = format!("Content-Type: message/rfc822\n\n{digest}");
        assert_eq!(
            inspect(nested.as_bytes(), policy),
            Err(Error::MessageDepthLimit)
        );
        assert_eq!(check(&nested).unwrap().message_depth, 2);
    }

    #[test]
    fn hard_depth_and_wide_empty_parts() {
        let mut raw = "\nleaf".to_owned();
        for level in 0..Policy::MAX.max_depth {
            raw = multipart(&format!("b{level:02}"), &[&raw]);
        }
        assert_eq!(
            inspect(raw.as_bytes(), Policy::MAX).unwrap().depth,
            Policy::MAX.max_depth
        );
        assert_eq!(
            inspect(multipart("z", &[&raw]).as_bytes(), Policy::MAX),
            Err(Error::DepthLimit)
        );
        let parts = vec!["\n"; Policy::default().max_parts];
        assert_eq!(check(&multipart("z", &parts)), Err(Error::PartLimit));
    }

    #[test]
    fn boundary_grammar_and_uniqueness_are_case_sensitive_across_the_tree() {
        for valid in ["'()+_,-./:=? 0aZ", &"a".repeat(70)] {
            assert!(check(&multipart(valid, &["\n"])).is_ok());
        }
        for invalid in ["", " ", "a ", "a\tb", "a@", "a%", &"a".repeat(71)] {
            assert_eq!(
                check(&multipart(invalid, &["\n"])),
                Err(Error::InvalidBoundary)
            );
        }
        let inner = multipart("abc", &["\n"]);
        assert_eq!(
            check(&multipart("abc", &[&inner])),
            Err(Error::DuplicateBoundary)
        );
        assert_eq!(
            check(&multipart("root", &[&inner, &inner])),
            Err(Error::DuplicateBoundary)
        );
        assert!(check(&multipart("root", &[&inner, &multipart("ABC", &["\n"])])).is_ok());
        assert_eq!(
            check("Content-Type: multipart/mixed\n\n"),
            Err(Error::InvalidBoundary)
        );
        assert_eq!(
            check("Content-Type: multipart/mixed; boundary=a; BOUNDARY=b\n\n"),
            Err(Error::InvalidMediaType)
        );
    }

    #[test]
    fn never_accept_a_valid_prefix_of_a_broken_message() {
        for body in [
            "--a--",
            "--a\n\nbody",
            "--a\n\nbody\n--a--junk\n--a--",
            "--a\n\nbody\n--a--\n--a--",
            "--a\n\nbody\r\n--a--\r\n",
            "--a\n\nbody\n--a\nbroken\n--a--",
            "--a\n\nbody\n--a\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nbody\n--a--",
        ] {
            assert!(check(&format!(
                "Content-Type: multipart/mixed; boundary=a\n\n{body}"
            ))
            .is_err());
        }
        for raw in [
            "", "Subject: missing separator\n", " leading\n\n", "x:\0\n\n", "X:\rhidden\n\n",
            "Content-Type: text/plain\ncontent-type: message/rfc822\n\n",
            "Content-Transfer-Encoding: binary\nContent-Transfer-Encoding: binary\n\n",
            "Content-Type: message/rfc822\n\n",
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\nCg==",
            "Content-Type: multipart/mixed; boundary=a\nContent-Transfer-Encoding: quoted-printable\n\n--a\n\nx\n--a--",
        ] {
            assert!(check(raw).is_err());
        }
    }

    #[test]
    fn transfer_sizes_are_exact_and_charged_across_siblings() {
        let raw = multipart(
            "x",
            &[
                "Content-Transfer-Encoding: Base64\n\nY\nWJjZA==",
                "Content-Transfer-Encoding: quoted-printable\n\n=41=\nB",
                "\nx\ty\r\nz",
            ],
        );
        let expected = raw.split_once("\n\n").unwrap().1.len() as u64 + 4 + 2 + 6;
        let mut policy = Policy {
            max_decoded_bytes: expected,
            ..Policy::default()
        };
        assert_eq!(
            inspect(raw.as_bytes(), policy).unwrap().decoded_bytes,
            expected
        );
        policy.max_decoded_bytes -= 1;
        assert_eq!(
            inspect(raw.as_bytes(), policy),
            Err(Error::DecodedBytesLimit)
        );
    }

    #[test]
    fn batched_transfers_match_the_shared_decoder_across_chunk_boundaries() {
        for (name, encoding) in [
            ("base64", TransferEncoding::Base64),
            ("quoted-printable", TransferEncoding::QuotedPrintable),
        ] {
            for size in [3071, 3072, 3073, 8193] {
                let bytes: Vec<_> = (0..=255u8).cycle().take(size).collect();
                let body = encoding.encode(&bytes);
                let expected = encoding.decode(&body).unwrap();
                let mut raw = format!("Content-Transfer-Encoding: {name}\r\n\r\n").into_bytes();
                raw.extend_from_slice(&body);
                assert_eq!(
                    inspect(&raw, Policy::default()).unwrap().decoded_bytes,
                    expected.len() as u64
                );
                if encoding == TransferEncoding::Base64 && size == 3071 {
                    raw.extend_from_slice(b"\r\n\r\nYQ==");
                    assert_eq!(
                        inspect(&raw, Policy::default()),
                        Err(Error::InvalidTransfer)
                    );
                }
            }
        }
    }

    #[test]
    fn malformed_transfer_cannot_hide_bytes() {
        for (encoding, body) in [
            ("", ""),
            ("unknown", "x"),
            ("base64", "YQ"),
            ("base64", "YR=="),
            ("base64", "YQ==\nYQ=="),
            ("base64", &"A".repeat(80)),
            ("quoted-printable", "=zz"),
            ("quoted-printable", "a="),
            ("quoted-printable", &"x".repeat(77)),
        ] {
            let raw = format!("Content-Transfer-Encoding: {encoding}\n\n{body}");
            assert_eq!(check(&raw), Err(Error::InvalidTransfer));
        }
    }

    #[test]
    fn expansion_ratio_is_exact_including_fractional_excess() {
        let policy = Policy {
            max_expansion_ratio: 1,
            ..Policy::default()
        };
        let wrapper = "Content-Type: message/rfc822\n\n";
        let mut raw = format!("{wrapper}\n{}", "x".repeat(wrapper.len()));
        assert_eq!(
            inspect(raw.as_bytes(), policy).unwrap().decoded_bytes,
            raw.len() as u64
        );
        raw.push('x');
        assert_eq!(
            inspect(raw.as_bytes(), policy),
            Err(Error::ExpansionRatioLimit)
        );
    }

    #[test]
    fn invalid_policy_precedes_parsing_and_counters_never_wrap() {
        macro_rules! invalid {
            ($($field:ident),+) => {$(
                for value in [0, Policy::MAX.$field + 1] {
                    let policy = Policy { $field: value, ..Policy::default() };
                    assert_eq!(inspect(b"", policy), Err(Error::InvalidPolicy));
                }
            )+};
        }
        invalid!(
            max_wire_bytes,
            max_parts,
            max_depth,
            max_message_depth,
            max_boundary_bytes,
            max_headers,
            max_header_bytes,
            max_decoded_bytes,
            max_expansion_ratio
        );
        assert_eq!(add(usize::MAX, 1), Err(Error::Overflow));
        let mut guard = Guard {
            policy: Policy::MAX,
            ratio_budget: u64::MAX,
            report: Report {
                decoded_bytes: u64::MAX,
                ..Report::default()
            },
            boundaries: HashSet::new(),
        };
        assert_eq!(guard.charge(1), Err(Error::Overflow));
        assert_eq!(guard.report.decoded_bytes, u64::MAX);
    }

    #[test]
    fn diagnostics_expose_only_counts_and_fixed_reasons() {
        let raw = "Subject: private-subject\nContent-Disposition: attachment; filename=private-name\n\nprivate-body";
        let good = check(&multipart("private-boundary", &[raw])).unwrap();
        let bad = check(&multipart("private-boundary", &[raw, "private-invalid"])).unwrap_err();
        assert!(!format!("{good:?} {bad:?} {bad}").contains("private"));
    }
}
