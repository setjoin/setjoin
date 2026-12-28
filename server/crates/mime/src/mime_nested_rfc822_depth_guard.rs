//! Iterative preflight for one complete CRLF-framed MIME message.
//! Each encapsulation and multipart edge consumes depth. Only multipart
//! ancestors need a cursor, and no payload or decoded body is retained.
//! The strict transfer profile rejects encoded composite entities.
#![forbid(unsafe_code)]

use crate::header_dup_critical_guard as headers;
use crate::header_folding_abuse_guard::{HeaderError, MAX_LINE_BYTES};
use crate::multipart_boundary_cap_guard::validate_boundary;
use crate::nested_multipart_depth_guard::Policy as MimeLimits;
use crate::transfer_enc_smuggle_guard::{self as transfer, Encoding};

/// Inclusive limits. Zero and values above [Policy::MAX] are invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    pub max_depth: usize,
    pub max_parts: usize,
    pub max_decoded_bytes: u64,
    /// Applied independently to every entity, including the outer message.
    pub max_headers_per_message: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: MimeLimits::MAX.max_wire_bytes,
        max_depth: MimeLimits::MAX.max_depth,
        max_parts: MimeLimits::MAX.max_parts,
        max_decoded_bytes: MimeLimits::MAX.max_decoded_bytes,
        max_headers_per_message: headers::Policy::MAX.max_headers,
    };

    pub(crate) fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        if !(1..=max.max_wire_bytes).contains(&self.max_wire_bytes)
            || !(1..=max.max_depth).contains(&self.max_depth)
            || !(1..=max.max_parts).contains(&self.max_parts)
            || !(1..=max.max_decoded_bytes).contains(&self.max_decoded_bytes)
            || !(1..=max.max_headers_per_message).contains(&self.max_headers_per_message)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_parts: MimeLimits::default().max_parts,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Root depth is zero.
    pub depth: usize,
    /// Includes the root, containers, digest wrappers and inner messages.
    pub parts: usize,
    /// Total logical fields across all entities. Folds are not fields.
    pub headers: usize,
    /// Each container charges its identity body, including child headers and
    /// framing. Children additionally charge their own transfer-decoded bodies.
    pub decoded_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    WireLimit,
    DepthLimit,
    PartLimit,
    HeaderLimit,
    DecodedBytesLimit,
    InvalidHeaders,
    InvalidContentType,
    InvalidBoundary,
    InvalidMultipart,
    InvalidTransfer,
    Allocation,
    Overflow,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Nested MIME preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

fn add(n: usize, amount: usize) -> Result<usize, Error> {
    n.checked_add(amount).ok_or(Error::Overflow)
}

impl Report {
    fn charge(&mut self, bytes: usize, limit: u64) -> Result<(), Error> {
        let total = self
            .decoded_bytes
            .checked_add(u64::try_from(bytes).map_err(|_| Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        if total > limit {
            return Err(Error::DecodedBytesLimit);
        }
        self.decoded_bytes = total;
        Ok(())
    }
}

enum Source {
    Message,
    Part { digest: bool },
}

struct Entity<'a> {
    wire: &'a [u8],
    depth: usize,
    source: Source,
}

enum Kind {
    Leaf,
    Message,
    Multipart { boundary: Vec<u8>, digest: bool },
}

/// Inspect original bytes before extraction. Any malformed frame, declaration
/// or transfer invalidates the entire message, including completed siblings.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    inspect_with_headers(raw, policy, |_, _, _| Ok(()))
}

// Internal preflight only. Callers can tighten limits on validated header
// blocks before transfer processing. Never publish results from a partial walk.
pub(crate) fn inspect_with_headers(
    raw: &[u8],
    policy: Policy,
    mut check: impl FnMut(usize, &str, usize) -> Result<(), Error>,
) -> Result<Report, Error> {
    policy.validate()?;
    if raw.len() > policy.max_wire_bytes {
        return Err(Error::WireLimit);
    }

    let mut report = Report::default();
    let mut stack = Vec::new();
    let mut next = Some(Entity {
        wire: raw,
        depth: 0,
        source: Source::Message,
    });
    while let Some(entity) = next {
        let parts = add(report.parts, 1)?;
        if parts > policy.max_parts {
            return Err(Error::PartLimit);
        }
        let depth = entity.depth;
        let (kind, body, encoding, fields) =
            entity.parse(policy.max_headers_per_message, &mut check)?;
        let count = decoded_len(body, encoding)?;
        report.charge(count, policy.max_decoded_bytes)?;
        report.headers = add(report.headers, fields)?;
        report.parts = parts;
        report.depth = report.depth.max(depth);

        match kind {
            Kind::Leaf => {}
            _ if depth >= policy.max_depth => return Err(Error::DepthLimit),
            Kind::Message => {
                next = Some(Entity {
                    wire: body,
                    depth: add(depth, 1)?,
                    source: Source::Message,
                });
                continue;
            }
            Kind::Multipart { boundary, digest } => {
                let frame = Frame {
                    boundary,
                    digest,
                    child_depth: add(depth, 1)?,
                    remaining: body,
                    closed: false,
                };
                frame.enter(&mut stack)?;
            }
        }
        next = next_child(&mut stack)?;
    }
    Ok(report)
}

impl<'a> Entity<'a> {
    fn parse(
        self,
        max_headers: usize,
        check: &mut impl FnMut(usize, &str, usize) -> Result<(), Error>,
    ) -> Result<(Kind, &'a [u8], Encoding, usize), Error> {
        let digest = matches!(self.source, Source::Part { digest: true });
        // The shared header and transfer checks require a nonempty block.
        // A headerless MIME part still has a separator and defaults to 7bit.
        let (block, body, fields) = match (&self.source, self.wire.strip_prefix(b"\r\n")) {
            (Source::Part { .. }, Some(body)) => ("", body, 0),
            _ => {
                let policy = headers::Policy {
                    max_headers,
                    ..headers::Policy::MAX
                };
                let fields = headers::inspect(self.wire, policy).map_err(|e| match e {
                    headers::Error::Headers(HeaderError::TooManyFields) => Error::HeaderLimit,
                    _ => Error::InvalidHeaders,
                })?;
                let end =
                    crate::bytes::find(self.wire, b"\r\n\r\n").ok_or(Error::InvalidHeaders)?;
                let (block, tail) = self
                    .wire
                    .split_at_checked(end)
                    .ok_or(Error::InvalidHeaders)?;
                let block = std::str::from_utf8(block).map_err(|_| Error::InvalidHeaders)?;
                let body = tail
                    .strip_prefix(b"\r\n\r\n")
                    .ok_or(Error::InvalidHeaders)?;
                (block, body, fields)
            }
        };

        check(self.depth, block, fields)?;

        // The CRLF before a delimiter belongs to framing, except that an
        // empty part can share the separator's CRLF. Never strip a message's
        // own final newline a second time when descending through a wrapper.
        let (wire, body) = if matches!(self.source, Source::Part { .. }) && !body.is_empty() {
            (
                self.wire
                    .strip_suffix(b"\r\n")
                    .ok_or(Error::InvalidMultipart)?,
                body.strip_suffix(b"\r\n").ok_or(Error::InvalidMultipart)?,
            )
        } else {
            (self.wire, body)
        };
        let encoding = if fields == 0 {
            check_default_body(body)?;
            Encoding::SevenBit
        } else {
            let check = if digest {
                transfer::inspect_digest_part
            } else {
                transfer::inspect
            };
            check(wire, transfer::Policy::MAX).map_err(|e| match e {
                transfer::Error::Allocation => Error::Allocation,
                transfer::Error::InvalidContentType => Error::InvalidContentType,
                _ => Error::InvalidTransfer,
            })?
        };
        Ok((classify(block, digest)?, body, encoding, fields))
    }
}

fn check_default_body(body: &[u8]) -> Result<(), Error> {
    for line in body.split_inclusive(|&b| b == b'\n') {
        let text = line.strip_suffix(b"\r\n").unwrap_or(line);
        if text.len() > MAX_LINE_BYTES
            || !text.is_ascii()
            || text.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
        {
            return Err(Error::InvalidTransfer);
        }
    }
    Ok(())
}

// Header and transfer checks have already bounded the fields, verified
// singleton uniqueness and checked Content-Type parameter syntax. Compare
// literal unfolding with the walker's whitespace collapse for boundaries.
fn classify(block: &str, digest: bool) -> Result<Kind, Error> {
    let mut lines = block.split("\r\n");
    while let Some(line) = lines.next() {
        let Some((name, first)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("Content-Type") {
            continue;
        }
        let mut literal = String::new();
        let mut collapsed = String::new();
        let folds = lines.take_while(|s| s.starts_with([' ', '\t']));
        for (index, part) in std::iter::once(first).chain(folds).enumerate() {
            literal
                .try_reserve(part.len())
                .map_err(|_| Error::Allocation)?;
            literal.push_str(part);
            collapsed
                .try_reserve(part.len())
                .map_err(|_| Error::Allocation)?;
            if index == 0 {
                collapsed.push_str(part);
            } else {
                // Each continuation already contributes at least one SP/HTAB.
                collapsed.push(' ');
                collapsed.push_str(part.trim_ascii());
            }
        }
        // Parse RFC 2231 parameters once per representation, never as encoded words.
        let (kind, mut params) =
            crate::parse_media_type(literal.as_bytes()).map_err(|_| Error::InvalidContentType)?;
        for value in params.values() {
            let text = std::str::from_utf8(value).map_err(|_| Error::InvalidContentType)?;
            if text.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
                return Err(Error::InvalidContentType);
            }
        }
        let boundary = params.remove(b"boundary".as_slice());
        if kind.starts_with(b"multipart/") {
            let boundary = boundary.ok_or(Error::InvalidBoundary)?;
            validate_boundary(&boundary).map_err(|_| Error::InvalidBoundary)?;
            if literal != collapsed {
                let (_, other) = crate::parse_media_type(collapsed.as_bytes())
                    .map_err(|_| Error::InvalidContentType)?;
                if other.get(b"boundary".as_slice()) != Some(&boundary) {
                    return Err(Error::InvalidBoundary);
                }
            }
            return Ok(Kind::Multipart {
                boundary,
                digest: kind == b"multipart/digest",
            });
        }
        if boundary.is_some() {
            return Err(Error::InvalidBoundary);
        }
        return Ok(
            if matches!(kind.as_slice(), b"message/rfc822" | b"message/global") {
                Kind::Message
            } else {
                Kind::Leaf
            },
        );
    }
    Ok(if digest { Kind::Message } else { Kind::Leaf })
}

// The transfer guard has already verified canonical padding, escapes and
// soft breaks. Count the decoded octets without materializing a second body.
fn decoded_len(body: &[u8], encoding: Encoding) -> Result<usize, Error> {
    match encoding {
        Encoding::Base64 => {
            let symbols = body
                .iter()
                .filter(|&&b| !matches!(b, b'\r' | b'\n' | b'='))
                .count();
            Ok(symbols.checked_mul(6).ok_or(Error::Overflow)? / 8)
        }
        Encoding::QuotedPrintable => {
            let mut len = body.len();
            for line in body.split_inclusive(|&b| b == b'\n') {
                let escapes = line.iter().filter(|&&b| b == b'=').count();
                // An escape consumes three octets and emits one. A soft
                // break (equals + CRLF) emits none.
                let removed = add(
                    escapes.checked_mul(2).ok_or(Error::Overflow)?,
                    usize::from(line.ends_with(b"=\r\n")),
                )?;
                len = len.checked_sub(removed).ok_or(Error::Overflow)?;
            }
            Ok(len)
        }
        Encoding::SevenBit | Encoding::EightBit | Encoding::Binary => Ok(body.len()),
    }
}

struct Frame<'a> {
    boundary: Vec<u8>,
    digest: bool,
    child_depth: usize,
    remaining: &'a [u8],
    closed: bool,
}

impl<'a> Frame<'a> {
    fn enter(mut self, stack: &mut Vec<Self>) -> Result<(), Error> {
        for ancestor in stack.iter() {
            if ancestor.boundary.starts_with(&self.boundary)
                || self.boundary.starts_with(&ancestor.boundary)
            {
                return Err(Error::InvalidBoundary);
            }
        }
        self.segment()?; // preamble
        if self.closed {
            return Err(Error::InvalidMultipart);
        }
        stack.try_reserve(1).map_err(|_| Error::Allocation)?;
        stack.push(self);
        Ok(())
    }

    // Scan only to the next delimiter. A child can never borrow a closing
    // delimiter or separator from a subsequent sibling or an ancestor.
    fn segment(&mut self) -> Result<&'a [u8], Error> {
        let mut offset = 0;
        let mut anchored = true;
        for wire in self.remaining.split_inclusive(|&b| b == b'\n') {
            let line = wire.strip_suffix(b"\r\n");
            let text = line.unwrap_or(wire);
            let Some(tail) = text
                .strip_prefix(b"--")
                .and_then(|s| s.strip_prefix(self.boundary.as_slice()))
            else {
                anchored = line.is_some();
                offset = add(offset, wire.len())?;
                continue;
            };
            let close = tail.starts_with(b"--");
            let padding = tail.strip_prefix(b"--").unwrap_or(tail);
            if !anchored
                || text.len() > MAX_LINE_BYTES
                || (!close && line.is_none())
                || !padding.iter().all(|b| matches!(b, b' ' | b'\t'))
            {
                return Err(Error::InvalidMultipart);
            }
            let (segment, rest) = self
                .remaining
                .split_at_checked(offset)
                .ok_or(Error::InvalidMultipart)?;
            self.remaining = rest.get(wire.len()..).ok_or(Error::InvalidMultipart)?;
            self.closed = close;
            return Ok(segment);
        }
        Err(Error::InvalidMultipart)
    }
}

fn next_child<'a>(stack: &mut Vec<Frame<'a>>) -> Result<Option<Entity<'a>>, Error> {
    while let Some(frame) = stack.last_mut() {
        if !frame.closed {
            return Ok(Some(Entity {
                wire: frame.segment()?,
                depth: frame.child_depth,
                source: Source::Part {
                    digest: frame.digest,
                },
            }));
        }
        // A second closing or reopening delimiter in the epilogue is invalid.
        if frame.remaining.split(|&b| b == b'\n').any(|line| {
            line.strip_prefix(b"--")
                .is_some_and(|s| s.starts_with(&frame.boundary))
        }) {
            return Err(Error::InvalidMultipart);
        }
        stack.pop();
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};

    const WRAPPER: &str = "Content-Type: message/rfc822\r\n\r\n";
    const GLOBAL: &str = "Content-Type: MeSSage/GLOBAL\r\n\r\n";

    fn check(raw: &str) -> Result<Report, Error> {
        inspect(raw.as_bytes(), Policy::default())
    }

    fn multipart(kind: &str, boundary: &str, children: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/{kind}; boundary=\"{boundary}\"\r\n\r\n");
        for child in children {
            raw.push_str(&format!("--{boundary}\r\n{child}\r\n"));
        }
        raw.push_str(&format!("--{boundary}--"));
        raw
    }

    #[test]
    fn rejects_invalid_limits_before_input_and_never_wraps() {
        macro_rules! invalid {
            ($($field:ident),+) => {$(
                for value in [0, Policy::MAX.$field + 1] {
                    let policy = Policy { $field: value, ..Policy::MAX };
                    assert_eq!(inspect(b"", policy), Err(InvalidPolicy));
                }
            )+};
        }
        invalid!(
            max_wire_bytes,
            max_depth,
            max_parts,
            max_decoded_bytes,
            max_headers_per_message
        );
        assert_eq!(add(usize::MAX, 1), Err(Overflow));
        let mut report = Report {
            decoded_bytes: u64::MAX,
            ..Report::default()
        };
        assert_eq!(report.charge(1, u64::MAX), Err(Overflow));
        assert_eq!(report.decoded_bytes, u64::MAX);
    }

    #[test]
    fn exact_limits_include_every_wrapper_and_reset_only_the_header_count() {
        let inner = "Subject: a\tb\r\n folded\r\nX-Test: value\r\n\r\nok";
        let body = format!("pre\r\n--d \t\r\n\r\n{inner}\r\n--d--\r\npost");
        let digest = format!("Content-Type:\tMultipart/Digest;\r\n\tboundary=d\r\n\r\n{body}");
        let raw = format!("{GLOBAL}{digest}");
        let bytes = (digest.len() + body.len() + inner.len() + 2) as u64;
        let policy = Policy {
            max_wire_bytes: raw.len(),
            max_depth: 3,
            max_parts: 4,
            max_headers_per_message: 2,
            max_decoded_bytes: bytes,
        };
        assert_eq!(
            inspect(raw.as_bytes(), policy),
            Ok(Report {
                depth: 3,
                parts: 4,
                headers: 4,
                decoded_bytes: bytes,
            })
        );
        for (limit, error) in [
            (
                Policy {
                    max_wire_bytes: raw.len() - 1,
                    ..policy
                },
                WireLimit,
            ),
            (
                Policy {
                    max_depth: 2,
                    ..policy
                },
                DepthLimit,
            ),
            (
                Policy {
                    max_parts: 3,
                    ..policy
                },
                PartLimit,
            ),
            (
                Policy {
                    max_headers_per_message: 1,
                    ..policy
                },
                HeaderLimit,
            ),
            (
                Policy {
                    max_decoded_bytes: bytes - 1,
                    ..policy
                },
                DecodedBytesLimit,
            ),
        ] {
            assert_eq!(inspect(raw.as_bytes(), limit), Err(error));
        }
    }

    #[test]
    fn deep_chains_and_wide_empty_parts_are_bounded() {
        let mut raw = "Subject: end\r\n\r\nok".to_owned();
        for i in 0..Policy::MAX.max_depth {
            raw = match i % 3 {
                0 => format!("{WRAPPER}{raw}"),
                1 => multipart("alternative", &format!("b{i:02}"), &[&raw]),
                _ => format!("{GLOBAL}{raw}"),
            };
        }
        assert_eq!(check(&raw).unwrap().depth, Policy::MAX.max_depth);
        assert_eq!(check(&format!("{GLOBAL}{raw}")), Err(DepthLimit));
        let bomb = format!("{}\r\nx", WRAPPER.repeat(10_000));
        assert_eq!(check(&bomb), Err(DepthLimit));

        let mut siblings = vec!["\r\n"; Policy::MAX.max_parts - 1];
        let full = multipart("mixed", "a", &siblings);
        assert_eq!(
            inspect(full.as_bytes(), Policy::MAX).unwrap().parts,
            Policy::MAX.max_parts
        );
        siblings.push("\r\n");
        let excess = multipart("mixed", "a", &siblings);
        assert_eq!(inspect(excess.as_bytes(), Policy::MAX), Err(PartLimit));
    }

    #[test]
    fn digest_default_is_local_and_sibling_budgets_are_cumulative() {
        let explicit =
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nY\r\nWJjZA==";
        let inner = "Content-Transfer-Encoding: quoted-printable\r\n\r\n=41=\r\nB\r\nC";
        let implicit = format!("\r\n{inner}");
        let raw = multipart("digest", "d", &[explicit, &implicit]);
        let wire_body = raw.split_once("\r\n\r\n").unwrap().1;
        let bytes = (wire_body.len() + 4 + inner.len() + 5) as u64;
        assert_eq!(
            check(&raw),
            Ok(Report {
                depth: 2,
                parts: 4,
                headers: 4,
                decoded_bytes: bytes
            })
        );
        let policy = Policy {
            max_decoded_bytes: bytes - 1,
            ..Policy::MAX
        };
        assert_eq!(inspect(raw.as_bytes(), policy), Err(DecodedBytesLimit));
        let siblings = multipart("mixed", "outer", &[&raw, &raw, "\r\nleaf"]);
        let report = check(&siblings).unwrap();
        assert_eq!((report.depth, report.parts), (3, 10));
    }

    #[test]
    fn nested_digests_cannot_hide_transfer_declarations_or_bad_leaf_data() {
        let nested_digest = |part: &str| {
            let nested = multipart("digest", "inner", &[part]);
            multipart("digest", "outer", &[&format!("\r\n{nested}")])
        };
        let valid = nested_digest("Content-Transfer-Encoding: 7bit\r\n\r\nSubject: ok\r\n\r\nx");
        let report = check(&valid).unwrap();
        assert_eq!((report.depth, report.parts), (4, 5));
        for bad in [
            "Content-Transfer-Encoding: base64\r\n\r\nCg==",
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n=0A",
            "Content-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n\r\nCg==",
            "Content-Type: multipart/mixed; boundary=x\r\n\
             Content-Transfer-Encoding: base64\r\n\r\nCg==",
            "Content-Transfer-Encoding: 7bit, base64\r\n\r\n\r\nx",
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nYR==",
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ==\r\nYQ==",
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=0G",
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nx=",
            "\r\nContent-Transfer-Encoding: unknown\r\n\r\nx",
            "\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ",
        ] {
            assert_eq!(check(&nested_digest(bad)), Err(InvalidTransfer));
        }
        for bad in [
            "Content-Transfer-Encoding: 7bit\r\ncontent-transfer-encoding: 7bit\r\n\r\n\r\nx",
            "X: value\r\n Content-Transfer-Encoding: base64\r\n\r\n\r\nx",
            "Content-Type: text/plain\r\nContent-Type: message/rfc822\r\n\r\nx",
        ] {
            assert_eq!(check(&nested_digest(bad)), Err(InvalidHeaders));
        }
    }

    #[test]
    fn invalid_framing_never_returns_a_partial_report() {
        for body in [
            "",
            "--b--",
            "--b\r\n--b--",
            "--b\r\n\r\nleaf",
            "--b\r\n\r\nleaf\r\n--b-",
            "--b\r\n\r\nleaf\r\n--b--junk\r\n--b--",
            "--b\r\n\r\nleaf\r\n--b--\r\n--b--",
            "--b\r\n\r\nleaf\r\n--b--\r\n--b",
            "--b\r\n\r\nleaf\n--b--",
            "--b\n\nleaf\n--b--",
            "--b\r\n\r\nleaf\r\n--b\r\nbroken\r\n--b--",
            "--b\r\nContent-Type: message/rfc822\r\n\r\n--b--",
            "--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\n\r\nx\r\n--b--",
        ] {
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=b\r\n\
                 Content-Transfer-Encoding: binary\r\n\r\n{body}"
            );
            assert!(check(&raw).is_err());
        }
        for raw in [
            "",
            WRAPPER,
            GLOBAL,
            "Subject: no separator\r\n",
            "Content-Type: multipart/mixed\r\n\r\nx",
            "Content-Type: multipart/mixed; boundary=b; BOUNDARY=c\r\n\r\n--b\r\n\r\nx\r\n--b--",
            "Content-Type:\r\n multipart/mixed; boundary=\"a \r\n b\"\r\n\r\n\
             --a  b\r\n\r\nx\r\n--a  b--",
        ] {
            assert!(check(raw).is_err());
        }
        for name in [
            "outer",
            "out",
            "outer--",
            "bad@",
            "trailing ",
            &"a".repeat(71),
        ] {
            let child = multipart("mixed", name, &["\r\nx"]);
            let raw = multipart("mixed", "outer", &[&format!("{WRAPPER}{child}")]);
            assert!(check(&raw).is_err());
        }
        let shared = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\n--b--";
        assert_eq!(check(shared).unwrap().parts, 2);
    }

    #[test]
    fn rfc2231_boundaries_stay_literal_and_header_controls_fail_closed() {
        let raw = concat!(
            "Content-Type: multipart/mixed; boundary*0*=UTF-8''%3D%3Futf-8; ",
            "boundary*1*=%3FQ%3Fx%3F%3D\r\n\r\n",
            "--=?utf-8?Q?x?=\r\n\r\nbody\r\n--=?utf-8?Q?x?=--"
        );
        assert_eq!(check(raw).unwrap().parts, 2);
        assert!(check(&raw.replace("=?utf-8?Q?x?=", "x")).is_err());
        let outer = "Content-Type: message/global\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
        assert!(check(&format!("{outer}Subject: café\t東京\r\n\r\nok")).is_ok());
        for c in [
            '\0',
            '\x0c',
            '\x7f',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(check(&format!("{outer}Subject: a{c}b\r\n\r\nok")).is_err());
            assert!(check(&multipart("mixed", &format!("a{c}b"), &["\r\nx"])).is_err());
        }
        assert!(check("Content-Type: text/plain; name*=utf-8''a%C2%A0b\r\n\r\nx").is_err());
    }

    #[test]
    fn results_do_not_expose_message_content() {
        let good = "\r\nSubject: private-header\r\n\r\nprivate-body";
        let report = check(&multipart("digest", "private-boundary", &[good])).unwrap();
        let error = check(&multipart(
            "digest",
            "private-boundary",
            &[good, "private-invalid"],
        ))
        .unwrap_err();
        assert!(!format!("{report:?} {error:?} {error}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x822d_16e5),
            ..ProptestConfig::default()
        })]

        #[test]
        fn validated_leaf_sizes_match_the_decoder(
            bytes in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            for (token, encoding) in [
                ("base64", crate::TransferEncoding::Base64),
                ("quoted-printable", crate::TransferEncoding::QuotedPrintable),
            ] {
                let mut raw = format!("Content-Transfer-Encoding: {token}\r\n\r\n").into_bytes();
                let encoded = encoding.encode(&bytes);
                raw.extend_from_slice(&encoded);
                let report = inspect(&raw, Policy::default()).unwrap();
                let decoded = encoding.decode(&encoded).unwrap();
                prop_assert_eq!(report.decoded_bytes, decoded.len() as u64);
            }
        }
    }

    #[test]
    fn headerless_shortcut_is_rejected_for_root_and_nested_messages() {
        assert!(inspect(b"\r\nSubject: x\r\n\r\ny", Policy::default()).is_err());
        let wrapper = "Content-Type: message/rfc822\r\n\r\n";
        let nested = format!("{wrapper}\r\n{wrapper}Subject: deep\r\n\r\nx");
        assert!(inspect(nested.as_bytes(), Policy::default()).is_err());
    }
}
