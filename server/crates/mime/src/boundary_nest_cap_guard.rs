//! Structural preflight for one complete MIME message. Inspect declarations
//! before scanning for delimiters, so an outer prefix cannot hide a child.
//! Leaf payloads stay opaque. Only counts and fixed error categories escape.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::header_folding_abuse_guard as headers;
use crate::nested_multipart_depth_guard::Policy as MimePolicy;
use crate::{content_type_param_guard, parse_media_type, TransferEncoding};

pub const MAX_BOUNDARY_BYTES: usize = 70;

/// Inclusive limits. Zero and values above [Policy::MAX] are invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_depth: usize,
    pub max_parts: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_depth: MimePolicy::MAX.max_depth,
        max_parts: MimePolicy::MAX.max_parts,
    };
}

impl Default for Policy {
    fn default() -> Self {
        let limits = MimePolicy::default();
        Self {
            max_depth: limits.max_depth,
            max_parts: limits.max_parts,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Deepest entity. The root is at depth zero.
    pub depth: usize,
    /// Includes the root, multipart containers and encapsulated messages.
    pub parts: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    WireLimit,
    DepthLimit,
    PartLimit,
    InvalidHeaders,
    InvalidMediaType,
    InvalidTransfer,
    InvalidBoundary,
    DuplicateBoundary,
    PrefixCollision,
    InvalidMultipart,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME boundary preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check the exact parameter value after MIME parameter parsing. Use the
/// RFC 2046 §5.1.1 bcharsnospace subset at every position, without trimming.
pub fn validate_boundary(value: &[u8]) -> Result<(), Error> {
    if !(1..=MAX_BOUNDARY_BYTES).contains(&value.len())
        || !value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(b))
    {
        return Err(Error::InvalidBoundary);
    }
    Ok(())
}

struct Frame {
    boundary: Vec<u8>,
    child_depth: usize,
    digest: bool,
    started: bool,
}

#[derive(Default)]
struct Boundaries {
    active: Vec<Frame>,
    closed: HashSet<Vec<u8>>,
}

impl Boundaries {
    fn matches_active(&self, candidate: &[u8]) -> bool {
        self.active
            .iter()
            .any(|f| candidate.starts_with(&f.boundary))
    }

    fn enter(&mut self, boundary: Vec<u8>, child_depth: usize, digest: bool) -> Result<(), Error> {
        validate_boundary(&boundary)?;
        if self.closed.contains(&boundary) {
            return Err(Error::DuplicateBoundary);
        }
        for ancestor in &self.active {
            if boundary == ancestor.boundary {
                return Err(Error::DuplicateBoundary);
            }
            if boundary.starts_with(&ancestor.boundary) || ancestor.boundary.starts_with(&boundary)
            {
                return Err(Error::PrefixCollision);
            }
        }
        self.active.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.active.push(Frame {
            boundary,
            child_depth,
            digest,
            started: false,
        });
        Ok(())
    }

    // Skip payload, preamble and epilogue. A delimiter for an outer frame
    // cannot implicitly close a truncated child.
    fn next_child<'a>(
        &mut self,
        lines: &mut impl Iterator<Item = Line<'a>>,
        ending: &[u8],
    ) -> Result<Option<(usize, bool)>, Error> {
        if self.active.is_empty() {
            return Ok(None);
        }
        let mut previous = ending;
        let mut epilogue: Option<Vec<u8>> = None;
        for (text, eol) in lines {
            let anchored = previous == ending;
            previous = eol;
            let Some(candidate) = text.strip_prefix(b"--") else {
                continue;
            };
            // Reject additional delimiters in this container's epilogue.
            // Once a parent delimiter arrives, only name reuse is forbidden.
            if epilogue
                .as_ref()
                .is_some_and(|name| candidate.starts_with(name))
            {
                return Err(Error::InvalidMultipart);
            }
            let Some((frame, tail)) = self.active.last_mut().and_then(|frame| {
                let tail = candidate.strip_prefix(frame.boundary.as_slice())?;
                Some((frame, tail))
            }) else {
                if self.matches_active(candidate) {
                    return Err(Error::InvalidMultipart);
                }
                continue;
            };
            let close = match trim_padding(tail) {
                b"" => false,
                b"--" => true,
                _ => return Err(Error::InvalidMultipart),
            };
            if !anchored || (eol != ending && !(close && eol.is_empty())) {
                return Err(Error::InvalidMultipart);
            }
            if let Some(name) = epilogue.take() {
                self.closed.try_reserve(1).map_err(|_| Error::Allocation)?;
                self.closed.insert(name);
            }
            if !close {
                frame.started = true;
                return Ok(Some((frame.child_depth, frame.digest)));
            }
            if !frame.started {
                return Err(Error::InvalidMultipart);
            }
            let frame = self.active.pop().ok_or(Error::InvalidMultipart)?;
            epilogue = Some(frame.boundary);
        }
        if self.active.is_empty() {
            Ok(None)
        } else {
            Err(Error::InvalidMultipart)
        }
    }
}

fn trim_padding(mut bytes: &[u8]) -> &[u8] {
    while let Some((b' ' | b'\t', rest)) = bytes.split_last() {
        bytes = rest;
    }
    bytes
}

type Line<'a> = (&'a [u8], &'a [u8]);

fn split_line(wire: &[u8]) -> Line<'_> {
    if let Some(text) = wire.strip_suffix(b"\r\n") {
        (text, b"\r\n")
    } else if let Some(text) = wire.strip_suffix(b"\n") {
        (text, b"\n")
    } else {
        (wire, b"")
    }
}

#[derive(Default)]
struct Fields {
    content: Option<Vec<u8>>,
    transfer: Option<Vec<u8>>,
}

fn read_fields<'a>(
    lines: &mut impl Iterator<Item = Line<'a>>,
    ending: &[u8],
    boundaries: &Boundaries,
) -> Result<Fields, Error> {
    let mut fields = Fields::default();
    let mut current: Option<&mut Vec<u8>> = None;
    let mut remaining = headers::MAX_HEADER_BYTES;
    let mut fields_left = headers::MAX_FIELDS;
    let mut field_left = 0usize;
    for (text, eol) in lines {
        if eol.is_empty() || eol != ending || text.len() > headers::MAX_LINE_BYTES {
            return Err(Error::InvalidHeaders);
        }
        if text.is_empty() {
            return Ok(fields);
        }
        // A delimiter containing ':' could otherwise pass as a field.
        if text
            .strip_prefix(b"--")
            .is_some_and(|s| boundaries.matches_active(s))
        {
            return Err(Error::InvalidMultipart);
        }
        let size = text
            .len()
            .checked_add(eol.len())
            .ok_or(Error::InvalidHeaders)?;
        remaining = remaining.checked_sub(size).ok_or(Error::InvalidHeaders)?;
        let line = std::str::from_utf8(text).map_err(|_| Error::InvalidHeaders)?;
        headers::validate_unfolded_value(line).map_err(|_| Error::InvalidHeaders)?;
        let value = if line.starts_with([' ', '\t']) {
            let rest = line.trim_start();
            if rest.is_empty()
                || rest.split_once(':').is_some_and(|(name, _)| {
                    name.trim_end().eq_ignore_ascii_case("Content-Type")
                        || name
                            .trim_end()
                            .eq_ignore_ascii_case("Content-Transfer-Encoding")
                })
            {
                return Err(Error::InvalidHeaders);
            }
            line
        } else {
            fields_left = fields_left.checked_sub(1).ok_or(Error::InvalidHeaders)?;
            field_left = headers::MAX_FIELD_BYTES;
            let (name, value) = line.split_once(':').ok_or(Error::InvalidHeaders)?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Error::InvalidHeaders);
            }
            let slot = if name.eq_ignore_ascii_case("Content-Type") {
                Some(&mut fields.content)
            } else if name.eq_ignore_ascii_case("Content-Transfer-Encoding") {
                Some(&mut fields.transfer)
            } else {
                None
            };
            current = match slot {
                Some(field) if field.is_some() => return Err(Error::InvalidHeaders),
                Some(field) => Some(field.insert(Vec::new())),
                None => None,
            };
            value
        };
        field_left = field_left.checked_sub(size).ok_or(Error::InvalidHeaders)?;
        if let Some(ref mut buf) = current {
            buf.try_reserve(value.len())
                .map_err(|_| Error::Allocation)?;
            buf.extend_from_slice(value.as_bytes());
        }
    }
    Err(Error::InvalidHeaders)
}

/// Check one wire message, using consistent CRLF or LF framing. Boundaries
/// are case-sensitive and unique across the message. Only active ancestors
/// restrict prefixes. Encapsulated messages share the same depth and count.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    if !(1..=Policy::MAX.max_depth).contains(&policy.max_depth)
        || !(1..=Policy::MAX.max_parts).contains(&policy.max_parts)
    {
        return Err(Error::InvalidPolicy);
    }
    if raw.len() > MimePolicy::MAX.max_wire_bytes {
        return Err(Error::WireLimit);
    }
    let mut lines = raw
        .split_inclusive(|&b| b == b'\n')
        .map(split_line)
        .peekable();
    let ending = lines.peek().ok_or(Error::InvalidHeaders)?.1;
    let mut boundaries = Boundaries::default();
    let mut report = Report::default();
    let mut next = Some((0usize, false));
    while let Some((depth, digest_child)) = next {
        report.parts = report
            .parts
            .checked_add(1)
            .filter(|&n| n <= policy.max_parts)
            .ok_or(Error::PartLimit)?;
        report.depth = report.depth.max(depth);
        let fields = read_fields(&mut lines, ending, &boundaries)?;
        let default = if digest_child {
            b"message/rfc822".as_slice()
        } else {
            b"text/plain"
        };
        let content = fields.content.as_deref().unwrap_or(default);
        content_type_param_guard::validate_content_type(content).map_err(|e| match e {
            content_type_param_guard::Error::Allocation => Error::Allocation,
            _ => Error::InvalidMediaType,
        })?;
        // Use the same RFC 2231 assembly as the walker. Never decode a
        // parameter again as an RFC 2047 encoded word.
        let (kind, mut params) = parse_media_type(content).map_err(|_| Error::InvalidMediaType)?;
        let multipart = kind.starts_with(b"multipart/");
        let message = matches!(kind.as_slice(), b"message/rfc822" | b"message/global");
        if !multipart && params.contains_key(b"boundary".as_slice()) {
            return Err(Error::InvalidBoundary);
        }
        if multipart || message {
            if let Some(encoding) = fields.transfer {
                if encoding.trim_ascii().is_empty()
                    || TransferEncoding::parse(&encoding) != Ok(TransferEncoding::Identity)
                {
                    return Err(Error::InvalidTransfer);
                }
            }
            let child_depth = depth
                .checked_add(1)
                .filter(|&d| d <= policy.max_depth)
                .ok_or(Error::DepthLimit)?;
            if message {
                next = Some((child_depth, false));
                continue;
            }
            let boundary = params
                .remove(b"boundary".as_slice())
                .ok_or(Error::InvalidBoundary)?;
            boundaries.enter(boundary, child_depth, kind == b"multipart/digest")?;
        }
        next = boundaries.next_child(&mut lines, ending)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn multipart(name: &str, parts: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/mixed; boundary=\"{name}\"\n\n");
        for part in parts {
            raw.push_str(&format!("--{name}\n{part}\n"));
        }
        raw.push_str(&format!("--{name}--"));
        raw
    }

    fn check(raw: &str) -> Result<Report, Error> {
        inspect(raw.as_bytes(), Policy::default())
    }

    #[test]
    fn exact_alphabet_and_length_without_normalization() {
        let allowed = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'()+_,-./:=?";
        for byte in 0..=u8::MAX {
            assert_eq!(validate_boundary(&[byte]).is_ok(), allowed.contains(&byte));
        }
        for name in ["a", "'()+_,-./:=?0Az", &"x".repeat(70)] {
            assert_eq!(
                check(&multipart(name, &["\n"])),
                Ok(Report { parts: 2, depth: 1 })
            );
        }
        for name in [
            "",
            " x",
            "x ",
            "a b",
            "x\ty",
            "x\r\n",
            "x\x0c",
            "x\u{202e}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e0fff}",
            &"x".repeat(71),
        ] {
            assert_eq!(validate_boundary(name.as_bytes()), Err(InvalidBoundary));
            assert!(check(&multipart(name, &["\nbody"])).is_err());
        }
    }

    #[test]
    fn rejects_duplicates_and_both_prefix_directions_at_any_distance() {
        for (outer, inner, error) in [
            ("abc", "abc", DuplicateBoundary),
            ("abc", "abcdef", PrefixCollision),
            ("abcdef", "abc", PrefixCollision),
            ("abc", "abc--", PrefixCollision),
        ] {
            let child = multipart(inner, &["\nbody"]);
            assert_eq!(check(&multipart(outer, &[&child])), Err(error));
            let wrapper = format!("Content-Type: message/global\n\n{child}");
            let middle = multipart("middle", &[&wrapper]);
            assert_eq!(check(&multipart(outer, &[&middle])), Err(error));
        }
    }

    #[test]
    fn sibling_prefixes_are_independent_but_names_remain_unique() {
        let first = multipart("abc", &["\n"]);
        let second = multipart("abcd", &["\n"]);
        assert_eq!(
            check(&multipart("root", &[&first, &first])),
            Err(DuplicateBoundary)
        );
        assert_eq!(
            check(&multipart("ABC", &[&first, &second])),
            Ok(Report { depth: 2, parts: 5 })
        );
        assert!(check(&multipart("abd", &[&first])).is_ok());
        assert!(check(&multipart("root", &[&first, "\nbody\n--abc--"])).is_ok());
        let repeated = format!("{first}\n--abc--junk");
        assert_eq!(
            check(&multipart("root", &[&repeated])),
            Err(InvalidMultipart)
        );
    }

    #[test]
    fn validates_effective_parameters_once_and_preserves_transport_padding() {
        let raw = concat!(
            "Content-Type:\tMultipart/Mixed;\r\n\tboundary=\"A:B\"\r\n\r\n",
            "preamble\r\n--A:B \t\r\nSubject: x\ty\r\n\r\nbody\r\n--A:B--\t\r\nepilogue"
        );
        assert_eq!(check(raw), Ok(Report { parts: 2, depth: 1 }));
        let field = "Content-Type: multipart/mixed; boundary*0*=UTF-8''%61; boundary*1=bc";
        let child = format!("{field}\n\n--abc\n\nbody\n--abc--");
        assert!(check(&child).is_ok());
        assert_eq!(check(&multipart("abcdef", &[&child])), Err(PrefixCollision));
        let literal = "Content-Type: multipart/mixed; boundary*=utf-8''%3D%3FUTF-8%3FQ%3Fx%3F%3D";
        assert!(check(&format!(
            "{literal}\n\n--=?UTF-8?Q?x?=\n\nbody\n--=?UTF-8?Q?x?=--"
        ))
        .is_ok());
        assert!(check(&format!("{literal}\n\n--x\n\nbody\n--x--")).is_err());
    }

    #[test]
    fn invalid_policy_is_rejected_before_reading_the_message() {
        for max_depth in [0, Policy::MAX.max_depth + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"",
                    Policy {
                        max_depth,
                        ..Policy::MAX
                    }
                ),
                Err(InvalidPolicy)
            );
        }
        for max_parts in [0, Policy::MAX.max_parts + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"",
                    Policy {
                        max_parts,
                        ..Policy::MAX
                    }
                ),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn root_containers_and_empty_siblings_share_one_budget() {
        let policy = Policy {
            max_depth: 2,
            max_parts: 5,
        };
        assert_eq!(
            inspect(
                b"\nleaf",
                Policy {
                    max_parts: 1,
                    ..policy
                }
            ),
            Ok(Report { depth: 0, parts: 1 })
        );
        let inner = multipart("inner", &["\n", "\n"]);
        let raw = multipart("outer", &[&inner, "\n"]);
        assert_eq!(
            inspect(raw.as_bytes(), policy),
            Ok(Report { depth: 2, parts: 5 })
        );
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_parts: 4,
                    ..policy
                }
            ),
            Err(PartLimit)
        );
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_depth: 1,
                    ..policy
                }
            ),
            Err(DepthLimit)
        );
        let digest =
            b"Content-Type: multipart/digest; boundary=d\n\n--d\n\nSubject: x\n\nbody\n--d--";
        assert_eq!(inspect(digest, policy), Ok(Report { depth: 2, parts: 3 }));
        assert_eq!(
            inspect(
                digest,
                Policy {
                    max_parts: 2,
                    ..policy
                }
            ),
            Err(PartLimit)
        );
        assert_eq!(
            inspect(
                digest,
                Policy {
                    max_depth: 1,
                    ..policy
                }
            ),
            Err(DepthLimit)
        );
    }

    #[test]
    fn hard_limits_are_inclusive() {
        let mut raw = "\nleaf".to_owned();
        for level in 0..Policy::MAX.max_depth {
            raw = multipart(&format!("b{level:02}"), &[&raw]);
        }
        assert_eq!(
            inspect(raw.as_bytes(), Policy::MAX).unwrap().depth,
            Policy::MAX.max_depth
        );
        assert_eq!(
            inspect(multipart("extra", &[&raw]).as_bytes(), Policy::MAX),
            Err(DepthLimit)
        );
        let mut parts = vec!["\n"; Policy::MAX.max_parts - 1];
        assert_eq!(
            inspect(multipart("x", &parts).as_bytes(), Policy::MAX)
                .unwrap()
                .parts,
            Policy::MAX.max_parts
        );
        parts.push("\n");
        assert_eq!(
            inspect(multipart("x", &parts).as_bytes(), Policy::MAX),
            Err(PartLimit)
        );
    }

    #[test]
    fn refuses_ambiguous_headers_and_hidden_containers() {
        for fields in [
            "Content-Type: multipart/mixed",
            "Content-Type: text/plain; boundary=x",
            "Content-Type: multipart/mixed; boundary=x; BOUNDARY=x",
            "Content-Type: multipart/mixed; boundary=x; boundary*=utf-8''x",
            "Content-Type: multipart/mixed; boundary*=utf-8''x%20",
            "Content-Type: multipart/mixed; boundary=\"x\x0c\"",
            "Content-Type: text/plain\ncontent-type: multipart/mixed; boundary=x",
            "Subject: x\n\tContent-Type: multipart/mixed; boundary=x",
            "Content-Type: multipart/mixed; boundary=x\nContent-Transfer-Encoding: base64",
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable",
        ] {
            assert!(check(&format!("{fields}\n\n--x\n\nbody\n--x--")).is_err());
        }
    }

    #[test]
    fn never_accepts_truncated_or_ambiguous_framing() {
        for body in [
            "--x--",
            "--x\n\nbody",
            "--x\n\nbody\n--x--junk\n--x--",
            "--x\n\nbody\n--x--\n--x--",
            "--x\n\nbody\r\n--x--",
            "--x\n\nbody\n--x\nbad\n--x--",
            "--x\n\nbody\n--x--\n--x\n\nbody",
            "--x\nContent-Type: multipart/mixed; boundary=y\n\n--y\n\nbody\n--x--",
        ] {
            assert!(check(&format!(
                "Content-Type: multipart/mixed; boundary=x\n\n{body}"
            ))
            .is_err());
        }
        assert_eq!(
            check(&multipart("x:y", &["--x:y\n\nbody"])),
            Err(InvalidMultipart)
        );
    }

    #[test]
    fn reports_and_diagnostics_never_echo_message_data() {
        let leaf = "Subject: private-header\nContent-Disposition: attachment; filename=private-file\n\nprivate-body";
        let good = check(&multipart("private-boundary", &[leaf])).unwrap();
        let child = multipart("private", &[leaf]);
        let bad = check(&multipart("private-boundary", &[&child])).unwrap_err();
        assert!(!format!("{good:?} {bad:?} {bad}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_2046_0000_0069),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_octets_and_prefix_extensions(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
            name in "[A-Za-z0-9]{1,69}",
        ) {
            let _ = inspect(&bytes, Policy::MAX);
            let longer = format!("{name}-");
            let child = multipart(&longer, &["\n"]);
            prop_assert_eq!(check(&multipart(&name, &[&child])), Err(PrefixCollision));
            let child = multipart(&name, &["\n"]);
            prop_assert_eq!(check(&multipart(&longer, &[&child])), Err(PrefixCollision));
        }
    }
}
