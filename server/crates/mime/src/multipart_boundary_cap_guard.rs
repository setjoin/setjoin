//! Strict RFC 2046 §5.1.1 preflight for one complete multipart entity.
//! Names are case-sensitive and scoped to the active path. Every container
//! needs a part and exactly one unpadded close. This profile allows preambles
//! but no epilogue. Only aggregate counts and fixed errors leave the parser.
#![forbid(unsafe_code)]

use crate::content_type_param_guard::validate_content_type;
use crate::header_folding_abuse_guard as headers;
use crate::nested_multipart_depth_guard::Policy as MimeLimits;

pub const MAX_BOUNDARY_BYTES: usize = 70;

/// Inclusive, positive limits. A completed sibling releases its depth slot
/// but never refunds its declaration or part count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    pub max_boundaries: usize,
    pub max_depth: usize,
    pub max_parts: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: MimeLimits::MAX.max_wire_bytes,
        max_boundaries: MimeLimits::MAX.max_parts,
        max_depth: MimeLimits::MAX.max_depth,
        max_parts: MimeLimits::MAX.max_parts,
    };

    fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        if !(1..=max.max_wire_bytes).contains(&self.max_wire_bytes)
            || !(1..=max.max_boundaries).contains(&self.max_boundaries)
            || !(1..=max.max_depth).contains(&self.max_depth)
            || !(1..=max.max_parts).contains(&self.max_parts)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_boundaries: 1024,
            max_parts: 1024,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Multipart declarations, including the root.
    pub boundaries: usize,
    /// Opening delimiter lines, including separators between siblings.
    pub parts: usize,
    pub closings: usize,
    /// Peak number of simultaneously active boundaries.
    pub depth: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    WireLimit,
    BoundaryLimit,
    DepthLimit,
    PartLimit,
    InvalidHeaders,
    InvalidContentType,
    EncodedContainer,
    InvalidBoundary,
    DuplicateBoundary,
    PrefixCollision,
    InvalidDelimiter,
    MissingOpening,
    MissingClosing,
    TrailingData,
    Allocation,
    Overflow,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME boundary validation failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Validate the unquoted parameter bytes verbatim, without the delimiter's
/// two leading hyphens. RFC 2046 permits SP anywhere except the final byte.
pub fn validate_boundary(value: &[u8]) -> Result<(), Error> {
    if !(1..=MAX_BOUNDARY_BYTES).contains(&value.len())
        || value.ends_with(b" ")
        || !value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(b))
    {
        return Err(Error::InvalidBoundary);
    }
    Ok(())
}

struct Frame {
    boundary: Vec<u8>,
    digest: bool,
    opened: bool,
}

fn increment(n: usize) -> Result<usize, Error> {
    n.checked_add(1).ok_or(Error::Overflow)
}

fn enter(
    stack: &mut Vec<Frame>,
    frame: Frame,
    report: &mut Report,
    policy: Policy,
) -> Result<(), Error> {
    let count = increment(report.boundaries)?;
    let depth = increment(stack.len())?;
    if count > policy.max_boundaries {
        return Err(Error::BoundaryLimit);
    }
    if depth > policy.max_depth {
        return Err(Error::DepthLimit);
    }
    for ancestor in stack.iter() {
        if ancestor.boundary == frame.boundary {
            return Err(Error::DuplicateBoundary);
        }
        if ancestor.boundary.starts_with(&frame.boundary)
            || frame.boundary.starts_with(&ancestor.boundary)
        {
            return Err(Error::PrefixCollision);
        }
    }
    stack.try_reserve(1).map_err(|_| Error::Allocation)?;
    stack.push(frame);
    report.boundaries = count;
    report.depth = report.depth.max(depth);
    Ok(())
}

/// Inspect raw headers and body before walking any parts. Delimiters must
/// start a CRLF-framed line. The last close may end directly at EOF.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    policy.validate()?;
    if raw.len() > policy.max_wire_bytes {
        return Err(Error::WireLimit);
    }
    let mut report = Report::default();
    let mut stack = Vec::new();
    let (root, mut body) = entity(raw, false, &stack)?;
    enter(
        &mut stack,
        root.ok_or(Error::InvalidBoundary)?,
        &mut report,
        policy,
    )?;

    let mut after_close = false;
    let mut anchored = true;
    while !body.is_empty() {
        let wire = body
            .split_inclusive(|&b| b == b'\n')
            .next()
            .ok_or(Error::InvalidDelimiter)?;
        body = body.get(wire.len()..).ok_or(Error::InvalidDelimiter)?;
        let line = wire.strip_suffix(b"\r\n");
        let (current, ancestors) = stack.split_last_mut().ok_or(Error::TrailingData)?;
        let candidate = line.unwrap_or(wire).strip_prefix(b"--");
        let Some(tail) = candidate.and_then(|s| s.strip_prefix(current.boundary.as_slice())) else {
            if after_close {
                return Err(Error::TrailingData);
            }
            if candidate.is_some_and(|s| matches_active(s, ancestors)) {
                return Err(Error::MissingClosing);
            }
            // Keep leaf bytes opaque, but never promote a bare LF into a
            // legal anchor for a subsequent delimiter.
            anchored = line.is_some();
            continue;
        };
        if !anchored {
            return Err(Error::InvalidDelimiter);
        }
        if tail == b"--" {
            if !current.opened {
                return Err(Error::MissingOpening);
            }
            report.closings = increment(report.closings)?;
            stack.pop();
            // The parent delimiter can own a separate leading CRLF when
            // the child close already had its own terminating CRLF.
            if !stack.is_empty() {
                body = body.strip_prefix(b"\r\n").unwrap_or(body);
            }
            after_close = true;
            continue;
        }
        // Opening lines may carry RFC transport padding only.
        if line.is_none()
            || wire.len() > headers::MAX_LINE_BYTES + 2
            || !tail.iter().all(|b| matches!(b, b' ' | b'\t'))
        {
            return Err(Error::InvalidDelimiter);
        }
        let parts = increment(report.parts)?;
        if parts > policy.max_parts {
            return Err(Error::PartLimit);
        }
        let digest = current.digest;
        current.opened = true;
        report.parts = parts;
        after_close = false;
        let (child, rest) = entity(body, digest, &stack)?;
        body = rest;
        if let Some(frame) = child {
            enter(&mut stack, frame, &mut report, policy)?;
        }
    }
    if !stack.is_empty() || report.closings != report.boundaries {
        return Err(Error::MissingClosing);
    }
    Ok(report)
}

fn matches_active(candidate: &[u8], stack: &[Frame]) -> bool {
    stack.iter().any(|f| candidate.starts_with(&f.boundary))
}

// Consume headers only. Follow identity-encoded message wrappers so they
// cannot hide a multipart declaration from the active ancestor checks.
fn entity<'a>(
    mut raw: &'a [u8],
    mut digest_part: bool,
    stack: &[Frame],
) -> Result<(Option<Frame>, &'a [u8]), Error> {
    for _ in 0..=MimeLimits::MAX.max_message_depth {
        let (block, body) = header_block(raw, stack)?;
        let content = field_pair(block, "Content-Type")?;
        let default = if digest_part {
            "message/rfc822"
        } else {
            "text/plain"
        };
        let value = content
            .as_ref()
            .map(|(literal, _)| literal.as_str())
            .unwrap_or(default)
            .as_bytes();
        validate_content_type(value).map_err(|_| Error::InvalidContentType)?;
        let (kind, mut params) =
            crate::parse_media_type(value).map_err(|_| Error::InvalidContentType)?;
        let multipart = kind.starts_with(b"multipart/");
        if !multipart && !matches!(kind.as_slice(), b"message/rfc822" | b"message/global") {
            return Ok((None, body));
        }
        if let Some(encoding) = field_pair(block, "Content-Transfer-Encoding")? {
            let token = encoding.0.trim_ascii();
            if !["7bit", "8bit", "binary"]
                .iter()
                .any(|s| token.eq_ignore_ascii_case(s))
            {
                return Err(Error::EncodedContainer);
            }
        }
        if multipart {
            let boundary = params
                .remove(b"boundary".as_slice())
                .ok_or(Error::InvalidBoundary)?;
            validate_boundary(&boundary)?;
            if let Some((_, collapsed)) = content.as_ref() {
                let (_, mut collapsed_params) =
                    crate::parse_media_type(collapsed.as_bytes())
                        .map_err(|_| Error::InvalidBoundary)?;
                if collapsed_params
                    .remove(b"boundary".as_slice())
                    .as_deref()
                    != Some(boundary.as_slice())
                {
                    return Err(Error::InvalidBoundary);
                }
            }
            let frame = Frame {
                boundary,
                digest: kind == b"multipart/digest",
                opened: false,
            };
            return Ok((Some(frame), body));
        }
        digest_part = false;
        raw = body;
    }
    Err(Error::DepthLimit)
}

fn header_block<'a>(raw: &'a [u8], stack: &[Frame]) -> Result<(&'a str, &'a [u8]), Error> {
    // A part with default headers starts directly with its blank separator.
    if let Some(body) = raw.strip_prefix(b"\r\n") {
        return Ok(("", body));
    }
    headers::validate_headers(raw).map_err(|_| Error::InvalidHeaders)?;
    let end = crate::bytes::find(raw, b"\r\n\r\n").ok_or(Error::InvalidHeaders)?;
    let (block, rest) = raw.split_at_checked(end).ok_or(Error::InvalidHeaders)?;
    let block = std::str::from_utf8(block).map_err(|_| Error::InvalidHeaders)?;
    // Even a syntactically legal field name can start with a delimiter.
    if block.split("\r\n").any(|line| {
        line.as_bytes()
            .strip_prefix(b"--")
            .is_some_and(|s| matches_active(s, stack))
    }) {
        return Err(Error::InvalidDelimiter);
    }
    Ok((
        block,
        rest.strip_prefix(b"\r\n\r\n")
            .ok_or(Error::InvalidHeaders)?,
    ))
}

// The header guard proved singleton uniqueness and the field byte limit.
// Return both literal RFC 5322 unfolding and setjoin_mime::unfold_headers-style
// collapsed unfolding so parser differentials inside quoted boundaries fail closed.
fn field_pair(block: &str, wanted: &str) -> Result<Option<(String, String)>, Error> {
    let mut lines = block.split("\r\n");
    while let Some(line) = lines.next() {
        let Some((name, first)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case(wanted) {
            let mut literal = String::new();
            literal
                .try_reserve(first.len())
                .map_err(|_| Error::Allocation)?;
            literal.push_str(first);
            let mut collapsed = String::new();
            collapsed
                .try_reserve(first.len())
                .map_err(|_| Error::Allocation)?;
            collapsed.push_str(first);
            for part in lines.take_while(|s| s.starts_with([' ', '\t'])) {
                literal
                    .try_reserve(part.len())
                    .map_err(|_| Error::Allocation)?;
                literal.push_str(part);
                let trimmed = part.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\x0c' | '\r'));
                collapsed
                    .try_reserve(1usize.checked_add(trimmed.len()).ok_or(Error::Overflow)?)
                    .map_err(|_| Error::Allocation)?;
                collapsed.push(' ');
                collapsed.push_str(trimmed);
            }
            return Ok(Some((literal, collapsed)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn message(name: &str, parts: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/mixed; boundary=\"{name}\"\r\n\r\n");
        for part in parts {
            raw.push_str(&format!("--{name}\r\n{part}\r\n"));
        }
        raw.push_str(&format!("--{name}--"));
        raw
    }

    fn check(raw: &str) -> Result<Report, Error> {
        inspect(raw.as_bytes(), Policy::default())
    }

    #[test]
    fn exact_grammar_and_length_in_octets() {
        for byte in 0..=u8::MAX {
            let allowed = byte.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&byte);
            assert_eq!(validate_boundary(&[byte]).is_ok(), allowed);
            assert_eq!(
                validate_boundary(&[b'a', byte, b'b']).is_ok(),
                allowed || byte == b' '
            );
        }
        for valid in ["-", "  a", "a  b", "'()+_,-./:=? 0aZ", &"x".repeat(70)] {
            assert!(check(&message(valid, &["\r\nbody"])).is_ok());
        }
        for bad in ["", " ", "b ", "b\r\nx", "b\x0c", &"x".repeat(71)] {
            assert_eq!(validate_boundary(bad.as_bytes()), Err(InvalidBoundary));
            assert!(check(&message(bad, &["\r\n"])).is_err());
        }
        for hidden in [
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
            let name = format!("a{hidden}z");
            assert_eq!(validate_boundary(name.as_bytes()), Err(InvalidBoundary));
        }
    }

    #[test]
    fn folded_and_extended_declarations_preserve_exact_bytes() {
        let raw = concat!(
            "Content-Type:\tMultipart/Mixed;\r\n\tBOUNDARY=\"A  b\"\r\n\r\n",
            "preamble\r\n--A  b \t\r\n\r\nmid--A  b--\r\n--A  b--\r\n"
        );
        assert!(check(raw).is_ok());
        let header_end = crate::bytes::find(raw.as_bytes(), b"\r\n\r\n").unwrap();
        let ct = crate::header_value(&raw.as_bytes()[..header_end], b"content-type").unwrap();
        let (_, crate_params) = crate::parse_media_type(&ct).unwrap();
        assert_eq!(crate_params.get(b"boundary".as_slice()).map(Vec::as_slice), Some(b"A  b".as_slice()));
        assert!(check(&raw.replace("--A  b", "--A b")).is_err());
        // Reject folds inside quoted boundary values that unfold differently in setjoin_mime::unfold_headers.
        for folded_diff in [
            concat!(
                "Content-Type:\tMultipart/Mixed;\r\n\tBOUNDARY=\"A\r\n  b\"\r\n\r\n",
                "preamble\r\n--A  b \t\r\n\r\nmid--A  b--\r\n--A  b--\r\n"
            ),
            concat!(
                "Content-Type: multipart/mixed; boundary=\"A\r\n b \r\n c\"\r\n\r\n",
                "--A b  c\r\n\r\nbody\r\n--A b  c--"
            ),
            concat!(
                "Content-Type: multipart/mixed; boundary=\"A\r\n\tb\"\r\n\r\n",
                "--A\tb\r\n\r\nbody\r\n--A\tb--"
            ),
        ] {
            assert_eq!(check(folded_diff), Err(InvalidBoundary));
        }
        let extended = concat!(
            "Content-Type: multipart/mixed; boundary*=UTF-8''%3D%3Futf-8%3FQ%3Fx%3F%3D\r\n\r\n",
            "--=?utf-8?Q?x?=\r\n\r\nbody\r\n--=?utf-8?Q?x?=--"
        );
        assert!(check(extended).is_ok());
        assert!(check(&extended.replace("=?utf-8?Q?x?=", "x")).is_err());
        for params in [
            "",
            "; boundary=x; BOUNDARY=x",
            "; boundary=x; boundary*=UTF-8''y",
            "; boundary=\"x\tz\"",
            "; boundary*=UTF-8''x%20",
            "; boundary*=UTF-8''x%0C",
            "; boundary=x\r\nContent-Type: multipart/mixed; boundary=y",
            "; boundary=x\r\nContent-Transfer-Encoding: base64",
        ] {
            let raw = format!("Content-Type: multipart/mixed{params}\r\n\r\n--x\r\n\r\nx\r\n--x--");
            assert!(check(&raw).is_err());
        }
    }

    #[test]
    fn checks_both_prefix_directions_against_every_active_ancestor() {
        for (name, error) in [
            ("root", DuplicateBoundary),
            ("root-extra", PrefixCollision),
            ("root--", PrefixCollision),
            ("roo", PrefixCollision),
        ] {
            let child = message(name, &["\r\nleaf"]);
            let middle = message("middle", &[&child]);
            assert_eq!(check(&message("root", &[&middle])), Err(error));
        }
        let child = message("Root", &["\r\nleaf"]);
        let sibling = message("Root-extra", &["\r\nleaf"]);
        let raw = message("root", &[&child, &sibling, &child]);
        assert_eq!(
            check(&raw),
            Ok(Report {
                boundaries: 4,
                parts: 6,
                closings: 4,
                depth: 2,
            })
        );
    }

    #[test]
    fn require_one_exact_close_after_at_least_one_opener() {
        let header = "Content-Type: multipart/mixed; boundary=x\r\n\r\n";
        for body in [
            "",
            "--x--",
            "--x\r\n\r\nunterminated",
            "--x\r\n\r\nbody--x--",
            "--x\r\n\r\nbody\n--x--",
            "--x\r\n\r\nbody\r\n--X--",
            "--x\n\r\nbody\r\n--x--",
            "--xjunk\r\n\r\nbody\r\n--x--",
            "--x\r\n--x--",
            "--x\r\n--x: hidden\r\n\r\nbody\r\n--x--",
            "--x\r\n\r\nbody\r\n--x--junk\r\n--x--",
            "--x\r\n\r\nbody\r\n--x--\r\n--x--",
            "--x\r\n\r\nbody\r\n--x--\r\n--x\r\n\r\nmore\r\n--x--",
        ] {
            assert!(check(&format!("{header}{body}")).is_err());
        }
        let good = message("x", &["\r\nfirst", "\r\nsecond"]);
        assert_eq!(check(&good).unwrap().parts, 2);
        assert!(check(&format!("{good}\r\n")).is_ok());
        for junk in [
            "-", " ", "\t", "\0", "\r", "\n", "junk", "\r\njunk", "\r\n\r\n",
        ] {
            assert!(check(&format!("{good}{junk}")).is_err());
        }
    }

    #[test]
    fn closures_must_match_the_innermost_frame() {
        let inner = message("child", &["\r\nleaf"]);
        let raw = message("parent", &[&inner]);
        for suffix in ["", "\r\n"] {
            assert!(check(&raw.replace("--child--", &format!("--child--{suffix}"))).is_ok());
        }
        for broken in [
            raw.replace("--child--", "--parent--"),
            raw.replace("--child--", "--child--\r\n--child--"),
            raw.replace("--child--", "--child--\r\nhidden"),
            raw.replace("--parent--", ""),
            raw.replace("--child--", "--parent\r\n\r\nleaf"),
        ] {
            assert!(check(&broken).is_err());
        }
    }

    #[test]
    fn digest_and_message_wrappers_cannot_hide_collisions() {
        let inner = message("outer2", &["\r\nleaf"]);
        let digest = format!(
            "Content-Type: multipart/digest; boundary=outer\r\n\r\n--outer\r\n\r\n{inner}\r\n--outer--"
        );
        assert_eq!(check(&digest), Err(PrefixCollision));
        let wrapped = format!("Content-Type: message/rfc822\r\n\r\n{inner}");
        assert_eq!(check(&message("outer", &[&wrapped])), Err(PrefixCollision));
    }

    #[test]
    fn cumulative_and_simultaneous_limits_are_independent() {
        let child = message("child", &["\r\nleaf"]);
        let raw = message("outer", &[&child, &child]);
        let exact = Policy {
            max_wire_bytes: raw.len(),
            max_boundaries: 3,
            max_depth: 2,
            max_parts: 4,
        };
        assert!(inspect(raw.as_bytes(), exact).is_ok());
        for (policy, error) in [
            (
                Policy {
                    max_wire_bytes: raw.len() - 1,
                    ..exact
                },
                WireLimit,
            ),
            (
                Policy {
                    max_boundaries: 2,
                    ..exact
                },
                BoundaryLimit,
            ),
            (
                Policy {
                    max_depth: 1,
                    ..exact
                },
                DepthLimit,
            ),
            (
                Policy {
                    max_parts: 3,
                    ..exact
                },
                PartLimit,
            ),
        ] {
            assert_eq!(inspect(raw.as_bytes(), policy), Err(error));
        }
        let mut deep = "\r\nleaf".to_owned();
        for level in 0..Policy::MAX.max_depth {
            deep = message(&format!("b{level:02}"), &[&deep]);
        }
        assert_eq!(check(&deep).unwrap().depth, Policy::MAX.max_depth);
        assert_eq!(check(&message("z", &[&deep])), Err(DepthLimit));
    }

    #[test]
    fn invalid_limits_precede_input_and_never_clamp() {
        let max = Policy::MAX;
        for policy in [
            Policy {
                max_wire_bytes: 0,
                ..max
            },
            Policy {
                max_wire_bytes: max.max_wire_bytes + 1,
                ..max
            },
            Policy {
                max_depth: 0,
                ..max
            },
            Policy {
                max_depth: max.max_depth + 1,
                ..max
            },
            Policy {
                max_parts: 0,
                ..max
            },
            Policy {
                max_parts: max.max_parts + 1,
                ..max
            },
            Policy {
                max_boundaries: 0,
                ..max
            },
            Policy {
                max_boundaries: max.max_boundaries + 1,
                ..max
            },
        ] {
            assert_eq!(inspect(b"bad", policy), Err(InvalidPolicy));
        }
        assert_eq!(increment(usize::MAX), Err(Overflow));
    }

    #[test]
    fn diagnostics_include_only_counts_and_fixed_reasons() {
        let raw = message("private-marker", &["\r\nprivate-body"]);
        let report = check(&raw).unwrap();
        let error = check(&format!("{raw}private-junk")).unwrap_err();
        assert!(!format!("{report:?} {error:?} {error}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_2046_0000_5101),
            ..ProptestConfig::default()
        })]

        #[test]
        fn no_suffix_can_extend_a_completed_message(
            name in "[a-zA-Z0-9_-]{1,70}",
            suffix in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let mut raw = message(&name, &["\r\nbody"]).into_bytes();
            raw.extend_from_slice(&suffix);
            prop_assert_eq!(inspect(&raw, Policy::MAX).is_ok(), suffix.is_empty() || suffix == b"\r\n");
        }
    }
}
