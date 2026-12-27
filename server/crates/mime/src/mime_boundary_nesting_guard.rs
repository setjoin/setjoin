//! One-pass structural preflight for a complete MIME message. Read each
//! declaration before looking for its delimiters. Leaf bytes stay opaque.
//! Only aggregate counts and fixed error categories leave the guard.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard as headers;
use crate::nested_multipart_depth_guard::Policy as MimeLimits;
use crate::{content_type_param_guard, multipart_boundary_cap_guard, parse_media_type};

pub use multipart_boundary_cap_guard::MAX_BOUNDARY_BYTES;

/// Inclusive message-wide budgets. Wire, depth and part limits must be
/// positive. Zero preamble or epilogue bytes forbids that content entirely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    pub max_depth: usize,
    pub max_parts: usize,
    pub max_preamble_bytes: usize,
    pub max_epilogue_bytes: usize,
    /// Require an explicit closing delimiter for every multipart.
    pub strict: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: MimeLimits::MAX.max_wire_bytes,
        max_depth: 16,
        max_parts: MimeLimits::MAX.max_parts,
        max_preamble_bytes: 1 << 20,
        max_epilogue_bytes: 1 << 20,
        strict: true,
    };

    fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        if !(1..=max.max_wire_bytes).contains(&self.max_wire_bytes)
            || !(1..=max.max_depth).contains(&self.max_depth)
            || !(1..=max.max_parts).contains(&self.max_parts)
            || self.max_preamble_bytes > max.max_preamble_bytes
            || self.max_epilogue_bytes > max.max_epilogue_bytes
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
            max_preamble_bytes: 64 << 10,
            max_epilogue_bytes: 64 << 10,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Deepest entity, with the root at zero. Encapsulation also adds a level.
    pub depth: usize,
    /// Includes the root, multipart containers and encapsulated messages.
    pub parts: usize,
    /// Raw octets across all containers, excluding delimiter framing.
    pub preamble_bytes: usize,
    pub epilogue_bytes: usize,
    /// Nonzero only when strict mode is disabled.
    pub missing_closings: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    WireLimit,
    DepthLimit,
    PartLimit,
    PreambleLimit,
    EpilogueLimit,
    InvalidHeaders,
    InvalidContentType,
    EncodedContainer,
    InvalidBoundary,
    DuplicateBoundary,
    PrefixCollision,
    InvalidDelimiter,
    MissingOpening,
    MissingClosing,
    Allocation,
    Overflow,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME structure check failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check the exact RFC 2046 bchars value after parameter parsing. Interior
/// spaces are legal, trailing space and all non-ASCII bytes are forbidden.
pub fn validate_boundary(value: &[u8]) -> Result<(), Error> {
    multipart_boundary_cap_guard::validate_boundary(value).map_err(|_| Error::InvalidBoundary)
}

fn add(n: usize, amount: usize) -> Result<usize, Error> {
    n.checked_add(amount).ok_or(Error::Overflow)
}

struct Frame {
    boundary: Vec<u8>,
    child_depth: usize,
    digest: bool,
}

enum Region {
    Preamble,
    Payload,
    // Reject another delimiter for the just-closed entity in its epilogue.
    Epilogue(Vec<u8>),
}

struct Guard {
    policy: Policy,
    report: Report,
    active: Vec<Frame>,
}

impl Guard {
    fn enter(&mut self, frame: Frame) -> Result<(), Error> {
        validate_boundary(&frame.boundary)?;
        for ancestor in &self.active {
            if ancestor.boundary == frame.boundary {
                return Err(Error::DuplicateBoundary);
            }
            if ancestor.boundary.starts_with(&frame.boundary)
                || frame.boundary.starts_with(&ancestor.boundary)
            {
                return Err(Error::PrefixCollision);
            }
        }
        self.active.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.active.push(frame);
        Ok(())
    }

    fn charge(&mut self, region: &Region, bytes: usize) -> Result<(), Error> {
        let (total, limit, error) = match region {
            Region::Payload => return Ok(()),
            Region::Preamble => (
                &mut self.report.preamble_bytes,
                self.policy.max_preamble_bytes,
                Error::PreambleLimit,
            ),
            Region::Epilogue(_) => (
                &mut self.report.epilogue_bytes,
                self.policy.max_epilogue_bytes,
                Error::EpilogueLimit,
            ),
        };
        let next = add(*total, bytes)?;
        if next > limit {
            return Err(error);
        }
        *total = next;
        Ok(())
    }

    // Only an already opened multipart may end implicitly, at a valid
    // ancestor delimiter or EOF. Never reinterpret a malformed delimiter.
    fn unwind(&mut self, keep: usize, region: &Region) -> Result<(), Error> {
        if self.active.len() == keep {
            return Ok(());
        }
        if matches!(region, Region::Preamble) {
            return Err(Error::MissingOpening);
        }
        if self.policy.strict {
            return Err(Error::MissingClosing);
        }
        let count = self.active.len().checked_sub(keep).ok_or(Error::Overflow)?;
        self.report.missing_closings = add(self.report.missing_closings, count)?;
        self.active.truncate(keep);
        Ok(())
    }

    fn next_part<'a>(
        &mut self,
        lines: &mut impl Iterator<Item = Line<'a>>,
        ending: usize,
        mut region: Region,
    ) -> Result<Option<(usize, bool)>, Error> {
        // RFC 2046 assigns the newline before a delimiter to the delimiter.
        // Defer charging it until the next line proves it belongs to content.
        let mut pending = 0;
        for (text, eol) in lines {
            let candidate = text.strip_prefix(b"--");
            if let (Region::Epilogue(name), Some(value)) = (&region, candidate) {
                if value.starts_with(name) {
                    return Err(Error::InvalidDelimiter);
                }
            }
            let Some((index, tail)) = candidate.and_then(|s| match_active(s, &self.active)) else {
                self.charge(&region, add(pending, text.len())?)?;
                pending = eol;
                continue;
            };
            let close = tail.starts_with(b"--");
            let padding = tail.strip_prefix(b"--").unwrap_or(tail);
            if text.len() > headers::MAX_LINE_BYTES
                || !padding.iter().all(|b| matches!(b, b' ' | b'\t'))
                || (pending != 0 && pending != ending)
                || (eol != ending && !(close && eol == 0))
            {
                return Err(Error::InvalidDelimiter);
            }
            self.unwind(add(index, 1)?, &region)?;
            if !close {
                let frame = self.active.last().ok_or(Error::InvalidDelimiter)?;
                return Ok(Some((frame.child_depth, frame.digest)));
            }
            if matches!(region, Region::Preamble) {
                return Err(Error::MissingOpening);
            }
            let frame = self.active.pop().ok_or(Error::InvalidDelimiter)?;
            region = Region::Epilogue(frame.boundary);
            pending = 0;
        }
        self.charge(&region, pending)?;
        self.unwind(0, &region)?;
        Ok(None)
    }
}

fn match_active<'a>(candidate: &'a [u8], active: &[Frame]) -> Option<(usize, &'a [u8])> {
    active.iter().enumerate().rev().find_map(|(index, frame)| {
        candidate
            .strip_prefix(frame.boundary.as_slice())
            .map(|tail| (index, tail))
    })
}

type Line<'a> = (&'a [u8], usize);

fn split_line(wire: &[u8]) -> Line<'_> {
    if let Some(text) = wire.strip_suffix(b"\r\n") {
        (text, 2)
    } else if let Some(text) = wire.strip_suffix(b"\n") {
        (text, 1)
    } else {
        (wire, 0)
    }
}

// Preserve literal RFC 5322 unfolding. The crate's general header reader
// collapses continuation whitespace, so compare effective boundaries if
// those two interpretations differ.
#[derive(Default)]
struct Field {
    value: Vec<u8>,
    collapsed: Option<Vec<u8>>,
}

impl Field {
    fn append(&mut self, bytes: &[u8], continuation: bool) -> Result<(), Error> {
        if continuation {
            let trimmed = bytes.trim_ascii();
            if self.collapsed.is_none() && bytes.strip_prefix(b" ") != Some(trimmed) {
                let mut copy = Vec::new();
                copy.try_reserve(self.value.len())
                    .map_err(|_| Error::Allocation)?;
                copy.extend_from_slice(&self.value);
                self.collapsed = Some(copy);
            }
            if let Some(copy) = &mut self.collapsed {
                copy.try_reserve(add(1, trimmed.len())?)
                    .map_err(|_| Error::Allocation)?;
                copy.push(b' ');
                copy.extend_from_slice(trimmed);
            }
        }
        self.value
            .try_reserve(bytes.len())
            .map_err(|_| Error::Allocation)?;
        self.value.extend_from_slice(bytes);
        Ok(())
    }
}

#[derive(Default)]
struct Fields {
    content: Option<Field>,
    transfer: Option<Field>,
}

fn read_fields<'a>(
    lines: &mut impl Iterator<Item = Line<'a>>,
    ending: usize,
    active: &[Frame],
) -> Result<Fields, Error> {
    let mut fields = Fields::default();
    let mut current: Option<&mut Field> = None;
    let mut fields_left = headers::MAX_FIELDS;
    let mut bytes_left = headers::MAX_HEADER_BYTES;
    let mut field_left = 0usize;
    for (text, eol) in lines {
        if eol == 0 || eol != ending || text.len() > headers::MAX_LINE_BYTES {
            return Err(Error::InvalidHeaders);
        }
        if text.is_empty() {
            return Ok(fields);
        }
        // A boundary containing a colon could otherwise look like a field.
        if text
            .strip_prefix(b"--")
            .and_then(|s| match_active(s, active))
            .is_some()
        {
            return Err(Error::InvalidDelimiter);
        }
        let size = add(text.len(), eol)?;
        bytes_left = bytes_left.checked_sub(size).ok_or(Error::InvalidHeaders)?;
        let line = std::str::from_utf8(text).map_err(|_| Error::InvalidHeaders)?;
        headers::validate_unfolded_value(line).map_err(|_| Error::InvalidHeaders)?;
        if line.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
            return Err(Error::InvalidHeaders);
        }
        let continuation = line.starts_with([' ', '\t']);
        let value = if continuation {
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
                Some(field) => Some(field.insert(Field::default())),
                None => None,
            };
            value
        };
        field_left = field_left.checked_sub(size).ok_or(Error::InvalidHeaders)?;
        if let Some(field) = &mut current {
            field.append(value.as_bytes(), continuation)?;
        }
    }
    Err(Error::InvalidHeaders)
}

enum Entity {
    Leaf,
    Message,
    Multipart { boundary: Vec<u8>, digest: bool },
}

fn classify(fields: Fields, digest_child: bool) -> Result<Entity, Error> {
    let default = if digest_child {
        b"message/rfc822".as_slice()
    } else {
        b"text/plain"
    };
    let content = fields
        .content
        .as_ref()
        .map_or(default, |f| f.value.as_slice());
    content_type_param_guard::validate_content_type(content).map_err(|e| match e {
        content_type_param_guard::Error::Allocation => Error::Allocation,
        _ => Error::InvalidContentType,
    })?;
    // Assemble RFC 2231 fragments exactly as the walker does. Never pass
    // the resulting bytes through an RFC 2047 word decoder.
    let (kind, mut params) = parse_media_type(content).map_err(|_| Error::InvalidContentType)?;
    let boundary = params.remove(b"boundary".as_slice());
    let multipart = kind.starts_with(b"multipart/");
    if !multipart {
        if boundary.is_some() {
            return Err(Error::InvalidBoundary);
        }
        if !matches!(kind.as_slice(), b"message/rfc822" | b"message/global") {
            return Ok(Entity::Leaf);
        }
    }
    if let Some(encoding) = fields.transfer {
        let token = encoding.value.trim_ascii();
        if !["7bit", "8bit", "binary"]
            .iter()
            .any(|s| token.eq_ignore_ascii_case(s.as_bytes()))
        {
            return Err(Error::EncodedContainer);
        }
    }
    if !multipart {
        return Ok(Entity::Message);
    }
    let boundary = boundary.ok_or(Error::InvalidBoundary)?;
    if let Some(collapsed) = fields.content.and_then(|f| f.collapsed) {
        let (_, alternate) = parse_media_type(&collapsed).map_err(|_| Error::InvalidContentType)?;
        if alternate.get(b"boundary".as_slice()) != Some(&boundary) {
            return Err(Error::InvalidBoundary);
        }
    }
    Ok(Entity::Multipart {
        boundary,
        digest: kind == b"multipart/digest",
    })
}

/// Inspect a complete wire message using consistent CRLF or LF framing.
/// Delimiters are case-sensitive and may have transport padding. Closed
/// siblings release their boundary names. No partial report escapes on error.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    policy.validate()?;
    if raw.len() > policy.max_wire_bytes {
        return Err(Error::WireLimit);
    }
    let mut guard = Guard {
        policy,
        report: Report::default(),
        active: Vec::new(),
    };
    let mut lines = raw
        .split_inclusive(|&b| b == b'\n')
        .map(split_line)
        .peekable();
    let ending = lines.peek().ok_or(Error::InvalidHeaders)?.1;
    let mut next = Some((0usize, false));
    while let Some((depth, digest_child)) = next {
        let parts = add(guard.report.parts, 1)?;
        if parts > policy.max_parts {
            return Err(Error::PartLimit);
        }
        guard.report.parts = parts;
        guard.report.depth = guard.report.depth.max(depth);
        let fields = read_fields(&mut lines, ending, &guard.active)?;
        let entity = classify(fields, digest_child)?;
        let region = match entity {
            Entity::Leaf if guard.active.is_empty() => break,
            Entity::Leaf => Region::Payload,
            _ if depth >= policy.max_depth => return Err(Error::DepthLimit),
            Entity::Message => {
                next = Some((add(depth, 1)?, false));
                continue;
            }
            Entity::Multipart { boundary, digest } => {
                guard.enter(Frame {
                    boundary,
                    child_depth: add(depth, 1)?,
                    digest,
                })?;
                Region::Preamble
            }
        };
        next = guard.next_part(&mut lines, ending, region)?;
    }
    Ok(guard.report)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn multipart(name: &str, parts: &[&str]) -> String {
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
    fn boundary_bytes_follow_rfc_2046_without_trimming() {
        for b in 0..=u8::MAX {
            let allowed = b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&b);
            assert_eq!(validate_boundary(&[b]).is_ok(), allowed);
            assert_eq!(validate_boundary(&[b, b'z']).is_ok(), allowed || b == b' ');
        }
        for name in ["a", " a  b", "'()+_,-./:=?", &"x".repeat(70)] {
            assert!(check(&multipart(name, &["\r\nbody"])).is_ok());
        }
        for name in ["", " ", "x ", "a\tb", &"x".repeat(71)] {
            assert_eq!(validate_boundary(name.as_bytes()), Err(InvalidBoundary));
            assert!(check(&multipart(name, &["\r\nbody"])).is_err());
        }
        for hidden in [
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
            let name = format!("a{hidden}z");
            assert_eq!(validate_boundary(name.as_bytes()), Err(InvalidBoundary));
            assert!(check(&multipart(&name, &["\r\nbody"])).is_err());
        }
    }

    #[test]
    fn invalid_limits_fail_before_inspection() {
        let max = Policy::MAX;
        for policy in [
            Policy {
                max_depth: 0,
                ..max
            },
            Policy {
                max_depth: 17,
                ..max
            },
            Policy {
                max_depth: usize::MAX,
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
                max_wire_bytes: 0,
                ..max
            },
            Policy {
                max_wire_bytes: max.max_wire_bytes + 1,
                ..max
            },
            Policy {
                max_preamble_bytes: max.max_preamble_bytes + 1,
                ..max
            },
            Policy {
                max_epilogue_bytes: usize::MAX,
                ..max
            },
        ] {
            assert_eq!(inspect(b"", policy), Err(InvalidPolicy));
        }
        let limit = Policy {
            max_wire_bytes: 2,
            max_parts: 1,
            ..max
        };
        assert_eq!(inspect(b"\n\xff", limit).unwrap().parts, 1);
        assert_eq!(inspect(b"\n\xff\x00", limit), Err(WireLimit));
    }

    #[test]
    fn depth_and_total_parts_include_containers_and_empty_entities() {
        let mut raw = "\r\nleaf".to_owned();
        for level in 0..16 {
            raw = multipart(&format!("part{level:02}"), &[&raw]);
        }
        assert_eq!(
            check(&raw).unwrap(),
            Report {
                depth: 16,
                parts: 17,
                ..Report::default()
            }
        );
        assert_eq!(check(&multipart("outer", &[&raw])), Err(DepthLimit));
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_depth: 15,
                    ..Policy::MAX
                }
            ),
            Err(DepthLimit)
        );

        let mut parts = vec!["\r\n"; Policy::MAX.max_parts - 1];
        let full = multipart("x", &parts);
        assert_eq!(
            inspect(full.as_bytes(), Policy::MAX).unwrap().parts,
            Policy::MAX.max_parts
        );
        parts.push("\r\n");
        assert_eq!(
            inspect(multipart("x", &parts).as_bytes(), Policy::MAX),
            Err(PartLimit)
        );
    }

    #[test]
    fn nested_preamble_and_epilogue_share_separate_exact_octet_limits() {
        let raw = concat!(
            "Content-Type: multipart/mixed; boundary=a\r\n\r\n",
            "1\r\n2\r\n--a \t\r\n",
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n",
            "é\r\n--b\r\n\r\nbody--b--\r\n--b--\t\r\n",
            "xyz\r\n--a--\r\nend\r\n"
        );
        let exact = Policy {
            max_preamble_bytes: 6,
            max_epilogue_bytes: 8,
            ..Policy::MAX
        };
        assert_eq!(
            inspect(raw.as_bytes(), exact),
            Ok(Report {
                depth: 2,
                parts: 3,
                preamble_bytes: 6,
                epilogue_bytes: 8,
                missing_closings: 0,
            })
        );
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_preamble_bytes: 5,
                    ..exact
                }
            ),
            Err(PreambleLimit)
        );
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_epilogue_bytes: 7,
                    ..exact
                }
            ),
            Err(EpilogueLimit)
        );
        let zero = Policy {
            max_preamble_bytes: 0,
            max_epilogue_bytes: 0,
            ..exact
        };
        let empty = multipart("outer", &[&multipart("inner", &["\r\npayload"])]);
        assert!(inspect(empty.as_bytes(), zero).is_ok());
        assert_eq!(
            inspect(format!("{empty}\r\n\x00").as_bytes(), zero),
            Err(EpilogueLimit)
        );
    }

    #[test]
    fn ancestors_include_encapsulated_messages_but_exclude_closed_siblings() {
        for (name, error) in [
            ("outer", DuplicateBoundary),
            ("outer--", PrefixCollision),
            ("out", PrefixCollision),
        ] {
            let inner = multipart(name, &["\r\nbody"]);
            let message = format!("Content-Type: message/global\r\n\r\n{inner}");
            let middle = multipart("middle", &[&message]);
            assert_eq!(check(&multipart("outer", &[&middle])), Err(error));
        }
        let child = multipart("Outer", &["\r\nbody"]);
        let sibling = multipart("Outer-more", &["\r\n"]);
        let raw = multipart("outer", &[&child, &sibling, &child]);
        assert_eq!(
            check(&raw).unwrap(),
            Report {
                depth: 2,
                parts: 7,
                ..Report::default()
            }
        );
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_parts: 6,
                    ..Policy::MAX
                }
            ),
            Err(PartLimit)
        );
        let digest =
            "Content-Type: multipart/digest; boundary=d\n\n--d\n\nSubject: x\n\nbody\n--d--";
        assert_eq!(
            check(digest).unwrap(),
            Report {
                depth: 2,
                parts: 3,
                ..Report::default()
            }
        );
        assert_eq!(
            inspect(
                digest.as_bytes(),
                Policy {
                    max_depth: 1,
                    ..Policy::MAX
                }
            ),
            Err(DepthLimit)
        );
    }

    #[test]
    fn strict_rejects_truncation_and_lenient_counts_each_missing_close() {
        let lenient = Policy {
            strict: false,
            ..Policy::default()
        };
        let raw = concat!(
            "Content-Type: multipart/mixed; boundary=a\n\n--a\n",
            "Content-Type: multipart/mixed; boundary=b\n\n--b\n\npayload"
        );
        assert_eq!(check(raw), Err(MissingClosing));
        assert_eq!(
            inspect(raw.as_bytes(), lenient).unwrap().missing_closings,
            2
        );
        for tail in ["\n--a--", "\n--a\n\nsibling\n--a--"] {
            let interrupted = format!("{raw}{tail}");
            assert_eq!(check(&interrupted), Err(MissingClosing));
            assert_eq!(
                inspect(interrupted.as_bytes(), lenient)
                    .unwrap()
                    .missing_closings,
                1
            );
        }
        let closed_child = format!("{raw}\n--b--\nepilogue");
        assert_eq!(check(&closed_child), Err(MissingClosing));
        let report = inspect(closed_child.as_bytes(), lenient).unwrap();
        assert_eq!(report.missing_closings, 1);
        assert_eq!(report.epilogue_bytes, 8);
    }

    #[test]
    fn neither_mode_accepts_malformed_delimiters_or_absent_openers() {
        for body in [
            "",
            "--x--",
            "preamble\r\n--x--",
            "--x\r\n--x--",
            "--x\r\n\r\nbody\r\n--x--junk\r\n--x--",
            "--x\r\n\r\nbody\r\n--x--\r\n--x--",
            "--x\r\n\r\nbody\r\n--x--\r\n--x\r\n\r\nsecond",
            "--x\r\n\r\nbody\n--x--",
            "--x\n\nbody\n--x--",
            "--x\r\n\r\nbody\r\n--x--\x0c",
            "--x\r\nContent-Type: multipart/mixed; boundary=y\r\n\r\n--x--",
        ] {
            let raw = format!("Content-Type: multipart/mixed; boundary=x\r\n\r\n{body}");
            for strict in [true, false] {
                assert!(inspect(
                    raw.as_bytes(),
                    Policy {
                        strict,
                        ..Policy::MAX
                    }
                )
                .is_err());
            }
        }
        assert_eq!(
            check(&multipart("x:y", &["--x:y\r\n\r\nbody"])),
            Err(InvalidDelimiter)
        );
    }

    #[test]
    fn respects_folding_and_assembles_rfc2231_once() {
        let raw = concat!(
            "Content-Type:\tMultipart/Mixed;\r\n\tBOUNDARY=\"A:B\"\r\n\r\n",
            "--A:B\r\nSubject: one\ttwo\r\n\r\nbody\r\n--A:B--"
        );
        assert!(check(raw).is_ok());
        let ambiguous = "Content-Type: multipart/mixed; boundary=\"a\r\n  b\"\r\n\r\n--a  b\r\n\r\nbody\r\n--a  b--";
        assert_eq!(check(ambiguous), Err(InvalidBoundary));
        let segmented = concat!(
            "Content-Type: multipart/mixed; boundary*0*=UTF-8''%61; boundary*1=bc\r\n\r\n",
            "--abc\r\n\r\nbody\r\n--abc--"
        );
        assert!(check(segmented).is_ok());
        assert_eq!(
            check(&multipart("abcd", &[segmented])),
            Err(PrefixCollision)
        );
        let extended = concat!(
            "Content-Type: multipart/mixed; boundary*=UTF-8''%3D%3Futf-8%3FQ%3Fx%3F%3D\n\n",
            "--=?utf-8?Q?x?=\n\nbody\n--=?utf-8?Q?x?=--"
        );
        assert!(check(extended).is_ok());
        assert_eq!(
            check(&extended.replace("=?utf-8?Q?x?=", "x")),
            Err(MissingOpening)
        );
    }

    #[test]
    fn rejects_ambiguous_fields_and_encoded_containers() {
        for fields in [
            "Content-Type: multipart/mixed",
            "Content-Type: text/plain; boundary=x",
            "Content-Type: multipart/mixed; boundary=x; BOUNDARY=y",
            "Content-Type: multipart/mixed; boundary=x; boundary*=UTF-8''x",
            "Content-Type: multipart/mixed; boundary*=UTF-8''x%20",
            "Content-Type: multipart/mixed; boundary*=UTF-8''x%0C",
            "Content-Type: text/plain\nContent-Type: multipart/mixed; boundary=x",
            "Subject: x\n\tContent-Type: multipart/mixed; boundary=x",
            "Content-Type: multipart/mixed; boundary=x\nContent-Transfer-Encoding: base64",
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable",
            "\tboundary=x",
            "Subject: x\u{a0}y",
        ] {
            assert!(check(&format!("{fields}\n\n--x\n\nbody\n--x--")).is_err());
        }
    }

    #[test]
    fn diagnostics_and_reports_never_include_input() {
        let leaf = "Subject: private-header\r\n\r\nprivate-body";
        let raw = multipart("private-boundary", &[leaf]);
        let report = check(&raw).unwrap();
        let error = check(&multipart("private", &[&raw])).unwrap_err();
        assert!(!format!("{report:?} {error:?} {error}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2046_0000_0079_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_wire_and_exact_multiline_budgets(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
            before in "[A-Za-z0-9 \n]{0,80}",
            after in "[A-Za-z0-9 \n]{0,80}",
        ) {
            let _ = inspect(&bytes, Policy::MAX);
            let raw = format!("Content-Type: multipart/mixed; boundary=b\n\n{before}\n--b\n\nbody\n--b--\n{after}");
            let exact = Policy {
                max_preamble_bytes: before.len(),
                max_epilogue_bytes: after.len(),
                ..Policy::MAX
            };
            let report = inspect(raw.as_bytes(), exact).unwrap();
            prop_assert_eq!(report.preamble_bytes, before.len());
            prop_assert_eq!(report.epilogue_bytes, after.len());
        }
    }
}
