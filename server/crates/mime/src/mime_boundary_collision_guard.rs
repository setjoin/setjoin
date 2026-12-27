//! Strict preflight for one complete multipart message. Boundary names are
//! case-sensitive and unique across the message, even after a sibling closes.
//! The wire profile accepts UTF-8 text and transfer-encoded attachments. It
//! checks the original lines without decoding or retaining leaf contents.
//! Authorization belongs to the caller. Keep one Guard per policy lifetime.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::header_folding_abuse_guard as headers;
use crate::mime_boundary_nesting_guard as nesting;
use crate::{content_type_param_guard, parse_media_type};

pub use nesting::MAX_BOUNDARY_BYTES;

/// A message must use one consistent line ending, including in leaf data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Framing {
    Crlf,
    Lf,
    Either,
}

/// Inclusive message-wide limits. Only preamble and epilogue budgets may be zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_wire_bytes: usize,
    pub max_depth: usize,
    pub max_parts: usize,
    pub max_preamble_bytes: usize,
    pub max_epilogue_bytes: usize,
    pub framing: Framing,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wire_bytes: nesting::Policy::MAX.max_wire_bytes,
        max_depth: nesting::Policy::MAX.max_depth,
        max_parts: nesting::Policy::MAX.max_parts,
        max_preamble_bytes: nesting::Policy::MAX.max_preamble_bytes,
        max_epilogue_bytes: nesting::Policy::MAX.max_epilogue_bytes,
        framing: Framing::Either,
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

    fn tighten(self, live: Self) -> Result<Self, Error> {
        live.validate()?;
        let framing = match (self.framing, live.framing) {
            (Framing::Either, f) | (f, Framing::Either) => f,
            (a, b) if a == b => a,
            _ => return Err(Error::InvalidPolicy),
        };
        Ok(Self {
            framing,
            max_wire_bytes: self.max_wire_bytes.min(live.max_wire_bytes),
            max_depth: self.max_depth.min(live.max_depth),
            max_parts: self.max_parts.min(live.max_parts),
            max_preamble_bytes: self.max_preamble_bytes.min(live.max_preamble_bytes),
            max_epilogue_bytes: self.max_epilogue_bytes.min(live.max_epilogue_bytes),
        })
    }
}

impl Default for Policy {
    fn default() -> Self {
        let limits = nesting::Policy::default();
        Self {
            max_parts: limits.max_parts,
            max_preamble_bytes: limits.max_preamble_bytes,
            max_epilogue_bytes: limits.max_epilogue_bytes,
            framing: Framing::Crlf,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Root at zero. Encapsulated messages also consume a level.
    pub depth: usize,
    /// Includes root, containers, message wrappers and leaves.
    pub parts: usize,
    pub boundaries: usize,
    /// Aggregate wire octets, excluding delimiter framing.
    pub preamble_bytes: usize,
    pub epilogue_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidClock,
    WireLimit,
    DepthLimit,
    PartLimit,
    PreambleLimit,
    EpilogueLimit,
    InvalidFraming,
    InvalidText,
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

pub use Denial as Error;

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME boundary check failed ({self:?})")
    }
}

impl std::error::Error for Denial {}

/// Validate unquoted, assembled RFC 2046 bchars without trimming.
pub fn validate_boundary(value: &[u8]) -> Result<(), Error> {
    nesting::validate_boundary(value).map_err(|_| Error::InvalidBoundary)
}

/// Only the effective policy and clock survive each inspection.
pub struct Guard {
    held_floor: Policy,
    last_now: i64,
}

impl Guard {
    pub fn new(approved: Policy) -> Result<Self, Error> {
        approved.validate()?;
        Ok(Self {
            held_floor: approved,
            last_now: 0,
        })
    }

    /// A valid policy observation tightens future calls even if this message
    /// fails. Reject invalid policy, empty intersections and bad time atomically.
    pub fn inspect(&mut self, raw: &[u8], live: Policy, now: i64) -> Result<Report, Error> {
        let effective = self.held_floor.tighten(live)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        self.held_floor = effective;
        self.last_now = now;
        scan(raw, effective)
    }
}

/// Check one message with a fixed policy. Use Guard for live policy updates.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    policy.validate()?;
    scan(raw, policy)
}

fn add(n: usize, amount: usize) -> Result<usize, Error> {
    n.checked_add(amount).ok_or(Error::Overflow)
}

struct Frame {
    name: Vec<u8>,
    child_depth: usize,
    digest: bool,
}

#[derive(Default)]
struct Names {
    active: Vec<Frame>,
    closed: HashSet<Vec<u8>>,
}

#[derive(PartialEq, Eq)]
enum Delimiter {
    Open,
    Close,
}

impl Names {
    fn enter(&mut self, frame: Frame) -> Result<(), Error> {
        let name = frame.name.as_slice();
        validate_boundary(name)?;
        if self.closed.contains(name) {
            return Err(Error::DuplicateBoundary);
        }
        for ancestor in &self.active {
            if ancestor.name == name {
                return Err(Error::DuplicateBoundary);
            }
            if ancestor.name.starts_with(name) || name.starts_with(&ancestor.name) {
                return Err(Error::PrefixCollision);
            }
        }
        self.active.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.active.push(frame);
        Ok(())
    }

    // Match the prefix before interpreting padding. A malformed suffix or
    // an ancestor delimiter while a child is open cannot become payload.
    fn delimiter(&self, line: &str) -> Result<Option<Delimiter>, Error> {
        // Never promote an indented marker to an actual delimiter. Reject
        // the ambiguity if another reader might trim leading whitespace.
        let trimmed = line.trim_start_matches([' ', '\t']);
        let Some(candidate) = trimmed.strip_prefix("--") else {
            return Ok(None);
        };
        let value = candidate.trim_end_matches([' ', '\t']).as_bytes();
        if self.closed.contains(value)
            || value
                .strip_suffix(b"--")
                .is_some_and(|name| self.closed.contains(name))
        {
            return Err(Error::InvalidDelimiter);
        }
        for (distance, frame) in self.active.iter().rev().enumerate() {
            if let Some(tail) = value.strip_prefix(frame.name.as_slice()) {
                if distance != 0 {
                    return Err(Error::MissingClosing);
                }
                if trimmed.len() != line.len() || line.len() > headers::MAX_LINE_BYTES {
                    return Err(Error::InvalidDelimiter);
                }
                return match tail {
                    b"" => Ok(Some(Delimiter::Open)),
                    b"--" => Ok(Some(Delimiter::Close)),
                    _ => Err(Error::InvalidDelimiter),
                };
            }
        }
        Ok(None)
    }
}

enum Entity {
    Leaf,
    Message,
    Multipart { name: Vec<u8>, digest: bool },
}

// Only structural fields need unfolding. Compare literal RFC 5322 folding
// with the collapsed whitespace used by the general MIME walker.
#[derive(Default)]
struct Field {
    literal: String,
    collapsed: String,
}

impl Field {
    fn append(&mut self, line: &str, fold: bool) -> Result<(), Error> {
        self.literal
            .try_reserve(line.len())
            .map_err(|_| Error::Allocation)?;
        self.collapsed
            .try_reserve(line.len())
            .map_err(|_| Error::Allocation)?;
        self.literal.push_str(line);
        if fold {
            // A continuation already contains at least one SP or HTAB.
            self.collapsed.push(' ');
            self.collapsed.push_str(line.trim_ascii());
        } else {
            self.collapsed.push_str(line);
        }
        Ok(())
    }
}

fn classify(
    content: Option<Field>,
    transfer: Option<Field>,
    digest: bool,
) -> Result<Entity, Error> {
    let default = if digest {
        b"message/rfc822".as_slice()
    } else {
        b"text/plain"
    };
    let value = content
        .as_ref()
        .map_or(default, |field| field.literal.as_bytes());
    content_type_param_guard::validate_content_type(value).map_err(|e| match e {
        content_type_param_guard::Error::Allocation => Error::Allocation,
        _ => Error::InvalidContentType,
    })?;
    let (kind, mut params) = parse_media_type(value).map_err(|_| Error::InvalidContentType)?;
    let boundary = params.remove(b"boundary".as_slice());
    // RFC 2231 may introduce whitespace absent from the ASCII wire field.
    for value in params.values() {
        let text = std::str::from_utf8(value).map_err(|_| Error::InvalidContentType)?;
        check_text(text)?;
    }
    let multipart = kind.starts_with(b"multipart/");
    if !multipart && boundary.is_some() {
        return Err(Error::InvalidBoundary);
    }
    if !multipart && !matches!(kind.as_slice(), b"message/rfc822" | b"message/global") {
        return Ok(Entity::Leaf);
    }
    if let Some(encoding) = transfer {
        let token = encoding.literal.trim_ascii();
        if !["7bit", "8bit", "binary"]
            .iter()
            .any(|s| token.eq_ignore_ascii_case(s))
        {
            return Err(Error::EncodedContainer);
        }
    }
    if !multipart {
        return Ok(Entity::Message);
    }
    let name = boundary.ok_or(Error::InvalidBoundary)?;
    if let Some(content) = content.filter(|field| field.literal != field.collapsed) {
        let (_, other) = parse_media_type(content.collapsed.as_bytes())
            .map_err(|_| Error::InvalidContentType)?;
        if other.get(b"boundary".as_slice()) != Some(&name) {
            return Err(Error::InvalidBoundary);
        }
    }
    Ok(Entity::Multipart {
        name,
        digest: kind == b"multipart/digest",
    })
}

fn read_entity<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    eol: &str,
    names: &Names,
    digest: bool,
) -> Result<Entity, Error> {
    let mut content: Option<Field> = None;
    let mut transfer = None;
    let mut current: Option<&mut Field> = None;
    let mut bytes_left = headers::MAX_HEADER_BYTES;
    let mut fields_left = headers::MAX_FIELDS;
    let mut field_left = 0usize;
    for wire in lines {
        let line = wire.strip_suffix(eol).ok_or(Error::InvalidFraming)?;
        if line.is_empty() {
            return classify(content, transfer, digest);
        }
        if line.len() > headers::MAX_LINE_BYTES || names.delimiter(line)?.is_some() {
            return Err(Error::InvalidHeaders);
        }
        bytes_left = bytes_left
            .checked_sub(wire.len())
            .ok_or(Error::InvalidHeaders)?;
        check_text(line)?;
        let fold = line.starts_with([' ', '\t']);
        let value = if fold {
            let rest = line.trim_ascii_start();
            if rest.is_empty()
                || rest.split_once(':').is_some_and(|(name, _)| {
                    name.trim_ascii_end().eq_ignore_ascii_case("Content-Type")
                        || name
                            .trim_ascii_end()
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
                Some(&mut content)
            } else if name.eq_ignore_ascii_case("Content-Transfer-Encoding") {
                Some(&mut transfer)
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
        field_left = field_left
            .checked_sub(wire.len())
            .ok_or(Error::InvalidHeaders)?;
        if let Some(field) = &mut current {
            field.append(value, fold)?;
        }
    }
    Err(Error::InvalidHeaders)
}

// Reuse the header guard's invisible-character rules without imposing its
// field length limit on payload lines. Keep each UTF-8 scalar intact.
fn check_text(mut text: &str) -> Result<(), Error> {
    while !text.is_empty() {
        let end = text.floor_char_boundary(headers::MAX_FIELD_BYTES);
        let (chunk, rest) = text.split_at_checked(end).ok_or(Error::InvalidText)?;
        headers::validate_unfolded_value(chunk).map_err(|_| Error::InvalidText)?;
        if chunk.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
            return Err(Error::InvalidText);
        }
        text = rest;
    }
    Ok(())
}

enum Region {
    Preamble,
    Payload,
    Epilogue(Vec<u8>),
}

impl Report {
    fn charge(&mut self, region: &Region, bytes: usize, policy: Policy) -> Result<(), Error> {
        let (used, limit, denial) = match region {
            Region::Payload => return Ok(()),
            Region::Preamble => (
                &mut self.preamble_bytes,
                policy.max_preamble_bytes,
                Error::PreambleLimit,
            ),
            Region::Epilogue(_) => (
                &mut self.epilogue_bytes,
                policy.max_epilogue_bytes,
                Error::EpilogueLimit,
            ),
        };
        *used = add(*used, bytes)?;
        if *used > limit {
            return Err(denial);
        }
        Ok(())
    }
}

fn scan(raw: &[u8], policy: Policy) -> Result<Report, Error> {
    if raw.len() > policy.max_wire_bytes {
        return Err(Error::WireLimit);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| Error::InvalidText)?;
    let mut lines = raw.split_inclusive('\n').peekable();
    let first = lines.peek().ok_or(Error::InvalidHeaders)?;
    let eol = match (first.ends_with("\r\n"), policy.framing) {
        (true, Framing::Lf) | (false, Framing::Crlf) => return Err(Error::InvalidFraming),
        (true, _) => "\r\n",
        (false, _) => "\n",
    };
    let mut names = Names::default();
    let mut report = Report::default();
    let mut next = Some((0usize, false));
    let mut region = Region::Preamble;
    let mut pending = 0;
    loop {
        if let Some((depth, digest)) = next.take() {
            report.parts = add(report.parts, 1)?;
            if report.parts > policy.max_parts {
                return Err(Error::PartLimit);
            }
            report.depth = report.depth.max(depth);
            match read_entity(&mut lines, eol, &names, digest)? {
                Entity::Leaf | Entity::Message if depth == 0 => return Err(Error::InvalidBoundary),
                Entity::Leaf => region = Region::Payload,
                _ if depth >= policy.max_depth => return Err(Error::DepthLimit),
                Entity::Message => {
                    next = Some((add(depth, 1)?, false));
                    continue;
                }
                Entity::Multipart { name, digest } => {
                    names.enter(Frame {
                        name,
                        child_depth: add(depth, 1)?,
                        digest,
                    })?;
                    report.boundaries = add(report.boundaries, 1)?;
                    region = Region::Preamble;
                }
            }
        }

        let Some(wire) = lines.next() else {
            if !names.active.is_empty() {
                return Err(if matches!(region, Region::Preamble) {
                    Error::MissingOpening
                } else {
                    Error::MissingClosing
                });
            }
            report.charge(&region, pending, policy)?;
            return Ok(report);
        };
        let line = wire.strip_suffix(eol).unwrap_or(wire);
        check_text(line)?;
        if let Region::Epilogue(name) = &region {
            if line
                .trim_start_matches([' ', '\t'])
                .as_bytes()
                .strip_prefix(b"--")
                .is_some_and(|s| s.starts_with(name))
            {
                return Err(Error::InvalidDelimiter);
            }
        }
        let Some(delimiter) = names.delimiter(line)? else {
            // HTAB is reserved for header syntax and transport padding.
            if line.contains('\t') {
                return Err(Error::InvalidText);
            }
            // The newline immediately before a delimiter belongs to that
            // delimiter. Commit a deferred ending only on content or EOF.
            report.charge(&region, add(pending, line.len())?, policy)?;
            pending = wire.len().checked_sub(line.len()).ok_or(Error::Overflow)?;
            continue;
        };
        pending = 0;
        if delimiter == Delimiter::Close && matches!(region, Region::Preamble) {
            return Err(Error::MissingOpening);
        }
        if let Region::Epilogue(name) = region {
            names.closed.try_reserve(1).map_err(|_| Error::Allocation)?;
            names.closed.insert(name);
        }
        if delimiter == Delimiter::Close {
            let frame = names.active.pop().ok_or(Error::InvalidDelimiter)?;
            region = Region::Epilogue(frame.name);
        } else {
            if !wire.ends_with(eol) {
                return Err(Error::InvalidDelimiter);
            }
            let frame = names.active.last().ok_or(Error::InvalidDelimiter)?;
            next = Some((frame.child_depth, frame.digest));
            region = Region::Payload;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};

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
    fn exact_boundary_grammar_and_octet_cap() {
        for b in 0..=u8::MAX {
            let allowed = b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&b);
            assert_eq!(validate_boundary(&[b]).is_ok(), allowed);
            assert_eq!(validate_boundary(&[b, b'x']).is_ok(), allowed || b == b' ');
        }
        for name in ["x", " A  b", "'()+_,-./:=?", &"b".repeat(70)] {
            assert!(check(&multipart(name, &["\r\nbody"])).is_ok());
        }
        for name in ["", " ", "b ", "b\tc", "b%", &"b".repeat(71)] {
            assert_eq!(validate_boundary(name.as_bytes()), Err(InvalidBoundary));
            assert!(check(&multipart(name, &["\r\nbody"])).is_err());
        }
    }

    #[test]
    fn hidden_characters_fail_in_declarations_and_wire_text() {
        for c in [
            '\0',
            '\x0c',
            '\x1f',
            '\x7f',
            '\u{80}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("a{c}b");
            assert_eq!(validate_boundary(name.as_bytes()), Err(InvalidBoundary));
            assert!(check(&multipart(&name, &["\r\n"])).is_err());
            for part in [
                format!("From: a{c}b\r\n\r\n"),
                format!("\r\nbefore{c}after"),
            ] {
                assert_eq!(check(&multipart("x", &[&part])), Err(InvalidText));
            }
            let raw = multipart("x", &["\r\nok"]);
            assert_eq!(check(&format!("{raw}\r\n{c}")), Err(InvalidText));
        }
        let wrapped = format!("\r\n{}é\u{202e}", "a".repeat(headers::MAX_FIELD_BYTES - 1));
        assert_eq!(check(&multipart("x", &[&wrapped])), Err(InvalidText));
    }

    #[test]
    fn reject_whitespace_that_can_hide_structure() {
        let raw = multipart("x", &["\r\nbody"]);
        for prefix in [" ", "\t", " \t "] {
            let injected = raw.replace("body", &format!("body\r\n{prefix}--x--"));
            assert_eq!(check(&injected), Err(InvalidDelimiter));
        }
        for byte in 0..=31u8 {
            let injected = raw.replace("body", &format!("a{}b", char::from(byte)));
            assert!(check(&injected).is_err());
        }
        let encoded = raw.replace("mixed;", "mixed; name*=UTF-8''a%C2%A0b;");
        assert_eq!(check(&encoded), Err(InvalidText));
        let padded = raw.replace("--x\r\n", "--x \t\r\n");
        assert!(check(&padded).is_ok());
    }

    #[test]
    fn compares_all_ancestors_and_remembers_closed_siblings() {
        for (name, denial) in [
            ("outer", DuplicateBoundary),
            ("out", PrefixCollision),
            ("outer--", PrefixCollision),
        ] {
            let child = multipart(name, &["\r\nleaf"]);
            let wrapped = format!("Content-Type: message/global\r\n\r\n{child}");
            let middle = multipart("middle", &[&wrapped]);
            assert_eq!(check(&multipart("outer", &[&middle])), Err(denial));
        }
        let child = multipart("Outer", &["\r\nleaf"]);
        let other = multipart("other", &["\r\nleaf"]);
        let ok = multipart("outer", &[&child, &other]);
        assert_eq!(check(&ok).unwrap().boundaries, 3);
        let reused = multipart("outer", &[&child, &other, &child]);
        assert_eq!(check(&reused), Err(DuplicateBoundary));
        let stale = multipart("outer", &[&child, "\r\n--Outer--"]);
        assert_eq!(check(&stale), Err(InvalidDelimiter));
    }

    #[test]
    fn resolves_folded_and_segmented_parameters_before_matching() {
        let child = concat!(
            "Content-Type: MultiPart/alternative;\r\n",
            "\tBOUNDARY*0*=UTF-8''%61; boundary*1=bc\r\n\r\n",
            "--abc \t\r\n\r\nplain\r\n--abc--\t"
        );
        assert!(check(child).is_ok());
        assert_eq!(check(&multipart("abcd", &[child])), Err(PrefixCollision));
        for declaration in [
            "multipart/mixed",
            "text/plain; boundary=x",
            "multipart/mixed; boundary=x; BOUNDARY=x",
            "multipart/mixed; boundary=x; boundary*=UTF-8''x",
            "multipart/mixed; boundary*=UTF-8''x%0C",
            "multipart/mixed; boundary*=UTF-8''x%20",
            "multipart/mixed; boundary=\"a\r\n  b\"",
            "multipart/mixed; boundary=x\r\nContent-Type: text/plain",
            "multipart/mixed; boundary=x\r\nContent-Transfer-Encoding: base64",
            "text/plain\r\n Content-Type: multipart/mixed; boundary=x",
        ] {
            let raw = format!("Content-Type: {declaration}\r\n\r\n--x\r\n\r\nok\r\n--x--");
            assert!(check(&raw).is_err());
        }
        let digest = multipart("x", &["\r\nSubject: z\r\n\r\ncontent"])
            .replace("multipart/mixed", "multipart/digest");
        assert_eq!(check(&digest).unwrap().depth, 2);
    }

    #[test]
    fn requires_one_unambiguous_close_per_open_container() {
        for (body, denial) in [
            ("--x--", MissingOpening),
            ("--x\r\n\r\nbody--x--", MissingClosing),
            ("--x\r\n\r\npart\r\n--x--junk\r\n--x--", InvalidDelimiter),
            ("--x\r\n\r\npart\r\n--x--\r\n--x--", InvalidDelimiter),
            ("--x\r\n\r\npart\r\n--x--\r\n--x", InvalidDelimiter),
            ("--x\r\n\r\npart\r\n--x \t--", InvalidDelimiter),
            ("--x\r\n\r\npart\r\n--xmore\r\n--x--", InvalidDelimiter),
        ] {
            let raw = format!("Content-Type: multipart/mixed; boundary=x\r\n\r\n{body}");
            assert_eq!(check(&raw), Err(denial));
        }
        let child = multipart("inner", &["\r\nbody"]);
        let valid = multipart("x", &[&child]);
        assert_eq!(
            check(&valid.replace("--inner--\r\n", "")),
            Err(MissingClosing)
        );
        assert_eq!(check(&valid.replace("--x--", "")), Err(MissingClosing));
        assert!(check(&valid.replace("body", "bare\r--inner--")).is_err());
        assert!(check(&valid.replace("body", "mixed\nbody")).is_err());
        assert!(check(&valid.replace("body", "inline--inner--")).is_ok());
    }

    #[test]
    fn exact_cumulative_octets_depth_parts_and_wire_limits() {
        let raw = concat!(
            "Content-Type: multipart/mixed; boundary=x\r\n\r\n1\r\n2\r\n--x\r\n",
            "Content-Type: multipart/mixed; boundary=y\r\n\r\né\r\n--y\r\n",
            "\r\nleaf\r\n--y--\r\nxyz\r\n--x\r\n\r\nother\r\n--x--\r\nend\r\n"
        );
        let exact = Policy {
            max_depth: 2,
            max_parts: 4,
            max_wire_bytes: raw.len(),
            max_preamble_bytes: 6,
            max_epilogue_bytes: 8,
            framing: Framing::Crlf,
        };
        assert_eq!(
            inspect(raw.as_bytes(), exact),
            Ok(Report {
                depth: 2,
                parts: 4,
                boundaries: 2,
                preamble_bytes: 6,
                epilogue_bytes: 8,
            })
        );
        for (limits, error) in [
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
            (
                Policy {
                    max_wire_bytes: raw.len() - 1,
                    ..exact
                },
                WireLimit,
            ),
            (
                Policy {
                    max_preamble_bytes: 5,
                    ..exact
                },
                PreambleLimit,
            ),
            (
                Policy {
                    max_epilogue_bytes: 7,
                    ..exact
                },
                EpilogueLimit,
            ),
        ] {
            assert_eq!(inspect(raw.as_bytes(), limits), Err(error));
        }
        let zero = Policy {
            max_preamble_bytes: 0,
            max_epilogue_bytes: 0,
            ..exact
        };
        assert!(inspect(multipart("x", &["\r\n"]).as_bytes(), zero).is_ok());
    }

    #[test]
    fn hard_limits_do_not_reset_across_siblings() {
        let mut child = "\r\nleaf".to_owned();
        for n in 0..Policy::MAX.max_depth {
            child = multipart(&format!("level{n:02}"), &[&child]);
        }
        assert_eq!(check(&child).unwrap().depth, Policy::MAX.max_depth);
        assert_eq!(check(&multipart("root", &[&child])), Err(DepthLimit));
        let mut parts = vec!["\r\n"; Policy::MAX.max_parts - 1];
        let full = multipart("root", &parts);
        assert_eq!(
            inspect(full.as_bytes(), Policy::MAX).unwrap().parts,
            Policy::MAX.max_parts
        );
        parts.push("\r\n");
        assert_eq!(
            inspect(multipart("root", &parts).as_bytes(), Policy::MAX),
            Err(PartLimit)
        );
    }

    #[test]
    fn policy_only_tightens_and_names_are_local_to_one_message() {
        let raw = multipart("outer", &[&multipart("inner", &["\r\nbody"])]);
        let mut guard = Guard::new(Policy::MAX).unwrap();
        for now in [0, 0, 1] {
            assert!(guard.inspect(raw.as_bytes(), Policy::MAX, now).is_ok());
        }
        let tight = Policy {
            max_depth: 1,
            ..Policy::default()
        };
        assert_eq!(guard.inspect(raw.as_bytes(), tight, 2), Err(DepthLimit));
        assert_eq!(
            guard.inspect(raw.as_bytes(), Policy::MAX, 3),
            Err(DepthLimit)
        );
        assert_eq!(guard.held_floor, tight);
        let simple = multipart("outer", &["\r\nbody"]);
        let lf = simple.replace("\r\n", "\n");
        assert!(inspect(lf.as_bytes(), Policy::MAX).is_ok());
        assert_eq!(
            guard.inspect(lf.as_bytes(), Policy::MAX, 3),
            Err(InvalidFraming)
        );
        assert!(guard.inspect(simple.as_bytes(), Policy::MAX, 3).is_ok());
    }

    #[test]
    fn disjoint_framing_bad_clock_and_invalid_policy_never_poison_state() {
        let raw = multipart("x", &["\r\nbody"]);
        let mut guard = Guard::new(Policy::MAX).unwrap();
        let held = Policy::default();
        assert!(guard.inspect(raw.as_bytes(), held, 5).is_ok());
        let strict = Policy {
            max_wire_bytes: 1,
            ..held
        };
        for bad in [
            Policy {
                framing: Framing::Lf,
                ..strict
            },
            Policy {
                max_wire_bytes: 0,
                ..strict
            },
            Policy {
                max_depth: 0,
                ..strict
            },
            Policy {
                max_parts: usize::MAX,
                ..strict
            },
            Policy {
                max_preamble_bytes: usize::MAX,
                ..strict
            },
            Policy {
                max_epilogue_bytes: usize::MAX,
                ..strict
            },
        ] {
            assert_eq!(guard.inspect(b"", bad, 100), Err(Denial::InvalidPolicy));
            assert_eq!((guard.held_floor, guard.last_now), (held, 5));
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(guard.inspect(b"", strict, now), Err(InvalidClock));
            assert_eq!((guard.held_floor, guard.last_now), (held, 5));
        }
        assert!(guard.inspect(raw.as_bytes(), held, 6).is_ok());
    }

    #[test]
    fn diagnostics_contain_no_message_data() {
        let raw = multipart(
            "private-name",
            &["From: private-sender\r\n\r\nprivate-body"],
        );
        let report = check(&raw).unwrap();
        let denial = check(&multipart("private", &[&raw])).unwrap_err();
        assert!(!format!("{report:?} {denial:?} {denial}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2046_0092_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_wire_and_both_prefix_directions(
            wire in proptest::collection::vec(any::<u8>(), 0..512),
            name in "[a-zA-Z0-9]{1,60}",
            suffix in "[a-zA-Z0-9]{1,10}",
        ) {
            let _ = inspect(&wire, Policy::MAX);
            let longer = format!("{name}{suffix}");
            for (a, b) in [(&name, &longer), (&longer, &name)] {
                let child = multipart(b, &["\r\nbody"]);
                prop_assert_eq!(check(&multipart(a, &[&child])), Err(PrefixCollision));
            }
        }
    }
}
