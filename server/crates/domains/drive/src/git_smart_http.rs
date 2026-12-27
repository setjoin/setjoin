//! Smart HTTP body framing, protocol v2 upload-pack and receive-pack updates.
//! The caller supplies the repository's object format, bounds the HTTP body,
//! checks access and validates any pack before applying updates.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// Includes the four-byte hexadecimal header.
pub const MAX_PKT_BYTES: usize = 65_520;
/// Counts every argument packet, including repeated flags, or every ref update.
pub const MAX_ARGUMENTS: usize = 1024;
const MAX_REF_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    InvalidLength,
    InvalidRequest,
    UnsupportedCommand,
    UnsupportedCapability,
    TooManyArguments,
    InvalidArgument,
    InvalidOid,
    InvalidRef,
    DuplicateRef,
    OutputTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktLine<'a> {
    Flush,
    Delim,
    ResponseEnd,
    Data(&'a [u8]),
}

/// Consume exactly one packet on success. Data is binary, including any LF.
pub fn decode_pkt_line<'a>(input: &mut &'a [u8]) -> Result<PktLine<'a>, WireError> {
    let (header, rest) = input.split_first_chunk::<4>().ok_or(WireError::Truncated)?;
    if !header.iter().all(u8::is_ascii_hexdigit) {
        return Err(WireError::InvalidLength);
    }
    let hex = std::str::from_utf8(header).map_err(|_| WireError::InvalidLength)?;
    let len = usize::from_str_radix(hex, 16).map_err(|_| WireError::InvalidLength)?;
    let (line, remaining) = match len {
        0 => (PktLine::Flush, rest),
        1 => (PktLine::Delim, rest),
        2 => (PktLine::ResponseEnd, rest),
        4..=MAX_PKT_BYTES => {
            let size = len.checked_sub(4).ok_or(WireError::InvalidLength)?;
            let (data, tail) = rest.split_at_checked(size).ok_or(WireError::Truncated)?;
            (PktLine::Data(data), tail)
        }
        _ => return Err(WireError::InvalidLength),
    };
    *input = remaining;
    Ok(line)
}

/// Append a single packet without adding a newline or changing binary data.
pub fn encode_pkt_line(out: &mut Vec<u8>, line: PktLine<'_>) -> Result<(), WireError> {
    let (length, data): (usize, &[u8]) = match line {
        PktLine::Flush => (0, &[]),
        PktLine::Delim => (1, &[]),
        PktLine::ResponseEnd => (2, &[]),
        PktLine::Data(data) => {
            let len = data.len().checked_add(4).ok_or(WireError::InvalidLength)?;
            if len > MAX_PKT_BYTES {
                return Err(WireError::InvalidLength);
            }
            (len, data)
        }
    };
    out.try_reserve(length.max(4))
        .map_err(|_| WireError::OutputTooLarge)?;
    out.extend_from_slice(format!("{length:04x}").as_bytes());
    out.extend_from_slice(data);
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    fn capability(self) -> &'static str {
        match self {
            Self::Sha1 => "object-format=sha1",
            Self::Sha256 => "object-format=sha256",
        }
    }

    // Git defaults to SHA-1 if the peer omits object-format.
    fn negotiate(self, requested: Option<&str>) -> Result<(), WireError> {
        if requested.unwrap_or(Self::Sha1.capability()) != self.capability() {
            return Err(WireError::UnsupportedCapability);
        }
        Ok(())
    }

    // The all-zero value denotes an absent side of a receive-pack update.
    fn oid(self, value: &str) -> Result<Option<&str>, WireError> {
        let width = match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        };
        if value.len() != width
            || !value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(WireError::InvalidOid);
        }
        Ok(value.bytes().any(|b| b != b'0').then_some(value))
    }
}

/// Protocol v2 discovery starts directly with the version packet.
pub fn encode_advertisement(format: ObjectFormat) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    for line in ["version 2", "ls-refs", "fetch", format.capability()] {
        encode_pkt_line(&mut out, PktLine::Data(format!("{line}\n").as_bytes()))?;
    }
    encode_pkt_line(&mut out, PktLine::Flush)?;
    Ok(out)
}

/// Full refs and short names share the same component restrictions. A prefix
/// may end with a slash, but a complete ref must have a final component.
pub fn validate_ref_name(name: &str) -> Result<(), WireError> {
    if name.len() > MAX_REF_BYTES
        || name == "@"
        || name.ends_with('.')
        || name.contains("..")
        || name.contains("@{")
        || name.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
        || name.chars().any(char::is_control)
        || name
            .split('/')
            .any(|part| part.is_empty() || part.starts_with(['.', '-']) || part.ends_with(".lock"))
    {
        return Err(WireError::InvalidRef);
    }
    Ok(())
}

fn text(data: &[u8]) -> Result<&str, WireError> {
    let line = std::str::from_utf8(data).map_err(|_| WireError::InvalidRequest)?;
    let line = line.strip_suffix('\n').unwrap_or(line);
    if line.is_empty() || line.contains(['\r', '\n']) {
        return Err(WireError::InvalidRequest);
    }
    Ok(line)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LsRefs<'a> {
    pub peel: bool,
    pub symrefs: bool,
    pub prefixes: Vec<&'a str>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fetch<'a> {
    pub wants: Vec<&'a str>,
    pub haves: Vec<&'a str>,
    pub thin_pack: bool,
    pub no_progress: bool,
    pub include_tag: bool,
    pub ofs_delta: bool,
    pub done: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command<'a> {
    LsRefs(LsRefs<'a>),
    Fetch(Fetch<'a>),
}

impl<'a> Command<'a> {
    fn argument(&mut self, line: &'a str, format: ObjectFormat) -> Result<(), WireError> {
        match self {
            Self::LsRefs(args) => match line {
                "peel" => args.peel = true,
                "symrefs" => args.symrefs = true,
                _ => {
                    let prefix = line
                        .strip_prefix("ref-prefix ")
                        .ok_or(WireError::InvalidArgument)?;
                    validate_ref_name(prefix.strip_suffix('/').unwrap_or(prefix))?;
                    args.prefixes.push(prefix);
                }
            },
            Self::Fetch(args) if !args.done => match line {
                "thin-pack" => args.thin_pack = true,
                "no-progress" => args.no_progress = true,
                "include-tag" => args.include_tag = true,
                "ofs-delta" => args.ofs_delta = true,
                "done" => args.done = true,
                _ => {
                    let (verb, value) = line.split_once(' ').ok_or(WireError::InvalidArgument)?;
                    let ids = match verb {
                        "want" => &mut args.wants,
                        "have" => &mut args.haves,
                        _ => return Err(WireError::InvalidArgument),
                    };
                    ids.push(format.oid(value)?.ok_or(WireError::InvalidOid)?);
                }
            },
            Self::Fetch(_) => return Err(WireError::InvalidArgument),
        }
        Ok(())
    }
}

/// Parse one complete v2 upload-pack POST. Only object-format can accompany
/// the command. An argument-free request can omit the delimiter.
pub fn parse_request(mut input: &[u8], format: ObjectFormat) -> Result<Command<'_>, WireError> {
    let PktLine::Data(first) = decode_pkt_line(&mut input)? else {
        return Err(WireError::InvalidRequest);
    };
    let mut command = match text(first)? {
        "command=ls-refs" => Command::LsRefs(LsRefs::default()),
        "command=fetch" => Command::Fetch(Fetch::default()),
        _ => return Err(WireError::UnsupportedCommand),
    };
    let (capability, boundary) = match decode_pkt_line(&mut input)? {
        PktLine::Data(data) => (Some(text(data)?), decode_pkt_line(&mut input)?),
        control => (None, control),
    };
    format.negotiate(capability)?;
    if boundary == PktLine::Delim {
        let mut remaining = MAX_ARGUMENTS;
        loop {
            match decode_pkt_line(&mut input)? {
                PktLine::Flush => break,
                PktLine::Data(data) => {
                    remaining = remaining
                        .checked_sub(1)
                        .ok_or(WireError::TooManyArguments)?;
                    command.argument(text(data)?, format)?;
                }
                _ => return Err(WireError::InvalidRequest),
            }
        }
    } else if boundary != PktLine::Flush {
        return Err(WireError::InvalidRequest);
    }
    if !input.is_empty() || matches!(&command, Command::Fetch(args) if args.wants.is_empty()) {
        return Err(WireError::InvalidRequest);
    }
    Ok(command)
}

#[derive(Debug, PartialEq, Eq)]
pub struct RefUpdate<'a> {
    pub old: Option<&'a str>,
    pub new: Option<&'a str>,
    pub name: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Push<'a> {
    pub updates: Vec<RefUpdate<'a>>,
    /// Unverified raw bytes after the command flush. May be empty.
    pub pack: &'a [u8],
}

/// Git push uses receive-pack's update list, not a v2 upload-pack command.
/// Only the first update can carry a NUL-separated capability list.
pub fn parse_push(mut input: &[u8], format: ObjectFormat) -> Result<Push<'_>, WireError> {
    let mut updates = Vec::new();
    let mut names = BTreeSet::new();
    loop {
        let data = match decode_pkt_line(&mut input)? {
            PktLine::Flush if !updates.is_empty() => break,
            PktLine::Data(data) => data,
            _ => return Err(WireError::InvalidRequest),
        };
        if updates.len() >= MAX_ARGUMENTS {
            return Err(WireError::TooManyArguments);
        }
        let line = text(data)?;
        let line = if updates.is_empty() {
            let (update, capability) = match line.split_once('\0') {
                Some((update, caps)) => (update, Some(caps.trim_matches(' '))),
                None => (line, None),
            };
            format.negotiate(capability)?;
            update
        } else {
            line
        };
        let (old, rest) = line.split_once(' ').ok_or(WireError::InvalidArgument)?;
        let (new, name) = rest.split_once(' ').ok_or(WireError::InvalidArgument)?;
        let old = format.oid(old)?;
        let new = format.oid(new)?;
        if old.is_none() && new.is_none() {
            return Err(WireError::InvalidOid);
        }
        if !name.starts_with("refs/") {
            return Err(WireError::InvalidRef);
        }
        validate_ref_name(name)?;
        if !names.insert(name) {
            return Err(WireError::DuplicateRef);
        }
        updates.push(RefUpdate { old, new, name });
    }
    if !input.is_empty() && !input.starts_with(b"PACK") {
        return Err(WireError::InvalidRequest);
    }
    Ok(Push {
        updates,
        pack: input,
    })
}

#[cfg(test)]
mod tests {
    use super::ObjectFormat::{Sha1, Sha256};
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef01234567";
    const LONG_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn packets(lines: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            encode_pkt_line(&mut out, PktLine::Data(line.as_bytes())).unwrap();
        }
        out
    }

    fn request(headers: &[&str], args: &[&str]) -> Vec<u8> {
        let mut out = packets(headers);
        out.extend_from_slice(b"0001");
        out.extend(packets(args));
        out.extend_from_slice(b"0000");
        out
    }

    #[test]
    fn binary_packets_and_controls_have_distinct_encodings() {
        let wire = b"0000000100020004000a\0\xffgit\n";
        let mut input = wire.as_slice();
        let mut encoded = Vec::new();
        for line in [
            PktLine::Flush,
            PktLine::Delim,
            PktLine::ResponseEnd,
            PktLine::Data(b""),
            PktLine::Data(b"\0\xffgit\n"),
        ] {
            assert_eq!(decode_pkt_line(&mut input), Ok(line));
            encode_pkt_line(&mut encoded, line).unwrap();
        }
        assert!(input.is_empty());
        assert_eq!(encoded, wire);
    }

    #[test]
    fn malformed_or_truncated_packet_never_advances_input() {
        for bad in [
            "", "000", "0003", "+005a", " 005a", "0x05a", "0g05a", "0006a", "ffff",
        ] {
            let mut input = bad.as_bytes();
            assert!(decode_pkt_line(&mut input).is_err(), "{bad:?}");
            assert_eq!(input, bad.as_bytes());
        }
        let mut input = b"\xff000".as_slice();
        assert_eq!(decode_pkt_line(&mut input), Err(WireError::InvalidLength));
    }

    #[test]
    fn packet_limit_includes_header_in_both_directions() {
        let mut payload = vec![0; MAX_PKT_BYTES - 4];
        let mut wire = Vec::new();
        encode_pkt_line(&mut wire, PktLine::Data(&payload)).unwrap();
        assert!(wire.starts_with(b"fff0"));
        assert_eq!(
            decode_pkt_line(&mut wire.as_slice()),
            Ok(PktLine::Data(&payload))
        );
        payload.push(0);
        assert_eq!(
            encode_pkt_line(&mut wire, PktLine::Data(&payload)),
            Err(WireError::InvalidLength)
        );
        assert_eq!(wire.len(), MAX_PKT_BYTES);
        let mut too_big = b"fff1".to_vec();
        too_big.extend(payload);
        assert_eq!(
            decode_pkt_line(&mut too_big.as_slice()),
            Err(WireError::InvalidLength)
        );
    }

    #[test]
    fn advertises_only_supported_commands_and_repository_format() {
        assert_eq!(
            encode_advertisement(Sha256).unwrap(),
            b"000eversion 2\n000cls-refs\n000afetch\n0019object-format=sha256\n0000"
        );
        assert_eq!(
            encode_advertisement(Sha1).unwrap(),
            b"000eversion 2\n000cls-refs\n000afetch\n0017object-format=sha1\n0000"
        );
    }

    #[test]
    fn ls_refs_supports_prefixes_and_optional_lf() {
        let wire = request(
            &["command=ls-refs\n", "object-format=sha256\n"],
            &[
                "peel",
                "symrefs\n",
                "ref-prefix HEAD",
                "ref-prefix refs/heads/\n",
            ],
        );
        assert_eq!(
            parse_request(&wire, Sha256),
            Ok(Command::LsRefs(LsRefs {
                peel: true,
                symrefs: true,
                prefixes: vec!["HEAD", "refs/heads/"],
            }))
        );
        let empty = b"0014command=ls-refs\n0000";
        assert_eq!(
            parse_request(empty, Sha1),
            Ok(Command::LsRefs(LsRefs::default()))
        );
        assert_eq!(
            parse_request(empty, Sha256),
            Err(WireError::UnsupportedCapability)
        );
    }

    #[test]
    fn commands_and_capabilities_are_exact_and_cannot_repeat() {
        for header in [
            "agent=git",
            "fetch",
            "ls-refs",
            "object-format=sha256",
            "object-format=sha1\0",
            "object-format=md5",
        ] {
            let wire = request(&["command=ls-refs", header], &[]);
            assert_eq!(
                parse_request(&wire, Sha1),
                Err(WireError::UnsupportedCapability)
            );
        }
        for headers in [
            ["command=push"].as_slice(),
            &["command=ls-refs", "command=fetch"],
            &[
                "command=ls-refs",
                "object-format=sha1",
                "object-format=sha1",
            ],
        ] {
            assert!(parse_request(&request(headers, &[]), Sha1).is_err());
        }
    }

    #[test]
    fn rejects_misplaced_controls_truncation_and_trailing_bytes() {
        for tail in [
            "",
            "0001",
            "0002",
            "000100010000",
            "00010002",
            "00000000",
            "00000002",
            "0000x",
            "000100040000",
        ] {
            let wire = format!("0014command=ls-refs\n{tail}");
            assert!(parse_request(wire.as_bytes(), Sha1).is_err(), "{tail}");
        }
        let mut wire = request(&["command=ls-refs"], &["peel", "ref-prefix refs/"]);
        while wire.pop().is_some() {
            assert!(parse_request(&wire, Sha1).is_err());
        }
    }

    #[test]
    fn fetch_and_push_reject_uppercase_object_ids() {
        for (format, id) in [(Sha1, ID), (Sha256, LONG_ID)] {
            let mixed = id.replacen('a', "A", 1);
            let fetch = request(
                &["command=fetch", format.capability()],
                &[&format!("want {mixed}")],
            );
            assert_eq!(parse_request(&fetch, format), Err(WireError::InvalidOid));
            let mut push = packets(&[&format!(
                "{id} {mixed} refs/heads/main\0{}",
                format.capability()
            )]);
            push.extend_from_slice(b"0000");
            assert_eq!(parse_push(&push, format), Err(WireError::InvalidOid));
        }
    }

    #[test]
    fn fetch_validates_ids_and_requires_done_to_be_last_if_present() {
        let want = format!("want {LONG_ID}\n");
        let have_id = "a".repeat(64);
        let have = format!("have {have_id}");
        let headers = ["command=fetch", "object-format=sha256"];
        let wire = request(
            &headers,
            &[
                "thin-pack",
                "ofs-delta",
                "include-tag",
                "no-progress",
                &want,
                &have,
                "done",
            ],
        );
        assert_eq!(
            parse_request(&wire, Sha256),
            Ok(Command::Fetch(Fetch {
                wants: vec![LONG_ID],
                haves: vec![&have_id],
                thin_pack: true,
                ofs_delta: true,
                include_tag: true,
                no_progress: true,
                done: true,
            }))
        );
        let sha1 = request(
            &["command=fetch", "object-format=sha1"],
            &[&format!("want {ID}")],
        );
        assert!(parse_request(&sha1, Sha1).is_ok());
        for bad in [
            format!("want {ID}"),
            format!("have {}", "x".repeat(64)),
            format!("want {}", "0".repeat(64)),
            "want-ref refs/heads/main".into(),
            "filter blob:none".into(),
            "done\r\n".into(),
            "done\nthin-pack".into(),
        ] {
            assert!(parse_request(&request(&headers, &[&want, &bad]), Sha256).is_err());
        }
        assert!(parse_request(&request(&headers, &[&want, "done", &have]), Sha256).is_err());
        assert!(parse_request(&request(&headers, &["done"]), Sha256).is_err());
    }

    #[test]
    fn unsafe_names_are_rejected_in_prefixes_and_updates() {
        for name in [
            "",
            "-x",
            "refs/heads/-x",
            "refs/heads/a..b",
            "refs/heads/a\0b",
            "refs/heads/a@{1}",
            "refs/heads/\x7f",
            "refs/heads/\t",
            "refs/heads/\u{85}",
            "refs//a",
            "refs/.x",
            "refs/a.lock",
            "refs/x y",
            "refs/x\\y",
        ] {
            assert_eq!(validate_ref_name(name), Err(WireError::InvalidRef));
            let wire = request(&["command=ls-refs"], &[&format!("ref-prefix {name}")]);
            assert!(parse_request(&wire, Sha1).is_err(), "{name:?}");
            let mut push = packets(&[&format!("{ID} {ID} {name}")]);
            push.extend_from_slice(b"0000");
            assert!(parse_push(&push, Sha1).is_err(), "{name:?}");
        }
        assert!(validate_ref_name("refs/heads/").is_err());
        assert!(validate_ref_name("refs/heads/topic/a-b").is_ok());
    }

    #[test]
    fn receive_pack_separates_updates_from_binary_pack() {
        let zero = "0".repeat(64);
        let mut wire = packets(&[
            &format!("{zero} {LONG_ID} refs/heads/main\0 object-format=sha256\n"),
            &format!("{LONG_ID} {zero} refs/tags/old"),
        ]);
        wire.extend_from_slice(b"0000PACK\0\xff0000");
        let push = parse_push(&wire, Sha256).unwrap();
        assert_eq!(
            push.updates,
            [
                RefUpdate {
                    old: None,
                    new: Some(LONG_ID),
                    name: "refs/heads/main"
                },
                RefUpdate {
                    old: Some(LONG_ID),
                    new: None,
                    name: "refs/tags/old"
                },
            ]
        );
        assert_eq!(push.pack, b"PACK\0\xff0000");
        assert!(parse_push(&wire, Sha1).is_err());
    }

    #[test]
    fn rejects_conflicting_or_malformed_pushes() {
        let update = format!("{ID} {ID} refs/heads/topic");
        for lines in [
            vec![],
            vec![update.clone(), update.clone()],
            vec![format!("{update}\0object-format=sha1 atomic")],
            vec![update.clone(), format!("{update}2\0object-format=sha1")],
            vec![format!("{LONG_ID} {ID} refs/heads/topic")],
            vec![format!("{ID} {ID} HEAD")],
            vec![format!("{0} {0} refs/tags/tag", "0".repeat(40))],
        ] {
            let mut wire = packets(&lines.iter().map(String::as_str).collect::<Vec<_>>());
            wire.extend_from_slice(b"0000");
            assert!(parse_push(&wire, Sha1).is_err());
        }
        let mut wire = packets(&[&update]);
        assert!(parse_push(&wire, Sha1).is_err());
        wire.extend_from_slice(b"00000000");
        assert!(parse_push(&wire, Sha1).is_err());
    }

    #[test]
    fn counts_every_argument_and_update_before_collecting_more() {
        let mut flags = vec!["peel"; MAX_ARGUMENTS];
        assert!(parse_request(&request(&["command=ls-refs"], &flags), Sha1).is_ok());
        flags.push("peel");
        assert_eq!(
            parse_request(&request(&["command=ls-refs"], &flags), Sha1),
            Err(WireError::TooManyArguments)
        );

        let mut push = Vec::new();
        for i in 0..MAX_ARGUMENTS {
            push.extend(packets(&[&format!("{ID} {ID} refs/heads/b{i}")]));
        }
        let end = push.len();
        push.extend_from_slice(b"0000");
        assert!(parse_push(&push, Sha1).is_ok());
        push.truncate(end);
        push.extend(packets(&[&format!("{ID} {ID} refs/heads/extra")]));
        push.extend_from_slice(b"0000");
        assert_eq!(parse_push(&push, Sha1), Err(WireError::TooManyArguments));
    }
}
