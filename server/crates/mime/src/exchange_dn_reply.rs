//! Canonical Exchange Reply-To for a single authorized mailbox (#1554, #1555).
//!
//! Supply one independently verified, uniquely owned directory record for the
//! current tenant. Never build the record from message headers. This helper
//! neither authenticates a sender nor grants send-as or delegation rights.
//! Apply to an unsigned copy before signing. Preserve the original for verification.

use crate::mime_header_line_fold_guard as wire;
use std::collections::BTreeSet;
use std::ops::Range;

const MAX_ENTRIES: usize = 128;
const MAX_SMTP_BYTES: usize = 254;
const MAX_DN_BYTES: usize = 1024;
const SOFT_LINE_BYTES: usize = 78;

/// Bare directory values, without protocol prefixes. Only `Smtp` declares
/// a primary. Historical X500 and current legacy DNs share a lookup namespace.
#[derive(Clone, Copy)]
pub enum ReplyAddress<'a> {
    Smtp(&'a str),
    SmtpAlias(&'a str),
    X500(&'a str),
    LegacyExchangeDn(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyError {
    LimitExceeded,
    MissingPrimary,
    Ambiguous,
    InvalidSmtp,
    InvalidDn,
    InvalidOriginator,
    UnknownAddress,
    Headers(wire::Denial),
    Allocation,
}

use ReplyError::*;

impl std::fmt::Display for ReplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Exchange reply rejected ({self:?})")
    }
}

impl std::error::Error for ReplyError {}

/// Validated primary and case-insensitive directory keys. No first-match
/// selection, even when two entries differ only in spelling.
pub struct ReplyIdentity {
    primary: String,
    smtp_keys: BTreeSet<String>,
    dn_keys: BTreeSet<String>,
}

impl ReplyIdentity {
    /// Accept exactly one primary, at most one current DN and distinct aliases.
    pub fn new(entries: &[ReplyAddress<'_>]) -> Result<Self, ReplyError> {
        if entries.len() > MAX_ENTRIES {
            return Err(LimitExceeded);
        }
        let mut primary = None;
        let mut has_current_dn = false;
        let mut smtp_keys = BTreeSet::new();
        let mut dn_keys = BTreeSet::new();
        for &entry in entries {
            let inserted = match entry {
                ReplyAddress::Smtp(value) | ReplyAddress::SmtpAlias(value) => {
                    let (local, domain) = mailbox(value)?;
                    if matches!(entry, ReplyAddress::Smtp(_)) {
                        if primary.is_some() {
                            return Err(Ambiguous);
                        }
                        primary = Some(format!("{local}@{}", domain.to_ascii_lowercase()));
                    }
                    smtp_keys.insert(value.to_ascii_lowercase())
                }
                ReplyAddress::X500(value) | ReplyAddress::LegacyExchangeDn(value) => {
                    if matches!(entry, ReplyAddress::LegacyExchangeDn(_))
                        && std::mem::replace(&mut has_current_dn, true)
                    {
                        return Err(Ambiguous);
                    }
                    dn_keys.insert(dn_key(value)?)
                }
            };
            if !inserted {
                return Err(Ambiguous);
            }
        }
        Ok(Self {
            primary: primary.ok_or(MissingPrimary)?,
            smtp_keys,
            dn_keys,
        })
    }

    /// Resolve a typed target to the primary, retaining the directory's
    /// local-part spelling. Unknown DNs never fall back to SMTP.
    pub fn canonical_address(&self, target: ReplyAddress<'_>) -> Result<&str, ReplyError> {
        let known = match target {
            ReplyAddress::Smtp(value) | ReplyAddress::SmtpAlias(value) => {
                mailbox(value)?;
                self.smtp_keys.contains(&value.to_ascii_lowercase())
            }
            ReplyAddress::X500(value) | ReplyAddress::LegacyExchangeDn(value) => {
                self.dn_keys.contains(&dn_key(value)?)
            }
        };
        known.then_some(self.primary.as_str()).ok_or(UnknownAddress)
    }

    /// Rewrite a complete CRLF-framed message, inserting Reply-To after From
    /// when absent. Require a single matching SMTP author and, if supplied,
    /// a matching SMTP Sender. An explicit Reply-To must resolve independently.
    /// Accept a bare mailbox or slash DN, or a value prefixed by SMTP, X500
    /// or LegacyExchangeDN and a colon. Simple ASCII display names are discarded
    /// on replacement. Other fields and the opaque body retain their exact bytes.
    /// Pass trusted Unix seconds in UTC to the shared header guard.
    pub fn rewrite_reply_to(&self, raw: &[u8], now_utc: i64) -> Result<Vec<u8>, ReplyError> {
        let report = wire::inspect(raw, wire::Policy::MAX, now_utc).map_err(Headers)?;
        let headers =
            std::str::from_utf8(&raw[..report.header_bytes]).map_err(|_| InvalidOriginator)?;
        let range = self.reply_range(headers)?;
        let field = self.reply_field();
        let size = (raw.len() - range.len())
            .checked_add(field.len())
            .ok_or(LimitExceeded)?;
        let mut output = Vec::new();
        output.try_reserve_exact(size).map_err(|_| Allocation)?;
        output.extend_from_slice(&raw[..range.start]);
        output.extend_from_slice(field.as_bytes());
        // Check the expanded header count and byte budget before copying the body.
        let body_start = report.header_bytes + b"\r\n".len();
        output.extend_from_slice(&raw[range.end..body_start]);
        wire::inspect(&output, wire::Policy::MAX, now_utc).map_err(Headers)?;
        output.extend_from_slice(&raw[body_start..]);
        Ok(output)
    }

    fn reply_range(&self, headers: &str) -> Result<Range<usize>, ReplyError> {
        let mut lines = headers.split_inclusive('\n').peekable();
        let mut offset = 0;
        let mut from_end = None;
        let mut reply = None;
        // Walk only validated physical lines. The guard has already checked
        // singleton counts, CRLFs, hidden fields and the terminating separator.
        while let Some(line) = lines.next() {
            let start = offset;
            offset += line.len();
            while let Some(fold) = lines.next_if(|s| s.starts_with([' ', '\t'])) {
                offset += fold.len();
            }
            let (name, value) = headers[start..offset]
                .split_once(':')
                .ok_or(InvalidOriginator)?;
            let is_reply = name.eq_ignore_ascii_case("Reply-To");
            let is_from = name.eq_ignore_ascii_case("From");
            if !is_reply && !is_from && !name.eq_ignore_ascii_case("Sender") {
                if competing_field(name) {
                    return Err(Ambiguous);
                }
                continue;
            }
            // RFC 5322 unfolding removes only CRLF. Spaces within a DN
            // remain significant, including those at a fold.
            let unfolded = value.replace("\r\n", "");
            let address = single_address(unfolded.trim_ascii())?;
            if is_reply {
                self.canonical_address(reply_target(address)?)?;
                reply = Some(start..offset);
            } else {
                self.canonical_address(ReplyAddress::Smtp(address))?;
                if is_from {
                    from_end = Some(offset);
                }
            }
        }
        let end = from_end.ok_or(InvalidOriginator)?;
        Ok(reply.unwrap_or(end..end))
    }

    fn reply_field(&self) -> String {
        // A validated mailbox fits on a continuation by itself. Never split
        // a local part or domain to satisfy the recommended 78 columns.
        if "Reply-To: ".len() + self.primary.len() <= SOFT_LINE_BYTES {
            format!("Reply-To: {}\r\n", self.primary)
        } else {
            format!("Reply-To:\r\n {}\r\n", self.primary)
        }
    }
}

fn competing_field(name: &str) -> bool {
    name.get(.."Resent-".len())
        .is_some_and(|s| s.eq_ignore_ascii_case("Resent-"))
        || [
            "Reply_To",
            "ReplyTo",
            "X-Reply-To",
            "Mail-Reply-To",
            "Mail-Followup-To",
        ]
        .iter()
        .any(|other| name.eq_ignore_ascii_case(other))
}

// A deliberately narrow name-addr profile. No comments, groups, address-like
// display names, encoded words, trailing junk or recovery by comma splitting.
fn single_address(value: &str) -> Result<&str, ReplyError> {
    let Some((display, rest)) = value.split_once('<') else {
        return Ok(value);
    };
    let display = display.trim_end_matches([' ', '\t']);
    let quoted = display.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
    let text = quoted.unwrap_or(display);
    if (!display.is_empty() && text.trim_ascii().is_empty())
        || !text.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b" .'-\t".contains(&b) || (quoted.is_some() && b == b',')
        })
    {
        return Err(InvalidOriginator);
    }
    rest.strip_suffix('>').ok_or(InvalidOriginator)
}

fn reply_target(value: &str) -> Result<ReplyAddress<'_>, ReplyError> {
    match value.split_once(':') {
        Some((kind, v)) if kind.eq_ignore_ascii_case("SMTP") => Ok(ReplyAddress::Smtp(v)),
        Some((kind, v)) if kind.eq_ignore_ascii_case("X500") => Ok(ReplyAddress::X500(v)),
        Some((kind, v)) if kind.eq_ignore_ascii_case("LegacyExchangeDN") => {
            Ok(ReplyAddress::LegacyExchangeDn(v))
        }
        Some(_) => Err(InvalidOriginator),
        None if value.starts_with('/') => Ok(ReplyAddress::LegacyExchangeDn(value)),
        None => Ok(ReplyAddress::Smtp(value)),
    }
}

// Exchange uses ASCII dot-atoms with dotted DNS domains. Reserve ambiguous
// slash DNs and IMCEAEX for directory resolution outside this MIME helper.
fn mailbox(value: &str) -> Result<(&str, &str), ReplyError> {
    if value.len() > MAX_SMTP_BYTES {
        return Err(LimitExceeded);
    }
    let (local, domain) = value.split_once('@').ok_or(InvalidSmtp)?;
    if local.len() > 64
        || local.starts_with('/')
        || local.contains("=?")
        || local
            .get(.."IMCEAEX-".len())
            .is_some_and(|p| p.eq_ignore_ascii_case("IMCEAEX-"))
        || local.split('.').any(str::is_empty)
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-./=?^_`{|}~".contains(&b))
        || !domain.contains('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(InvalidSmtp);
    }
    Ok((local, domain))
}

fn dn_key(value: &str) -> Result<String, ReplyError> {
    if value.len() > MAX_DN_BYTES {
        return Err(LimitExceeded);
    }
    let mut parts = value.strip_prefix('/').ok_or(InvalidDn)?.split('/');
    for required in ["o", "ou", "cn"] {
        component(parts.next().ok_or(InvalidDn)?, required)?;
    }
    for part in parts {
        component(part, "cn")?;
    }
    Ok(value.to_ascii_lowercase())
}

fn component(part: &str, expected: &str) -> Result<(), ReplyError> {
    let (key, value) = part.split_once('=').ok_or(InvalidDn)?;
    if !key.eq_ignore_ascii_case(expected)
        || matches!(value, "" | "." | "..")
        || value.trim_ascii() != value
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .-_+'()".contains(&b))
    {
        return Err(InvalidDn);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use ReplyAddress::*;

    const NOW: i64 = 1_800_000_000;
    const PRIMARY: &str = "Ada+Mail@example.test";
    const ALIAS: &str = "old@example.test";
    const OLD: &str = "/o=Example/ou=Old Group/cn=Recipients/cn=Ada";
    const CURRENT: &str = "/o=Example/ou=Group (A)/cn=Recipients/cn=Ada_1";
    const ENTRIES: [ReplyAddress<'static>; 4] = [
        X500(OLD),
        SmtpAlias(ALIAS),
        Smtp("Ada+Mail@EXAMPLE.TEST"),
        LegacyExchangeDn(CURRENT),
    ];

    #[test]
    fn all_typed_targets_resolve_without_order_dependence() -> Result<(), ReplyError> {
        let mut entries = ENTRIES;
        for _ in 0..entries.len() {
            entries.rotate_left(1);
            let identity = ReplyIdentity::new(&entries)?;
            for target in [
                Smtp("ada+mail@Example.test"),
                SmtpAlias("OLD@EXAMPLE.TEST"),
                X500(CURRENT),
                LegacyExchangeDn("/O=example/OU=OLD GROUP/CN=Recipients/CN=ada"),
            ] {
                assert_eq!(identity.canonical_address(target), Ok(PRIMARY));
            }
            assert_eq!(
                identity.canonical_address(Smtp("other@example.test")),
                Err(UnknownAddress)
            );
            assert_eq!(
                identity.canonical_address(X500("/o=Example/ou=Other/cn=Ada")),
                Err(UnknownAddress)
            );
        }
        Ok(())
    }

    #[test]
    fn rewrites_only_the_complete_reply_field_and_is_idempotent() -> Result<(), ReplyError> {
        let identity = ReplyIdentity::new(&ENTRIES)?;
        let before = concat!(
            "Received: trace\r\nReceived: second\r\n",
            "fRoM: \"Example, Ada\"\r\n\t<old@example.test>\r\n",
            "Sender: Ada+Mail@example.test\r\n",
        );
        let after = "Subject: test\r\n  folded text\r\n\r\nReply-To: ignored\n";
        for target in [
            "SMTP:old@Example.Test",
            "Ada <old@example.test>",
            "x500:/O=example/OU=Old\r\n Group/CN=Recipients/CN=Ada",
            "LegacyExchangeDN:/o=Example/ou=Group (A)/cn=Recipients/cn=Ada_1",
            CURRENT,
            OLD,
        ] {
            let mut raw = format!("{before}rEpLy-To:\t{target}\r\n{after}").into_bytes();
            raw.extend_from_slice(b"\0\xff\r\n");
            let mut expected = format!("{before}Reply-To: {PRIMARY}\r\n{after}").into_bytes();
            expected.extend_from_slice(b"\0\xff\r\n");
            let out = identity.rewrite_reply_to(&raw, NOW)?;
            assert_eq!(out, expected);
            assert_eq!(identity.rewrite_reply_to(&raw, NOW)?, out);
            assert_eq!(identity.rewrite_reply_to(&out, NOW + 1)?, out);
        }
        Ok(())
    }

    #[test]
    fn inserts_after_the_whole_from_field_only_when_absent() -> Result<(), ReplyError> {
        let identity = ReplyIdentity::new(&ENTRIES)?;
        let raw = b"From: Ada\r\n <old@example.test>\r\nX-Note: keep\r\n\r\n";
        assert_eq!(
            identity.rewrite_reply_to(raw, 0)?,
            b"From: Ada\r\n <old@example.test>\r\nReply-To: Ada+Mail@example.test\r\nX-Note: keep\r\n\r\n"
        );
        for now in [-1, i64::MAX] {
            assert_eq!(
                identity.rewrite_reply_to(raw, now),
                Err(Headers(wire::Denial::InvalidClock))
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_or_ambiguous_directory_evidence() {
        for entries in [
            vec![],
            vec![SmtpAlias(ALIAS)],
            vec![X500(OLD), LegacyExchangeDn(CURRENT)],
        ] {
            assert_eq!(ReplyIdentity::new(&entries).err(), Some(MissingPrimary));
        }
        for pair in [
            [Smtp(ALIAS), X500(OLD)],
            [SmtpAlias("ADA+MAIL@EXAMPLE.TEST"), X500(OLD)],
            [SmtpAlias(ALIAS), SmtpAlias("OLD@EXAMPLE.TEST")],
            [LegacyExchangeDn(OLD), LegacyExchangeDn(CURRENT)],
            [
                X500(OLD),
                LegacyExchangeDn("/O=EXAMPLE/ou=old group/cn=recipients/cn=ada"),
            ],
            [X500(OLD), X500(OLD)],
        ] {
            assert_eq!(
                ReplyIdentity::new(&[Smtp(PRIMARY), pair[0], pair[1]]).err(),
                Some(Ambiguous)
            );
        }
    }

    #[test]
    fn rejects_malformed_typed_values_even_on_unused_aliases() -> Result<(), ReplyError> {
        let identity = ReplyIdentity::new(&ENTRIES)?;
        for bad in [
            "",
            "@example.test",
            "a@",
            "a@b@c.test",
            "a@example",
            "a@.test",
            "a@example..test",
            "a@-example.test",
            "a@example-.test",
            "a@example.test.",
            "a..b@example.test",
            ".a@example.test",
            "a.@example.test",
            "a@ example.test",
            "a@example.test ",
            "<a@example.test>",
            "a@example.test\r\nBcc: b@example.test",
            "a\0@example.test",
            "a\u{202e}@example.test",
            "=?a?b?YQ==?=@example.test",
            "/o=A/ou=B/cn=C@example.test",
            "imceaex-_o=A_ou=B_cn=C@example.test",
        ] {
            assert_eq!(identity.canonical_address(Smtp(bad)), Err(InvalidSmtp));
            assert_eq!(
                ReplyIdentity::new(&[Smtp(PRIMARY), SmtpAlias(bad)]).err(),
                Some(InvalidSmtp)
            );
        }
        for bad in [
            "",
            "cn=Ada",
            "/o=A/cn=Ada",
            "/o=A/ou=B",
            "/o=A/ou=/cn=Ada",
            "/o=A/ou=B/cn=",
            "/o=A/ou=B/cn=..",
            "/o=A/ou=B/cn=Ada/",
            "/o=A/ou=B/cn=Ada/ou=C",
            "/o=A/ou=B/cn=Ada=Joe",
            "/o=A/ou=B/cn= Ada",
            "/o=A/ou=B/cn=Ada\\",
            "/o=A/ou=B/cn=Ada\r\n X",
            "/o=A/ou=B/cn=Ada\0",
            "/o=A/ou=B/cn=Ada@example.test",
            "/o=A/ou=B/cn=Ada,Joe",
            "/o=A/ou=B/cn=\u{200b}Ada",
        ] {
            assert_eq!(identity.canonical_address(X500(bad)), Err(InvalidDn));
            assert_eq!(
                ReplyIdentity::new(&[Smtp(PRIMARY), LegacyExchangeDn(bad)]).err(),
                Some(InvalidDn)
            );
        }
        Ok(())
    }

    #[test]
    fn never_recovers_by_selecting_the_first_or_falling_back_to_from() -> Result<(), ReplyError> {
        let identity = ReplyIdentity::new(&ENTRIES)?;
        for value in [
            "",
            " \t",
            "<>",
            "other@example.test",
            "old@example.test, old@example.test",
            "group:old@example.test;",
            "old@example.test (other@example.test)",
            "\"other@example.test\" <old@example.test>",
            "other@example.test <old@example.test>",
            "=?UTF-8?Q?other=40example.test?= <old@example.test>",
            "Ada <old@example.test> extra",
            "<old@example.test><old@example.test>",
            "old@\r\n example.test",
            "old@example.test\r\n Bcc: other@example.test",
            "X500:/o=Example/ou=Old  Group/cn=Recipients/cn=Ada",
            "X500:old@example.test",
            "LegacyExchangeDN:",
            "SMTP:SMTP:old@example.test",
            "EX:/o=Example/ou=Old Group/cn=Recipients/cn=Ada",
            "SMTP: /o=A/ou=B/cn=C",
        ] {
            let raw = format!("From: {PRIMARY}\r\nReply-To: {value}\r\n\r\n");
            assert!(
                identity.rewrite_reply_to(raw.as_bytes(), NOW).is_err(),
                "{value:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_spoofed_originators_and_ambiguous_framing() -> Result<(), ReplyError> {
        let identity = ReplyIdentity::new(&ENTRIES)?;
        for raw in [
            "", "From: old@example.test\r\n", "From: old@example.test\n\n",
            "Reply-To: old@example.test\r\n\r\nFrom: old@example.test",
            "From:\r\nReply-To: old@example.test\r\n\r\n",
            "From: other@example.test\r\nReply-To: old@example.test\r\n\r\n",
            "From: old@example.test, old@example.test\r\n\r\n",
            "From: old@example.test\r\nfROM: old@example.test\r\n\r\n",
            "From: old@example.test\r\nSender: other@example.test\r\n\r\n",
            "From: old@example.test\r\nReply-To: old@example.test\r\nrEpLy-To: old@example.test\r\n\r\n",
            "From: old@example.test\r\nReply-To : other@example.test\r\n\r\n",
            "From: old@example.test\r\nSubject: ok\r\n\tReply-To: other@example.test\r\n\r\n",
            "From: old@example.test\r\nReply_To: other@example.test\r\n\r\n",
            "From: old@example.test\r\nResent-From: other@example.test\r\n\r\n",
            "From: old@example.test\r\nMail-Reply-To: other@example.test\r\n\r\n",
            "From: old@example.test\r\nSubject: a\0b\r\n\r\n",
        ] {
            assert!(identity.rewrite_reply_to(raw.as_bytes(), NOW).is_err(), "{raw:?}");
        }
        Ok(())
    }

    #[test]
    fn folds_before_the_mailbox_only_above_78_columns() -> Result<(), ReplyError> {
        for length in [68, 69, 254] {
            let address = if length == 254 {
                format!(
                    "{}@{}.{}.{}",
                    "a".repeat(64),
                    "b".repeat(63),
                    "c".repeat(63),
                    "d".repeat(61)
                )
            } else {
                format!(
                    "{}@example.test",
                    "a".repeat(length - "@example.test".len())
                )
            };
            assert_eq!(address.len(), length);
            let identity = ReplyIdentity::new(&[Smtp(&address)])?;
            let raw = format!("From: {address}\r\n\r\n");
            let fold = if length == 68 { "" } else { "\r\n" };
            let expected = format!("From: {address}\r\nReply-To:{fold} {address}\r\n\r\n");
            let out = identity.rewrite_reply_to(raw.as_bytes(), NOW)?;
            assert_eq!(out, expected.as_bytes());
            assert_eq!(identity.rewrite_reply_to(&out, NOW)?, out);
            if length == 254 {
                assert_eq!(
                    ReplyIdentity::new(&[Smtp(&format!("{address}x"))]).err(),
                    Some(LimitExceeded)
                );
            }
        }
        for invalid in [
            format!("{}@example.test", "a".repeat(65)),
            format!("a@{}.test", "b".repeat(64)),
        ] {
            assert_eq!(
                ReplyIdentity::new(&[Smtp(&invalid)]).err(),
                Some(InvalidSmtp)
            );
        }
        Ok(())
    }

    #[test]
    fn directory_and_wire_limits_are_inclusive() -> Result<(), ReplyError> {
        let prefix = "/o=A/ou=B/cn=";
        let dn = format!("{prefix}{}", "x".repeat(MAX_DN_BYTES - prefix.len()));
        let identity = ReplyIdentity::new(&[Smtp(PRIMARY), X500(&dn)])?;
        assert_eq!(identity.canonical_address(X500(&dn)), Ok(PRIMARY));
        assert_eq!(
            identity.canonical_address(X500(&format!("{dn}x"))),
            Err(LimitExceeded)
        );

        let aliases: Vec<_> = (0..MAX_ENTRIES)
            .map(|n| format!("a{n}@example.test"))
            .collect();
        let mut entries: Vec<_> = aliases.iter().map(|s| SmtpAlias(s)).collect();
        entries[0] = Smtp(PRIMARY);
        ReplyIdentity::new(&entries)?;
        entries.push(X500(OLD));
        assert_eq!(ReplyIdentity::new(&entries).err(), Some(LimitExceeded));

        let limits = wire::Policy::MAX;
        let trace = "Received: trace\r\n".repeat(limits.max_headers - 2);
        let raw = format!("{trace}From: {PRIMARY}\r\n\r\n");
        identity.rewrite_reply_to(raw.as_bytes(), NOW)?;
        let full = format!("Received: extra\r\n{raw}");
        wire::inspect(full.as_bytes(), limits, NOW).map_err(Headers)?;
        assert!(identity.rewrite_reply_to(full.as_bytes(), NOW).is_err());

        let line = "a".repeat(limits.max_line_bytes - "Subject: ".len());
        let raw = format!("Subject: {line}\r\nFrom: {PRIMARY}\r\n\r\n");
        identity.rewrite_reply_to(raw.as_bytes(), NOW)?;
        assert!(identity
            .rewrite_reply_to(
                format!("Subject: {line}x\r\nFrom: {PRIMARY}\r\n\r\n").as_bytes(),
                NOW
            )
            .is_err());
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5322_1554_1555_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_bodies_and_legal_folding_leave_the_same_target(
            indent in "[ \t]{1,12}",
            body in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let mut raw = format!("Reply-To: Ada\r\n{indent}<{ALIAS}>\r\nFrom: {PRIMARY}\r\n\r\n")
                .into_bytes();
            let mut expected = format!("Reply-To: {PRIMARY}\r\nFrom: {PRIMARY}\r\n\r\n")
                .into_bytes();
            raw.extend_from_slice(&body);
            expected.extend_from_slice(&body);
            let result = ReplyIdentity::new(&ENTRIES)
                .and_then(|identity| identity.rewrite_reply_to(&raw, NOW));
            prop_assert_eq!(result, Ok(expected));
        }
    }
}
