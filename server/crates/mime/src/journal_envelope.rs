//! Envelope journal reports. Supply transport facts, including blind recipients
//! and each list expansion, independently of the original message headers.
//! Reports contain confidential routing information and belong in the journal.
//!
//! The text part records one To, Cc or Bcc line per recipient in input order.
//! Each Expanded line carries the list name and member separated by a tab.
//! Empty Expanded and On-Behalf-Of fields denote absent values. Timestamp
//! records Unix seconds and the outer Date expresses the same instant in UTC.

use std::time::{Duration, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::{bytes::find, header_value, parse_address, parse_media_type};

/// SMTP submission limits. Count every delivery and expansion, even duplicates.
pub const MAX_RECIPIENTS: usize = 1_000;
pub const MAX_ORIGINAL_BYTES: usize = 150 << 20;
pub const MAX_METADATA_BYTES: usize = 256 << 10;
pub(crate) const MAX_FRAMING_BYTES: usize = 1024;
const TEXT_HEADERS: &str =
    "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
const MESSAGE_HEADERS: &str = concat!(
    "Content-Type: message/rfc822\r\n",
    "Content-Transfer-Encoding: binary\r\n",
    "Content-Disposition: attachment; filename=\"original.eml\"\r\n\r\n",
);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Recipient<'a> {
    To(&'a str),
    Cc(&'a str),
    Bcc(&'a str),
}

/// One list-to-member association. Keep separate entries for overlapping lists.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Expansion<'a> {
    pub list: &'a str,
    pub member: &'a str,
}

#[derive(Clone, PartialEq, Eq)]
pub struct JournalEnvelope<'a> {
    /// Supply bare mailbox paths for all addresses, without display names.
    pub sender: &'a str,
    /// ASCII message identifier with optional enclosing angle brackets.
    pub message_id: &'a str,
    pub recipients: Vec<Recipient<'a>>,
    pub expanded: Vec<Expansion<'a>>,
    pub on_behalf_of: Option<&'a str>,
    /// Whole UTC seconds since the Unix epoch, through the end of year 9999.
    pub timestamp_unix: u64,
}

impl std::fmt::Debug for Recipient<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Recipient [redacted]")
    }
}

impl std::fmt::Debug for Expansion<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Expansion [redacted]")
    }
}

impl std::fmt::Debug for JournalEnvelope<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JournalEnvelope [redacted]")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalError {
    InvalidField,
    RecipientCount,
    MessageSize,
    MetadataSize,
    BoundaryCollision,
    MalformedReport,
}

use JournalError::*;

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            InvalidField => "invalid journal envelope field",
            RecipientCount => "journal recipient count outside allowed range",
            MessageSize => "journal message size outside allowed range",
            MetadataSize => "journal metadata exceeds size limit",
            BoundaryCollision => "all journal MIME boundaries collide",
            MalformedReport => "malformed journal report",
        })
    }
}
impl std::error::Error for JournalError {}

fn field(value: &str, limit: usize) -> Result<(), JournalError> {
    if value.is_empty()
        || value.len() > limit
        || value.trim() != value
        || value.contains(['\u{2028}', '\u{2029}'])
        || value.contains(char::is_control)
    {
        return Err(InvalidField);
    }
    Ok(())
}

fn mailbox(value: &str) -> Result<(), JournalError> {
    field(value, 254)?;
    // The header parser tolerates whitespace after @, unlike an SMTP path.
    let (local, domain) = value.rsplit_once('@').ok_or(InvalidField)?;
    if local.len() > 64 || domain.contains(char::is_whitespace) {
        return Err(InvalidField);
    }
    if !domain.starts_with('[')
        && domain.split('.').any(|label| {
            label.is_empty()
                || (label.is_ascii() && label.len() > 63)
                || label.starts_with('-')
                || label.ends_with('-')
                || label
                    .bytes()
                    .any(|b| b.is_ascii() && !b.is_ascii_alphanumeric() && b != b'-')
        })
    {
        return Err(InvalidField);
    }
    // Parse a single path, excluding display names, groups and trailing comments.
    // Keep the supplied octets, including quoting and local-part case.
    parse_address(format!("<{value}>").as_bytes()).map_err(|_| InvalidField)?;
    Ok(())
}

pub(crate) fn message_id(id: &str) -> Result<(), JournalError> {
    field(id, 512)?;
    let bare = id
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(id);
    let parsed = parse_address(bare.as_bytes()).map_err(|_| InvalidField)?;
    if !bare.is_ascii() || bare.contains(' ') || parsed.address != bare.as_bytes() {
        return Err(InvalidField);
    }
    Ok(())
}

fn metadata(envelope: &JournalEnvelope<'_>) -> Result<String, JournalError> {
    let count = envelope
        .recipients
        .len()
        .saturating_add(envelope.expanded.len());
    if !(1..=MAX_RECIPIENTS).contains(&count) {
        return Err(RecipientCount);
    }
    mailbox(envelope.sender)?;
    message_id(envelope.message_id)?;
    let mut block = format!(
        "Sender: {}\r\nMessage-Id: {}\r\nRecipients:\r\n",
        envelope.sender, envelope.message_id
    );
    for recipient in &envelope.recipients {
        let (label, address) = match *recipient {
            Recipient::To(a) => ("To: ", a),
            Recipient::Cc(a) => ("Cc: ", a),
            Recipient::Bcc(a) => ("Bcc: ", a),
        };
        mailbox(address)?;
        block.push_str(label);
        block.push_str(address);
        block.push_str("\r\n");
    }
    if envelope.expanded.is_empty() {
        block.push_str("Expanded:\r\n");
    }
    for expansion in &envelope.expanded {
        field(expansion.list, 256)?;
        mailbox(expansion.member)?;
        // A tab cannot occur in either validated field. Commas and colons can.
        block.push_str("Expanded: ");
        block.push_str(expansion.list);
        block.push('\t');
        block.push_str(expansion.member);
        block.push_str("\r\n");
        if block.len() > MAX_METADATA_BYTES {
            return Err(MetadataSize);
        }
    }
    block.push_str("On-Behalf-Of:");
    if let Some(address) = envelope.on_behalf_of {
        mailbox(address)?;
        block.push(' ');
        block.push_str(address);
    }
    block.push_str(&format!("\r\nTimestamp: {}", envelope.timestamp_unix));
    if block.len() > MAX_METADATA_BYTES {
        return Err(MetadataSize);
    }
    Ok(block)
}

fn check_message_size(size: usize) -> Result<(), JournalError> {
    if !(1..=MAX_ORIGINAL_BYTES).contains(&size) {
        return Err(MessageSize);
    }
    Ok(())
}

fn boundary(block: &str, original: &[u8]) -> Result<String, JournalError> {
    check_message_size(original.len())?;
    // Bind the stem to both parts so metadata alone cannot predict all candidates.
    let mut hash = Sha256::new();
    hash.update(b"setjoin-journal-boundary-v1\0");
    hash.update((block.len() as u64).to_be_bytes());
    hash.update(block.as_bytes());
    hash.update((original.len() as u64).to_be_bytes());
    hash.update(original);
    let digest = format!("{:x}", hash.finalize());
    let stem = format!("_setjoin-{}-", &digest[..32]);
    select_boundary(&stem, block, original)
}

fn select_boundary(stem: &str, block: &str, original: &[u8]) -> Result<String, JournalError> {
    // Check all ten candidates in one pass, including occurrences mid-line.
    let mut used = [false; 10];
    for bytes in [block.as_bytes(), original] {
        for tail in bytes.split(|&b| b == b'=').skip(1) {
            if let Some(&digit) = tail.strip_prefix(stem.as_bytes()).and_then(|s| s.first()) {
                if digit.is_ascii_digit() {
                    used[usize::from(digit - b'0')] = true;
                }
            }
        }
    }
    let index = used
        .iter()
        .position(|&taken| !taken)
        .ok_or(BoundaryCollision)?;
    Ok(format!("={stem}{index}"))
}

fn headers(timestamp: u64, boundary: &str) -> Result<String, JournalError> {
    // httpdate's formatter requires a year in 1970..=9999.
    if timestamp >= 253_402_300_800 {
        return Err(InvalidField);
    }
    let instant = UNIX_EPOCH
        .checked_add(Duration::from_secs(timestamp))
        .ok_or(InvalidField)?;
    let date = httpdate::fmt_http_date(instant).replace("GMT", "+0000");
    Ok(format!(
        "From: Setjoin Journal <journal@setjoin.invalid>\r\nDate: {date}\r\n\
         Subject: Journal Report\r\nX-MS-Journal-Report:\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
         Content-Transfer-Encoding: binary"
    ))
}

/// Build a two-part journal report without decoding or normalizing the original.
pub fn build_journal_envelope(
    envelope: &JournalEnvelope<'_>,
    original: &[u8],
) -> Result<Vec<u8>, JournalError> {
    let block = metadata(envelope)?;
    let boundary = boundary(&block, original)?;
    let outer = headers(envelope.timestamp_unix, &boundary)?;
    let prefix = format!(
        "{outer}\r\n\r\n--{boundary}\r\n{TEXT_HEADERS}{block}\r\n--{boundary}\r\n{MESSAGE_HEADERS}"
    );
    // RFC 2046 assigns this CRLF to the delimiter even if the original ends in CRLF.
    let closing = format!("\r\n--{boundary}--\r\n");
    Ok([prefix.as_bytes(), original, closing.as_bytes()].concat())
}

fn parse_metadata(block: &str) -> Result<JournalEnvelope<'_>, JournalError> {
    let mut lines = block.split("\r\n");
    let sender = lines
        .next()
        .and_then(|s| s.strip_prefix("Sender: "))
        .ok_or(MalformedReport)?;
    let message_id = lines
        .next()
        .and_then(|s| s.strip_prefix("Message-Id: "))
        .ok_or(MalformedReport)?;
    if lines.next() != Some("Recipients:") {
        return Err(MalformedReport);
    }
    let mut recipients = Vec::new();
    let mut expanded = Vec::new();
    let on_behalf_of = loop {
        let line = lines.next().ok_or(MalformedReport)?;
        if line == "On-Behalf-Of:" {
            break None;
        }
        if line == "Expanded:" {
            continue;
        }
        let (name, value) = line.split_once(": ").ok_or(MalformedReport)?;
        match name {
            "On-Behalf-Of" => break Some(value),
            "To" => recipients.push(Recipient::To(value)),
            "Cc" => recipients.push(Recipient::Cc(value)),
            "Bcc" => recipients.push(Recipient::Bcc(value)),
            "Expanded" => {
                let (list, member) = value.split_once('\t').ok_or(MalformedReport)?;
                expanded.push(Expansion { list, member });
            }
            _ => return Err(MalformedReport),
        }
        if recipients.len() + expanded.len() > MAX_RECIPIENTS {
            return Err(RecipientCount);
        }
    };
    let timestamp_unix = lines
        .next()
        .and_then(|s| s.strip_prefix("Timestamp: "))
        .and_then(|s| s.parse().ok())
        .ok_or(MalformedReport)?;
    let envelope = JournalEnvelope {
        sender,
        message_id,
        recipients,
        expanded,
        on_behalf_of,
        timestamp_unix,
    };
    // Reuse all writer checks and require the exact field order and spelling.
    if metadata(&envelope)? != block {
        return Err(MalformedReport);
    }
    Ok(envelope)
}

fn split_bounded<'a>(
    bytes: &'a [u8],
    marker: &[u8],
    limit: usize,
) -> Result<(&'a [u8], &'a [u8]), JournalError> {
    let end = bytes.len().min(limit + marker.len());
    let at = find(&bytes[..end], marker).ok_or(MalformedReport)?;
    Ok((&bytes[..at], &bytes[at + marker.len()..]))
}

/// Read only this writer's canonical reports. The second result borrows the
/// exact embedded message. Framing validation does not authenticate a report.
pub fn parse_journal_envelope(report: &[u8]) -> Result<(JournalEnvelope<'_>, &[u8]), JournalError> {
    if report.len() > MAX_ORIGINAL_BYTES + MAX_METADATA_BYTES + MAX_FRAMING_BYTES {
        return Err(MessageSize);
    }
    let (outer, body) = split_bounded(report, b"\r\n\r\n", MAX_FRAMING_BYTES)?;
    let content_type = header_value(outer, "Content-Type");
    let (kind, params) = parse_media_type(&content_type).map_err(|_| MalformedReport)?;
    if kind != b"multipart/mixed" {
        return Err(MalformedReport);
    }
    let token = params
        .get(b"boundary".as_slice())
        .filter(|b| (1..=70).contains(&b.len()))
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or(MalformedReport)?;
    let body = body
        .strip_prefix(format!("--{token}\r\n{TEXT_HEADERS}").as_bytes())
        .and_then(|s| s.strip_suffix(format!("\r\n--{token}--\r\n").as_bytes()))
        .ok_or(MalformedReport)?;
    let separator = format!("\r\n--{token}\r\n{MESSAGE_HEADERS}");
    let (text, original) = split_bounded(body, separator.as_bytes(), MAX_METADATA_BYTES)?;
    let block = std::str::from_utf8(text).map_err(|_| MalformedReport)?;
    let envelope = parse_metadata(block)?;
    if outer != headers(envelope.timestamp_unix, token)?.as_bytes()
        || token != boundary(block, original)?
    {
        return Err(MalformedReport);
    }
    Ok((envelope, original))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk_parts;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const ORIGINAL: &[u8] = b"From: author@example.test\r\nTo: team@example.test\r\n\
        X-Folded: one\r\n\ttwo\r\n\r\n\xff\0raw\nbytes\r\n\r\n";

    fn sample<'a>() -> JournalEnvelope<'a> {
        JournalEnvelope {
            sender: "sender@example.test",
            message_id: "<ID.42@example.test>",
            recipients: vec![
                Recipient::To("team@example.test"),
                Recipient::Cc("copy@example.test"),
                Recipient::Bcc("Private+Tag@example.test"),
                Recipient::Bcc(r#""Last, First"@example.test"#),
            ],
            expanded: vec![
                Expansion {
                    list: "team@example.test",
                    member: "A@example.test",
                },
                Expansion {
                    list: "team@example.test",
                    member: "B@example.test",
                },
                Expansion {
                    list: "Ops, 東京: 1",
                    member: "A@example.test",
                },
            ],
            on_behalf_of: Some("author@example.test"),
            timestamp_unix: 0,
        }
    }

    #[test]
    fn independent_mime_walk_sees_exact_routing_and_original_octets() {
        let envelope = sample();
        let report = build_journal_envelope(&envelope, ORIGINAL).unwrap();
        let (outer, body) = split_bounded(&report, b"\r\n\r\n", MAX_FRAMING_BYTES).unwrap();
        assert_eq!(
            header_value(outer, "Date"),
            b"Thu, 01 Jan 1970 00:00:00 +0000"
        );
        assert!(find(outer, b"Private+Tag").is_none());
        let mut parts = Vec::new();
        walk_parts(
            &header_value(outer, "Content-Type"),
            body,
            &mut |headers, bytes| {
                parts.push((header_value(headers, "Content-Type"), bytes.to_vec()));
            },
        )
        .unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].0, b"text/plain; charset=utf-8");
        assert_eq!(
            parts[0].1,
            concat!(
                "Sender: sender@example.test\r\nMessage-Id: <ID.42@example.test>\r\n",
                "Recipients:\r\nTo: team@example.test\r\nCc: copy@example.test\r\n",
                "Bcc: Private+Tag@example.test\r\nBcc: \"Last, First\"@example.test\r\n",
                "Expanded: team@example.test\tA@example.test\r\n",
                "Expanded: team@example.test\tB@example.test\r\n",
                "Expanded: Ops, 東京: 1\tA@example.test\r\n",
                "On-Behalf-Of: author@example.test\r\nTimestamp: 0"
            )
            .as_bytes()
        );
        assert_eq!(parts[1].0, b"message/rfc822");
        assert_eq!(parts[1].1, ORIGINAL);
        assert_eq!(
            parse_journal_envelope(&report).unwrap(),
            (envelope, ORIGINAL)
        );
    }

    #[test]
    fn blind_only_and_repeated_recipients_survive_without_expansions_or_delegate() {
        let mut envelope = sample();
        envelope.recipients = vec![Recipient::Bcc("Blind@example.test"); 2];
        envelope.expanded.clear();
        envelope.on_behalf_of = None;
        envelope.timestamp_unix = 253_402_300_799;
        for raw in [
            b"\r\nno final newline".as_slice(),
            b"\r\nend\r",
            b"\r\nend\n",
            ORIGINAL,
        ] {
            let report = build_journal_envelope(&envelope, raw).unwrap();
            let (parsed, original) = parse_journal_envelope(&report).unwrap();
            assert_eq!(parsed, envelope);
            assert_eq!(original, raw);
        }
    }

    #[test]
    fn all_ten_metadata_only_boundaries_in_original_round_trip() {
        let envelope = sample();
        let block = metadata(&envelope).unwrap();
        let old_digest = format!("{:x}", Sha256::digest(block.as_bytes()));
        let mut original = ORIGINAL.to_vec();
        for digit in 0..10 {
            original.extend_from_slice(
                format!("--=_setjoin-{}-{digit}\r\n", &old_digest[..32]).as_bytes(),
            );
        }

        let report = build_journal_envelope(&envelope, &original).unwrap();
        assert_eq!(
            report,
            build_journal_envelope(&envelope, &original).unwrap()
        );
        assert_eq!(
            parse_journal_envelope(&report).unwrap(),
            (envelope, original.as_slice())
        );
    }

    #[test]
    fn fixed_stem_skips_collisions_in_both_parts_and_fails_on_exhaustion() {
        let stem = "_setjoin-0123456789abcdef0123456789abcdef-";
        let block = format!("Expanded: list={stem}0\tmember@example.test");
        let raw = format!("--={stem}1--\r\n");
        assert_eq!(
            select_boundary(stem, &block, raw.as_bytes()),
            Ok(format!("={stem}2"))
        );
        let all: String = (0..10).map(|n| format!("--={stem}{n}\r\n")).collect();
        assert_eq!(
            select_boundary(stem, &block, all.as_bytes()),
            Err(BoundaryCollision)
        );
    }

    #[test]
    fn rejects_injection_in_every_field() {
        for control in ["\r", "\n", "\0", "\r\nBcc: ", "\t", "\u{2028}"] {
            let bad = format!("x{control}y@example.test");
            for slot in 0..8 {
                let mut envelope = sample();
                match slot {
                    0 => envelope.sender = &bad,
                    1 => envelope.message_id = &bad,
                    2 => envelope.recipients[0] = Recipient::To(&bad),
                    3 => envelope.recipients[1] = Recipient::Cc(&bad),
                    4 => envelope.recipients[2] = Recipient::Bcc(&bad),
                    5 => envelope.expanded[0].list = &bad,
                    6 => envelope.expanded[0].member = &bad,
                    _ => envelope.on_behalf_of = Some(&bad),
                }
                assert_eq!(
                    build_journal_envelope(&envelope, ORIGINAL),
                    Err(InvalidField)
                );
            }
        }
    }

    #[test]
    fn limits_cover_combined_recipients_metadata_and_message() {
        let mut envelope = sample();
        envelope.recipients.clear();
        envelope.expanded.clear();
        assert_eq!(
            build_journal_envelope(&envelope, ORIGINAL),
            Err(RecipientCount)
        );
        envelope.recipients = vec![Recipient::Bcc("a@example.test"); MAX_RECIPIENTS];
        let report = build_journal_envelope(&envelope, ORIGINAL).unwrap();
        assert_eq!(parse_journal_envelope(&report).unwrap().0, envelope);
        envelope.expanded.push(Expansion {
            list: "team",
            member: "b@example.test",
        });
        assert_eq!(
            build_journal_envelope(&envelope, ORIGINAL),
            Err(RecipientCount)
        );
        let list = "a".repeat(256);
        envelope.recipients.clear();
        envelope.expanded = vec![
            Expansion {
                list: &list,
                member: "a@example.test"
            };
            MAX_RECIPIENTS
        ];
        assert_eq!(
            build_journal_envelope(&envelope, ORIGINAL),
            Err(MetadataSize)
        );
        assert_eq!(build_journal_envelope(&sample(), b""), Err(MessageSize));
        assert_eq!(check_message_size(MAX_ORIGINAL_BYTES), Ok(()));
        assert_eq!(check_message_size(MAX_ORIGINAL_BYTES + 1), Err(MessageSize));
    }

    #[test]
    fn transport_mailboxes_enforce_local_octets_and_dns_labels() {
        let domain = format!("{}.test", "a".repeat(63));
        for local in ["a".repeat(64), "é".repeat(32)] {
            let sender = format!("{local}@{domain}");
            let envelope = JournalEnvelope {
                sender: &sender,
                ..sample()
            };
            let report = build_journal_envelope(&envelope, ORIGINAL).unwrap();
            assert_eq!(parse_journal_envelope(&report).unwrap().0, envelope);

            let too_long = format!("{local}x@{domain}");
            assert_eq!(mailbox(&too_long), Err(InvalidField));
        }
        assert_eq!(mailbox(&format!("user@x{domain}")), Err(InvalidField));
        for address in ["a@-host.test", "a@host-.test", "a@bad_label.test"] {
            assert_eq!(mailbox(address), Err(InvalidField));
        }
    }

    #[test]
    fn invalid_paths_fields_and_timestamp_fail_closed() {
        for address in [
            "",
            "a",
            "a@ b",
            "a@b,c@d",
            "Name <a@b>",
            "a@b (alias)",
            " a@b",
        ] {
            let envelope = JournalEnvelope {
                sender: address,
                ..sample()
            };
            assert_eq!(
                build_journal_envelope(&envelope, ORIGINAL),
                Err(InvalidField)
            );
        }
        for id in ["", "<>", "a", "<a@b", "a@b>", "a@b,c@d"] {
            assert_eq!(message_id(id), Err(InvalidField));
        }
        assert_eq!(message_id("id@example.test"), Ok(()));
        let mut envelope = sample();
        let long = "x".repeat(257);
        envelope.expanded[0].list = &long;
        assert_eq!(
            build_journal_envelope(&envelope, ORIGINAL),
            Err(InvalidField)
        );
        let envelope = JournalEnvelope {
            timestamp_unix: 253_402_300_800,
            ..sample()
        };
        assert_eq!(
            build_journal_envelope(&envelope, ORIGINAL),
            Err(InvalidField)
        );
    }

    #[test]
    fn parser_rejects_truncation_extra_parts_and_noncanonical_fields() {
        let raw = "Subject: original\r\n\r\nSender: noise\r\nBcc: other@example.test";
        let report = build_journal_envelope(&sample(), raw.as_bytes()).unwrap();
        let text = std::str::from_utf8(&report).unwrap();
        let token = boundary(&metadata(&sample()).unwrap(), raw.as_bytes()).unwrap();
        assert!(parse_journal_envelope(&report[..report.len() - 1]).is_err());
        for changed in [
            text.replace("multipart/mixed", "multipart/related"),
            text.replace("message/rfc822", "text/plain"),
            text.replace("Timestamp: 0", "Timestamp: 00"),
            text.replace("Recipients:", "Recipients:\r\nRecipients:"),
            text.replace("Bcc: Private", "Bcc: \0Private"),
            text.replace("Subject: original", "Subject: modified"),
            text.replace(
                "Subject: original",
                &format!("--{token}\r\n{MESSAGE_HEADERS}extra"),
            ),
            format!("{text}epilogue"),
        ] {
            assert!(parse_journal_envelope(changed.as_bytes()).is_err());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0A06),
            ..ProptestConfig::default()
        })]

        #[test]
        fn opaque_original_round_trips(raw in proptest::collection::vec(0u8..=255, 1..512)) {
            let envelope = sample();
            let report = build_journal_envelope(&envelope, &raw).unwrap();
            let (parsed, original) = parse_journal_envelope(&report).unwrap();
            prop_assert_eq!(parsed, envelope);
            prop_assert_eq!(original, raw.as_slice());
            prop_assert!(parse_journal_envelope(&raw).is_err());
        }
    }
}
