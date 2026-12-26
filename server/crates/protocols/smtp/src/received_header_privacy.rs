//! Opt-in privacy transform for an authorized outbound gateway before local signing.
//! Ordinary SMTP relays must preserve trace fields (RFC 5321 section 4.4).
//! Only the gateway knows which leading Received fields it owns. Never infer
//! that boundary from a sender-controlled hostname, address or header value.
#![forbid(unsafe_code)]

use crate::framing::MAX_MESSAGE;
use jiff::fmt::rfc2822::{DateTimeParser, DateTimePrinter};

const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_FIELDS: usize = 256;
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_LINE_BYTES: usize = 998;
const ORGANIZATION: &str = "X-MS-Exchange-Organization-";
const ANONYMOUS: &str = "Received: from anonymous.invalid by anonymous.invalid;\r\n\t";

/// Safe for logging. Counts are logical fields, including duplicates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Receipt {
    /// Identical before and after sanitization.
    pub hop_count: usize,
    pub anonymized_hops: usize,
    pub removed_originating_ip: usize,
    pub removed_organization: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedField {
    Received,
    OriginatingIp,
    ExchangeOrganization,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    LimitExceeded,
    InvalidHeader,
    InvalidReceived,
    MissingInternalHop,
    InvalidDkimCoverage,
    DkimConflict(ProtectedField),
}

/// Only the receipt is suitable for diagnostics. The wire data is private.
#[must_use]
pub struct SanitizedMessage {
    pub message: Vec<u8>,
    pub receipt: Receipt,
}

/// Sanitize one complete CRLF-framed message. Supply the exact number of
/// newest Received fields added by trusted internal systems for this message.
/// Zero leaves all hops intact. All originating IP and Exchange organization
/// fields are private regardless of where they occur.
///
/// Checks declared DKIM and ARC header coverage without authenticating a signer.
/// Withhold delivery on any error, including an unavailable trusted hop count.
/// No partial output or fallback to the original message is returned.
pub fn sanitize_outbound(raw: &[u8], internal_hops: usize) -> Result<SanitizedMessage, Rejection> {
    if raw.len() > MAX_MESSAGE {
        return Err(Rejection::LimitExceeded);
    }
    let (fields, tail) = parse_headers(raw)?;
    let hop_count = fields.iter().filter(|f| f.is("Received")).count();
    let external_hops = hop_count
        .checked_sub(internal_hops)
        .ok_or(Rejection::MissingInternalHop)?;
    for signature in fields
        .iter()
        .filter(|f| f.is("DKIM-Signature") || f.is("ARC-Message-Signature"))
    {
        check_coverage(signature.value, &fields, external_hops, internal_hops)?;
    }

    let mut receipt = Receipt {
        hop_count,
        ..Receipt::default()
    };
    let mut message = Vec::new();
    for field in fields {
        match private_field(field.name) {
            Some(ProtectedField::OriginatingIp) => increment(&mut receipt.removed_originating_ip)?,
            Some(ProtectedField::ExchangeOrganization) => {
                increment(&mut receipt.removed_organization)?;
            }
            Some(ProtectedField::Received) if receipt.anonymized_hops < internal_hops => {
                let date = hop_date(field.value)?;
                message.extend_from_slice(ANONYMOUS.as_bytes());
                message.extend_from_slice(date.as_bytes());
                message.extend_from_slice(b"\r\n");
                increment(&mut receipt.anonymized_hops)?;
            }
            _ => message.extend_from_slice(field.wire.as_bytes()),
        }
        if message.len() > MAX_HEADER_BYTES {
            return Err(Rejection::LimitExceeded);
        }
    }

    // The original blank line and opaque BINARYMIME body never enter a text parser.
    if tail.len() > MAX_MESSAGE.saturating_sub(message.len()) {
        return Err(Rejection::LimitExceeded);
    }
    message
        .try_reserve_exact(tail.len())
        .map_err(|_| Rejection::LimitExceeded)?;
    message.extend_from_slice(tail);
    Ok(SanitizedMessage { message, receipt })
}

fn increment(count: &mut usize) -> Result<(), Rejection> {
    *count = count.checked_add(1).ok_or(Rejection::LimitExceeded)?;
    Ok(())
}

fn private_field(name: &str) -> Option<ProtectedField> {
    if name.eq_ignore_ascii_case("Received") {
        Some(ProtectedField::Received)
    } else if name.eq_ignore_ascii_case("X-Originating-IP") {
        Some(ProtectedField::OriginatingIp)
    } else if name
        .get(..ORGANIZATION.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(ORGANIZATION))
    {
        Some(ProtectedField::ExchangeOrganization)
    } else {
        None
    }
}

// Re-encode only the instant. Copying a raw date suffix could leak a comment,
// a local timezone or arbitrary text from a continuation line.
fn hop_date(value: &str) -> Result<String, Rejection> {
    let (_, date) = value.rsplit_once(';').ok_or(Rejection::InvalidReceived)?;
    let timestamp = DateTimeParser::new()
        .parse_timestamp(date.trim_ascii())
        .map_err(|_| Rejection::InvalidReceived)?;
    DateTimePrinter::new()
        .timestamp_to_string(&timestamp)
        .map_err(|_| Rejection::InvalidReceived)
}

struct Field<'a> {
    name: &'a str,
    value: &'a str,
    wire: &'a str,
}

impl Field<'_> {
    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

fn parse_headers(raw: &[u8]) -> Result<(Vec<Field<'_>>, &[u8]), Rejection> {
    let mut fields = Vec::new();
    let mut rest = raw;
    let mut budget = MAX_HEADER_BYTES;
    while !rest.starts_with(b"\r\n") {
        if fields.len() >= MAX_FIELDS {
            return Err(Rejection::LimitExceeded);
        }
        let mut size = 0usize;
        // Include one sentinel byte so a fold crossing the field budget is
        // reported as oversized even when the cut falls mid-line.
        let window = rest.get(..=MAX_FIELD_BYTES).unwrap_or(rest);
        for line in window.split_inclusive(|&b| b == b'\n') {
            let folded = matches!(line.first(), Some(b' ' | b'\t'));
            if size != 0 && !folded {
                break;
            }
            if line.len() > MAX_LINE_BYTES + 2 {
                return Err(Rejection::LimitExceeded);
            }
            let next_size = size
                .checked_add(line.len())
                .filter(|&n| n <= MAX_FIELD_BYTES)
                .ok_or(Rejection::LimitExceeded)?;
            let content = line.strip_suffix(b"\r\n").ok_or(Rejection::InvalidHeader)?;
            if folded && (size == 0 || content.trim_ascii().is_empty()) {
                return Err(Rejection::InvalidHeader);
            }
            let text = std::str::from_utf8(content).map_err(|_| Rejection::InvalidHeader)?;
            if text
                .chars()
                .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
            {
                return Err(Rejection::InvalidHeader);
            }
            size = next_size;
        }
        budget = budget.checked_sub(size).ok_or(Rejection::LimitExceeded)?;
        let (bytes, next) = rest
            .split_at_checked(size)
            .ok_or(Rejection::InvalidHeader)?;
        let wire = std::str::from_utf8(bytes).map_err(|_| Rejection::InvalidHeader)?;
        let (name, value) = wire.split_once(':').ok_or(Rejection::InvalidHeader)?;
        if !valid_name(name) {
            return Err(Rejection::InvalidHeader);
        }
        if name.eq_ignore_ascii_case("Received") && value.trim_ascii().is_empty() {
            return Err(Rejection::InvalidReceived);
        }
        fields.push(Field { name, value, wire });
        rest = next;
    }
    Ok((fields, rest))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

// RFC 6376 section 5.4.2 selects duplicates bottom-up, independently for
// each signature. All occurrences of a matching private X-field disappear,
// while the oldest external Received fields stay byte-for-byte identical.
fn check_coverage(
    signature: &str,
    fields: &[Field<'_>],
    external_hops: usize,
    internal_hops: usize,
) -> Result<(), Rejection> {
    let invalid = Rejection::InvalidDkimCoverage;
    let mut coverage = None;
    let tags = signature.trim_ascii();
    for tag in tags.split_terminator(';') {
        let (key, value) = tag.split_once('=').ok_or(invalid)?;
        let key = key.trim_ascii();
        if !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(invalid);
        }
        if key.eq_ignore_ascii_case("h") && coverage.replace(value).is_some() {
            return Err(invalid);
        }
    }

    let mut signed_hops = 0;
    for name in coverage.ok_or(invalid)?.split(':').map(str::trim_ascii) {
        if !valid_name(name) {
            return Err(invalid);
        }
        let Some(kind) = private_field(name) else {
            continue;
        };
        if kind == ProtectedField::Received {
            increment(&mut signed_hops)?;
            if internal_hops != 0 && signed_hops > external_hops {
                return Err(Rejection::DkimConflict(kind));
            }
        } else if fields.iter().any(|f| f.is(name)) {
            return Err(Rejection::DkimConflict(kind));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::loop_breaker::{LoopBreaker, DEFAULT_MAX_HOPS};

    const INTERNAL: &str = "rEcEiVeD: from client.example.test ([192.0.2.8]) by mailserver\r\n\
                            \tvia SMTP; Thu, 29 Feb 2024 05:34:56 -0500 (private)\r\n";
    const EXTERNAL: &str = "Received: from public.example.org\r\n\
                            \tby mx.example.org; Wed, 28 Feb 2024 12:00:00 +0000\r\n";
    const REDACTED: &str = "Received: from anonymous.invalid by anonymous.invalid;\r\n\
                            \tThu, 29 Feb 2024 10:34:56 -0000\r\n";

    #[test]
    fn only_owned_hops_and_exact_private_fields_change() {
        let other = concat!(
            "Received-SPF: pass\r\n",
            "X-Originating-IP-Policy: keep\r\n",
            "X-MS-Exchange-Organization: keep\r\n",
            "X-MS-Exchange-Forest-Thing: keep\r\n",
            "Subject: 世界\r\n\tReceived: folded text\r\n",
        );
        let mut raw = format!(
            "{INTERNAL}X-Originating-IP: [192.0.2.3]\r\n\
             \tfolded private data\r\n{other}x-ms-exchange-ORGANIZATION-AuthAs: secret\r\n\
             {INTERNAL}X-MS-Exchange-Organization-Another: private\r\n\
             \tBcc: hidden@example.test\r\nx-originating-ip: [IPv6:2001:db8::1]\r\n{EXTERNAL}\r\n"
        )
        .into_bytes();
        let body = b"\0\xffReceived: untouched\r\nX-Originating-IP: body\n.\r\n";
        raw.extend_from_slice(body);
        let result = sanitize_outbound(&raw, 2).unwrap();
        let mut expected = format!("{REDACTED}{other}{REDACTED}{EXTERNAL}\r\n").into_bytes();
        expected.extend_from_slice(body);
        assert_eq!(result.message, expected);
        assert_eq!(
            result.receipt,
            Receipt {
                hop_count: 3,
                anonymized_hops: 2,
                removed_originating_ip: 2,
                removed_organization: 2,
            }
        );
        assert_eq!(sanitize_outbound(&expected, 2).unwrap().message, expected);
    }

    #[test]
    fn loop_breaker_still_sees_every_hop_at_and_above_limit() {
        for count in 0..=DEFAULT_MAX_HOPS + 1 {
            let raw = format!("{}From: a@example.test\r\n\r\n", INTERNAL.repeat(count));
            let result = sanitize_outbound(raw.as_bytes(), count).unwrap();
            assert_eq!(result.receipt.hop_count, count);
            let wire = std::str::from_utf8(&result.message).unwrap();
            let fields: Vec<_> = wire
                .lines()
                .filter_map(|line| {
                    if line.starts_with('\t') {
                        return None;
                    }
                    line.split_once(':')
                })
                .collect();
            let checked = LoopBreaker::default().check(&fields, "a@example.test");
            if count > DEFAULT_MAX_HOPS {
                assert_eq!(
                    checked,
                    Err(crate::inbound::loop_breaker::Rejection::TooManyHops)
                );
            } else {
                assert_eq!(checked.unwrap().hop_count, count);
            }
        }
    }

    #[test]
    fn each_signature_selects_oldest_matching_instances_independently() {
        let signed = concat!(
            "DKIM-Signature: v=1; h=From:Received:Subject;\r\n\tb=YQ==;\r\n",
            "dkim-signature: v=1;\r\n\th = From :\r\n\tReCeIvEd : X-Originating-IP; b=Yg==\r\n",
        );
        let raw = format!("{INTERNAL}{signed}{EXTERNAL}From: a@example.org\r\n\r\nbody");
        let result = sanitize_outbound(raw.as_bytes(), 1).unwrap();
        assert_eq!(
            result.message,
            raw.replacen(INTERNAL, REDACTED, 1).as_bytes()
        );
        assert_eq!(
            sanitize_outbound(raw.as_bytes(), 0).unwrap().message,
            raw.as_bytes()
        );
        let both = raw.replace("h = From", "h = Received:From");
        assert_eq!(
            sanitize_outbound(both.as_bytes(), 1).err(),
            Some(Rejection::DkimConflict(ProtectedField::Received))
        );
    }

    #[test]
    fn arc_message_signatures_protect_owned_hops_and_private_fields() {
        let raw = format!(
            "{INTERNAL}DKIM-Signature: h=From;\r\n\
             arc-message-signature: i=1;\r\n\th=From:Received; b=YQ==\r\n\
             {EXTERNAL}X-Originating-IP: private\r\n\
             X-MS-Exchange-Organization-Label: private\r\n\r\n"
        );
        let result = sanitize_outbound(raw.as_bytes(), 1).unwrap();
        assert_eq!(result.receipt.anonymized_hops, 1);
        for (coverage, rejection) in [
            (
                "Received:Received",
                Rejection::DkimConflict(ProtectedField::Received),
            ),
            (
                "X-Originating-IP",
                Rejection::DkimConflict(ProtectedField::OriginatingIp),
            ),
            (
                "X-MS-Exchange-Organization-Label",
                Rejection::DkimConflict(ProtectedField::ExchangeOrganization),
            ),
            ("From::Received", Rejection::InvalidDkimCoverage),
        ] {
            let signed = raw.replace("From:Received", coverage);
            assert_eq!(
                sanitize_outbound(signed.as_bytes(), 1).err(),
                Some(rejection)
            );
        }
    }

    #[test]
    fn signed_received_conflicts_only_when_selection_reaches_an_owned_hop() {
        for total in 0..=4 {
            for owned in 0..=total {
                for signed in 0..=5 {
                    let names = ":Received".repeat(signed);
                    let raw = format!(
                        "DKIM-Signature: h=From{names};\r\n{}From: a@example.org\r\n\r\n",
                        INTERNAL.repeat(total)
                    );
                    let result = sanitize_outbound(raw.as_bytes(), owned);
                    if owned > 0 && signed > total - owned {
                        assert_eq!(
                            result.err(),
                            Some(Rejection::DkimConflict(ProtectedField::Received))
                        );
                    } else {
                        assert_eq!(result.unwrap().receipt.anonymized_hops, owned);
                    }
                }
            }
        }
    }

    #[test]
    fn conflicts_are_explicit_and_do_not_disclose_field_names_or_values() {
        for (name, kind) in [
            ("X-Originating-IP", ProtectedField::OriginatingIp),
            (
                "X-MS-Exchange-Organization-PrivateLabel",
                ProtectedField::ExchangeOrganization,
            ),
        ] {
            let raw = format!(
                "{name}: first\r\n{name}: second\r\n\
                 DKIM-Signature: h=From; b=YQ==\r\n\
                 DKIM-Signature: H=From:\r\n\t{}; b=Yg==\r\n\r\n",
                name.to_ascii_lowercase()
            );
            assert_eq!(
                sanitize_outbound(raw.as_bytes(), 0).err(),
                Some(Rejection::DkimConflict(kind))
            );
        }
        let absent = b"DKIM-Signature: h=From:X-MS-Exchange-Organization-One\r\n\
                       X-MS-Exchange-Organization-Two: secret\r\n\r\n";
        assert_eq!(
            sanitize_outbound(absent, 0).unwrap().message,
            b"DKIM-Signature: h=From:X-MS-Exchange-Organization-One\r\n\r\n"
        );
    }

    #[test]
    fn ambiguous_signature_coverage_is_never_treated_as_unsigned() {
        for signature in [
            "v=1; b=YQ==",
            "h=",
            "h=From; H=Received",
            "h=From::Received",
            "h=From:Recei\r\n ved",
            "h=From; malformed",
        ] {
            let raw = format!("DKIM-Signature: {signature}\r\n{INTERNAL}\r\n");
            assert_eq!(
                sanitize_outbound(raw.as_bytes(), 1).err(),
                Some(Rejection::InvalidDkimCoverage)
            );
        }
    }

    #[test]
    fn refuses_ambiguous_framing_and_control_characters_even_on_removed_fields() {
        for bad in [
            "",
            "Subject: missing separator\r\n",
            "Subject: bad\nBcc: injected\r\n\r\n",
            "Received : hidden\r\n\r\n",
            "No colon\r\n\r\n",
            " orphan\r\n\r\n",
            "X-Originating-IP: a\rBcc: injected\r\n\r\n",
            "Subject: a\r\n\t\r\nReceived: b\r\n\r\n",
            "X-MS-Exchange-Organization-Test: bad\0data\r\n\r\n",
            "Subject: line\u{2028}break\r\n\r\n",
            "From: a\u{85}b\r\n\r\n",
        ] {
            assert_eq!(
                sanitize_outbound(bad.as_bytes(), 0).err(),
                Some(Rejection::InvalidHeader)
            );
        }
        assert_eq!(
            sanitize_outbound(b"Subject: \xff\r\n\r\n", 0).err(),
            Some(Rejection::InvalidHeader)
        );
    }

    #[test]
    fn cannot_invent_missing_hops_or_copy_an_unparsed_date() {
        assert_eq!(
            sanitize_outbound(b"From: a\r\n\r\nReceived: body", usize::MAX).err(),
            Some(Rejection::MissingInternalHop)
        );
        for value in [
            "",
            "from private",
            "by private; bad date",
            "by private; 29 Feb 2024 01:02 +0000\r\n\tBcc: injected",
        ] {
            let raw = format!("Received: {value}\r\n\r\n");
            assert_eq!(
                sanitize_outbound(raw.as_bytes(), 1).err(),
                Some(Rejection::InvalidReceived)
            );
        }
    }

    #[test]
    fn bounds_header_work_but_ignores_binary_body_lines() {
        let line = format!("X:{}", "a".repeat(MAX_LINE_BYTES - 2));
        let raw = format!("{line}\r\n\r\n{line}{line}");
        assert_eq!(
            sanitize_outbound(raw.as_bytes(), 0).unwrap().message,
            raw.as_bytes()
        );
        for oversized in [
            format!("{line}a\r\n\r\n"),
            format!("{}\r\n", "X:\r\n".repeat(MAX_FIELDS + 1)),
        ] {
            assert_eq!(
                sanitize_outbound(oversized.as_bytes(), 0).err(),
                Some(Rejection::LimitExceeded)
            );
        }
    }

    #[test]
    fn folded_field_and_total_header_budgets_are_inclusive() {
        // Each physical line is 512 bytes including CRLF.
        let first = format!("X:{}\r\n", "a".repeat(508));
        let fold = format!("\t{}\r\n", "b".repeat(509));
        let full_field = format!("{first}{}", fold.repeat(31));
        let full_block = full_field.repeat(16);
        assert_eq!(full_field.len(), MAX_FIELD_BYTES);
        assert_eq!(full_block.len(), MAX_HEADER_BYTES);
        let raw = format!("{full_block}\r\n");
        assert_eq!(
            sanitize_outbound(raw.as_bytes(), 0).unwrap().message,
            raw.as_bytes()
        );
        for oversized in [
            format!("{full_field}{fold}\r\n"),
            format!("{full_block}Y:\r\n\r\n"),
        ] {
            assert_eq!(
                sanitize_outbound(oversized.as_bytes(), 0).err(),
                Some(Rejection::LimitExceeded)
            );
        }
    }
}
