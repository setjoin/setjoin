//! Confidential journal copies for an authorized archive only. Store the rule,
//! direction and digest with the canonical MIME bytes. Keep the trusted transport
//! snapshot and original digest independently protected for verification.
//! A MIME boundary or a digest supplied by the report cannot authenticate it.
#![forbid(unsafe_code)]

use setjoin_mime::journal_envelope::{
    build_journal_envelope, parse_journal_envelope, JournalEnvelope, JournalError,
    MAX_ORIGINAL_BYTES, MAX_RECIPIENTS,
};
use sha2::{Digest as _, Sha256};

const MAX_HEADER_BYTES: usize = 64 << 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
    Internal,
}

/// Trusted P1 routing and journal policy decision. Supply every delivery with
/// its To/Cc/Bcc classification and every list-to-member association in order.
/// Never infer blind recipients or MAIL FROM from P2 headers.
pub struct JournalSource<'a> {
    pub envelope: &'a JournalEnvelope<'a>,
    pub direction: Direction,
    pub rule_id: i64,
}

/// One archive record. The MIME field contains confidential routing and the
/// exact message/rfc822 attachment. Never forward it to ordinary recipients.
#[must_use]
pub struct JournalReport {
    pub direction: Direction,
    pub rule_id: i64,
    pub inner_sha256: [u8; 32],
    pub mime: Vec<u8>,
}

impl std::fmt::Debug for JournalReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JournalReport [redacted]")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRule,
    InvalidHeaders,
    MessageIdMismatch,
    Envelope(JournalError),
    PolicyMismatch,
    EnvelopeMismatch,
    DigestMismatch,
}

impl JournalSource<'_> {
    fn validate(&self) -> Result<(), Error> {
        if self.rule_id <= 0 {
            return Err(Error::InvalidRule);
        }
        let count = self
            .envelope
            .recipients
            .len()
            .checked_add(self.envelope.expanded.len())
            .ok_or(Error::Envelope(JournalError::RecipientCount))?;
        if !(1..=MAX_RECIPIENTS).contains(&count) {
            return Err(Error::Envelope(JournalError::RecipientCount));
        }
        Ok(())
    }
}

// Only the top-level Message-ID links transport metadata to the inner headers.
// Require a single unambiguous value, allowing folding before the identifier.
fn check_message_id(original: &[u8], expected: &str) -> Result<(), Error> {
    if !(1..=MAX_ORIGINAL_BYTES).contains(&original.len()) {
        return Err(Error::Envelope(JournalError::MessageSize));
    }
    let head = original.get(..MAX_HEADER_BYTES).unwrap_or(original);
    let mut in_id = false;
    let mut id = None;
    for (index, raw) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        let line = raw.strip_suffix(b"\r\n").ok_or(Error::InvalidHeaders)?;
        if line.is_empty() {
            return if id == Some(expected.as_bytes()) {
                Ok(())
            } else {
                Err(Error::MessageIdMismatch)
            };
        }
        if line.len() > 998 || line.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
            return Err(Error::InvalidHeaders);
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if index == 0 {
                return Err(Error::InvalidHeaders);
            }
            if in_id && !line.trim_ascii().is_empty() {
                if id != Some(b"".as_slice()) {
                    return Err(Error::InvalidHeaders);
                }
                id = Some(line.trim_ascii());
            }
            continue;
        }
        let mut parts = line.splitn(2, |&b| b == b':');
        let name = parts.next().ok_or(Error::InvalidHeaders)?;
        let value = parts.next().ok_or(Error::InvalidHeaders)?;
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err(Error::InvalidHeaders);
        }
        in_id = name.eq_ignore_ascii_case(b"Message-ID");
        if in_id && id.replace(value.trim_ascii()).is_some() {
            return Err(Error::InvalidHeaders);
        }
    }
    Err(Error::InvalidHeaders)
}

impl JournalReport {
    /// Preserve all original octets, including binary bodies and terminal CRLF.
    /// Require CRLF headers within 64 KiB and one Message-ID matching the
    /// transport spelling, including case and any enclosing angle brackets.
    pub fn build(source: &JournalSource<'_>, original: &[u8]) -> Result<Self, Error> {
        source.validate()?;
        check_message_id(original, source.envelope.message_id)?;
        let mime = build_journal_envelope(source.envelope, original).map_err(Error::Envelope)?;
        Ok(Self {
            direction: source.direction,
            rule_id: source.rule_id,
            inner_sha256: Sha256::digest(original).into(),
            mime,
        })
    }

    /// Compare against the original transport snapshot and a SHA-256 pinned
    /// outside this report. Reparse canonical framing before trusting any part.
    pub fn verify(
        &self,
        source: &JournalSource<'_>,
        expected_inner_sha256: &[u8; 32],
    ) -> Result<(), Error> {
        source.validate()?;
        if self.rule_id != source.rule_id || self.direction != source.direction {
            return Err(Error::PolicyMismatch);
        }
        if &self.inner_sha256 != expected_inner_sha256 {
            return Err(Error::DigestMismatch);
        }
        let (envelope, original) = parse_journal_envelope(&self.mime).map_err(Error::Envelope)?;
        // Structural equality includes roles, duplicates, expansion provenance,
        // delegated sender and timestamp, with no case or address normalization.
        if &envelope != source.envelope {
            return Err(Error::EnvelopeMismatch);
        }
        check_message_id(original, envelope.message_id)?;
        let actual: [u8; 32] = Sha256::digest(original).into();
        if actual != self.inner_sha256 {
            return Err(Error::DigestMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_mime::journal_envelope::{Expansion, Recipient};

    const ORIGINAL: &[u8] = b"From: author@example.test\r\nTo: team@example.test\r\n\
        Cc: copy@example.test\r\nMessage-ID: <Case.7@example.test>\r\n\r\n\xff\0\r\n";
    // Independent SHA-256 fixture for the complete wire message.
    const PIN: [u8; 32] = [
        0xfb, 0xac, 0x06, 0xfd, 0x5e, 0x23, 0xae, 0xed, 0x99, 0xe4, 0x80, 0x87, 0x9c, 0xb3, 0x56,
        0x5b, 0xcc, 0x52, 0x15, 0xb4, 0x89, 0xc0, 0xdb, 0xc0, 0x79, 0x70, 0xda, 0xd0, 0xfc, 0x06,
        0xfa, 0xa6,
    ];

    fn envelope() -> JournalEnvelope<'static> {
        JournalEnvelope {
            sender: "return@example.test",
            message_id: "<Case.7@example.test>",
            recipients: vec![
                Recipient::To("team@example.test"),
                Recipient::Cc("copy@example.test"),
                Recipient::Bcc("Blind@example.test"),
                Recipient::Bcc("Blind@example.test"),
            ],
            expanded: vec![
                Expansion {
                    list: "team@example.test",
                    member: "alice@example.test",
                },
                Expansion {
                    list: "team@example.test",
                    member: "bob@example.test",
                },
            ],
            on_behalf_of: Some("author@example.test"),
            timestamp_unix: 1_700_000_000,
        }
    }

    fn source<'a>(envelope: &'a JournalEnvelope<'a>) -> JournalSource<'a> {
        JournalSource {
            envelope,
            direction: Direction::Outbound,
            rule_id: 17,
        }
    }

    #[test]
    fn captures_transport_roles_and_exact_binary_message() -> Result<(), Error> {
        let expected = envelope();
        let mut live = source(&expected);
        for direction in [Direction::Inbound, Direction::Outbound, Direction::Internal] {
            live.direction = direction;
            let report = JournalReport::build(&live, ORIGINAL)?;
            assert_eq!(report.direction, direction);
            assert_eq!(report.rule_id, 17);
            assert_eq!(report.inner_sha256, PIN);
            report.verify(&live, &PIN)?;
            let (actual, inner) = parse_journal_envelope(&report.mime).map_err(Error::Envelope)?;
            assert!(actual == expected);
            assert!(inner == ORIGINAL);
            let outer_end = report
                .mime
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap();
            let outer = std::str::from_utf8(&report.mime[..outer_end]).unwrap();
            assert!(!outer.contains("Blind") && !outer.contains("return@example.test"));
            assert_eq!(format!("{report:?}"), "JournalReport [redacted]");
        }
        Ok(())
    }

    #[test]
    fn rejects_validly_rebuilt_reports_with_changed_routing() -> Result<(), Error> {
        let expected = envelope();
        let live = source(&expected);
        let mut report = JournalReport::build(&live, ORIGINAL)?;
        for mutation in 0..10 {
            let mut changed = expected.clone();
            match mutation {
                0 => changed.sender = "author@example.test",
                1 => changed.message_id = "<case.7@example.test>",
                2 => changed.recipients.truncate(3),
                3 => changed.recipients[2] = Recipient::To("Blind@example.test"),
                4 => changed.recipients.swap(0, 1),
                5 => changed.expanded.truncate(1),
                6 => changed.expanded[0].list = "other@example.test",
                7 => changed.expanded[1].member = "Bob@example.test",
                8 => changed.on_behalf_of = None,
                _ => changed.timestamp_unix += 1,
            }
            report.mime = build_journal_envelope(&changed, ORIGINAL).map_err(Error::Envelope)?;
            assert_eq!(report.verify(&live, &PIN), Err(Error::EnvelopeMismatch));
        }
        Ok(())
    }

    #[test]
    fn requires_a_positive_matching_rule_and_exact_direction() -> Result<(), Error> {
        let expected = envelope();
        let mut live = source(&expected);
        let mut report = JournalReport::build(&live, ORIGINAL)?;
        report.direction = Direction::Inbound;
        assert_eq!(report.verify(&live, &PIN), Err(Error::PolicyMismatch));
        report.direction = live.direction;
        report.rule_id = 18;
        assert_eq!(report.verify(&live, &PIN), Err(Error::PolicyMismatch));
        for id in [0, -1] {
            live.rule_id = id;
            report.rule_id = id;
            assert_eq!(
                JournalReport::build(&live, ORIGINAL).unwrap_err(),
                Error::InvalidRule
            );
            assert_eq!(report.verify(&live, &PIN), Err(Error::InvalidRule));
        }
        Ok(())
    }

    #[test]
    fn checks_both_the_embedded_message_and_the_independent_pin() -> Result<(), Error> {
        let expected = envelope();
        let live = source(&expected);
        let mut report = JournalReport::build(&live, ORIGINAL)?;
        report.inner_sha256 = [0; 32];
        assert_eq!(report.verify(&live, &PIN), Err(Error::DigestMismatch));

        let replacement = [ORIGINAL, b"\n"].concat();
        let mut rewritten = JournalReport::build(&live, &replacement)?;
        assert_eq!(rewritten.verify(&live, &PIN), Err(Error::DigestMismatch));
        rewritten.inner_sha256 = PIN;
        assert_eq!(rewritten.verify(&live, &PIN), Err(Error::DigestMismatch));
        rewritten.mime.pop();
        assert!(matches!(
            rewritten.verify(&live, &PIN),
            Err(Error::Envelope(_))
        ));
        Ok(())
    }

    #[test]
    fn counts_every_copy_and_expansion_before_deduplication() -> Result<(), Error> {
        let mut e = envelope();
        e.recipients = vec![Recipient::Bcc("blind@example.test"); MAX_RECIPIENTS - 2];
        let report = JournalReport::build(&source(&e), ORIGINAL)?;
        report.verify(&source(&e), &PIN)?;
        e.expanded.push(e.expanded[0]);
        let count = Error::Envelope(JournalError::RecipientCount);
        assert_eq!(
            JournalReport::build(&source(&e), ORIGINAL).unwrap_err(),
            count
        );
        assert_eq!(report.verify(&source(&e), &PIN), Err(count));
        e.recipients.clear();
        e.expanded.clear();
        assert_eq!(
            JournalReport::build(&source(&e), ORIGINAL).unwrap_err(),
            count
        );
        Ok(())
    }

    #[test]
    fn refuses_injected_metadata_without_echoing_it() {
        let mut e = envelope();
        e.recipients.push(Recipient::Bcc(
            "private@example.test\r\nTo: other@example.test",
        ));
        let error = JournalReport::build(&source(&e), ORIGINAL).unwrap_err();
        assert_eq!(error, Error::Envelope(JournalError::InvalidField));
        assert_eq!(format!("{error:?}"), "Envelope(InvalidField)");
    }

    #[test]
    fn verifier_rechecks_inner_id_even_with_valid_framing_and_digest() -> Result<(), Error> {
        let expected = envelope();
        let live = source(&expected);
        let other = b"Message-ID: <other@example.test>\r\n\r\n";
        let pin = Sha256::digest(other).into();
        let report = JournalReport {
            direction: live.direction,
            rule_id: live.rule_id,
            inner_sha256: pin,
            mime: build_journal_envelope(&expected, other).map_err(Error::Envelope)?,
        };
        assert_eq!(report.verify(&live, &pin), Err(Error::MessageIdMismatch));
        Ok(())
    }

    #[test]
    fn requires_one_matching_top_level_id_with_bounded_headers() -> Result<(), Error> {
        let e = envelope();
        let live = source(&e);
        let folded = b"mEssage-Id:\r\n\t<Case.7@example.test>\r\n\r\nMessage-ID: noise";
        let report = JournalReport::build(&live, folded)?;
        report.verify(&live, &Sha256::digest(folded).into())?;
        for bad in [
            b"".as_slice(),
            b"From: sender@example.test\r\n\r\nMessage-ID: <Case.7@example.test>",
            b"Message-ID: <case.7@example.test>\r\n\r\n",
            b"Message-ID: <Case.7@example.test>\r\nMessage-Id: <Case.7@example.test>\r\n\r\n",
            b"Message-ID: <Case.7@example.test>\r\n extra\r\n\r\n",
            b"Message-ID: <Case.7@example.test>\r\n",
        ] {
            assert!(JournalReport::build(&live, bad).is_err());
        }
        let mut long = b"X: a\r\n".repeat(MAX_HEADER_BYTES / 6 + 1);
        long.extend_from_slice(ORIGINAL);
        assert_eq!(
            JournalReport::build(&live, &long).unwrap_err(),
            Error::InvalidHeaders
        );
        Ok(())
    }
}
