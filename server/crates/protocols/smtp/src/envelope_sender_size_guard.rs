//! Strict MAIL FROM admission for one DATA or non-binary BDAT transaction.
//! Pass the original `FROM:...` argument from the pipeline's Mail event.
//! Accept only `<>` or a bracketed dot-atom mailbox with a lowercase ASCII
//! DNS domain. The local part may use UTF-8 when SMTPUTF8 is negotiated.
//! Enforce [EnvelopeSenderSizeGuard::limit] while reading, then call
//! [EnvelopeSenderSizeGuard::finish] before delivery. Discard on RSET or refusal.
#![forbid(unsafe_code)]

use crate::envelope::{self, Envelope};
use crate::framing::MAX_MESSAGE;

/// The listener bounds command content to 4096 octets before CRLF.
const MAX_ARGUMENT: usize = 4096 - b"MAIL ".len();
/// RFC 5321 allows 256 octets including the two angle brackets.
pub const MAX_MAILBOX_BYTES: usize = 254;

/// Effective connector ceiling and extensions offered in this session's EHLO.
/// This profile assumes SIZE and the listener's DSN parameters are available.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_message_bytes: usize,
    pub require_size: bool,
    pub eight_bit_mime: bool,
    pub smtp_utf8: bool,
}

/// Supply the transfer layer's copy of SIZE and independently measured facts.
/// Count headers and body after dot transparency, excluding the DATA terminator
/// and BDAT command lines. Keep UTF-8 headers separate from body octets.
#[derive(Clone, Copy, Debug)]
pub struct Transfer {
    pub declared_size: Option<usize>,
    pub message_bytes: usize,
    pub has_utf8_headers: bool,
    pub has_eight_bit_body: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    Syntax,
    InvalidSender,
    SizeRequired,
    TooLarge,
    SizeMismatch,
    ExtensionNotAdvertised,
    SmtpUtf8Required,
    EightBitMimeRequired,
    BinaryMimeUnsupported,
}

/// Retain only the admitted constraints. Neither success nor failure carries
/// a sender, parameter value supplied as text, or parser diagnostic.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct EnvelopeSenderSizeGuard {
    null_sender: bool,
    declared_size: Option<usize>,
    limit: usize,
    smtp_utf8: bool,
    eight_bit_body: bool,
}

impl EnvelopeSenderSizeGuard {
    pub fn admit(policy: Policy, argument: &str) -> Result<Self, Error> {
        // RFC 6531 requires an SMTPUTF8 server to offer 8BITMIME as well.
        if !(1..=MAX_MESSAGE).contains(&policy.max_message_bytes)
            || (policy.smtp_utf8 && !policy.eight_bit_mime)
        {
            return Err(Error::InvalidPolicy);
        }
        if argument.len() > MAX_ARGUMENT || argument.chars().any(forbidden) {
            return Err(Error::Syntax);
        }

        // The listener also accepts display names and bare paths. Require a
        // literal bracketed path here, including the sole null spelling <>.
        let (sender, tail) = argument
            .split_once(':')
            .and_then(|(_, path)| path.strip_prefix('<'))
            .and_then(|path| path.split_once('>'))
            .ok_or(Error::Syntax)?;
        if !sender.is_empty() && !valid_mailbox(sender) {
            return Err(Error::InvalidSender);
        }
        if tail.ends_with(' ') || tail.contains("  ") {
            return Err(Error::Syntax);
        }

        // Use the same FROM keyword, DSN, duplicate and SIZE checks as the
        // pipeline. Envelope accepts 1–20 decimal digits, uses checked usize
        // parsing and rejects overflow or a value above the listener limit.
        let mail = Envelope::mail(argument).map_err(|error| match error {
            envelope::Error::Syntax => Error::Syntax,
            envelope::Error::TooLarge => Error::TooLarge,
        })?;
        match mail.size {
            None if policy.require_size => return Err(Error::SizeRequired),
            Some(size) if size > policy.max_message_bytes => return Err(Error::TooLarge),
            _ => {}
        }
        if mail.binary() {
            return Err(Error::BinaryMimeUnsupported);
        }
        // Envelope validates BODY but only exposes its binary variant.
        let body = tail
            .split(' ')
            .filter_map(|field| field.split_once('='))
            .find_map(|(key, value)| key.eq_ignore_ascii_case("BODY").then_some(value));
        if (mail.smtp_utf8 && !policy.smtp_utf8) || (body.is_some() && !policy.eight_bit_mime) {
            return Err(Error::ExtensionNotAdvertised);
        }
        Ok(Self {
            null_sender: sender.is_empty(),
            declared_size: mail.size,
            limit: mail.size.unwrap_or(policy.max_message_bytes),
            smtp_utf8: mail.smtp_utf8,
            eight_bit_body: body.is_some_and(|value| value.eq_ignore_ascii_case("8BITMIME")),
        })
    }

    pub fn is_null_sender(&self) -> bool {
        self.null_sender
    }

    pub fn declared_size(&self) -> Option<usize> {
        self.declared_size
    }

    /// Inclusive streaming bound even for an omitted SIZE or explicit SIZE=0.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// This connector requires an exact declaration when present, stricter
    /// than an RFC 1870 estimate. A transfer cannot drop or replace it.
    pub fn finish(self, transfer: Transfer) -> Result<(), Error> {
        if transfer.declared_size != self.declared_size {
            return Err(Error::SizeMismatch);
        }
        if transfer.message_bytes > self.limit {
            return Err(Error::TooLarge);
        }
        if self
            .declared_size
            .is_some_and(|size| size != transfer.message_bytes)
        {
            return Err(Error::SizeMismatch);
        }
        if transfer.has_utf8_headers && !self.smtp_utf8 {
            return Err(Error::SmtpUtf8Required);
        }
        if transfer.has_eight_bit_body && !self.eight_bit_body {
            return Err(Error::EightBitMimeRequired);
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

// Accept dot-atoms only. Envelope::mail requires SMTPUTF8 for a non-ASCII
// local part. Hosts must already be canonical, including any IDNA A-labels.
fn valid_mailbox(sender: &str) -> bool {
    if sender.len() > MAX_MAILBOX_BYTES {
        return false;
    }
    let Some((local, host)) = sender.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || "!#$%&'*+-/=?^_`{|}~".contains(c)
                        || (!c.is_ascii() && !c.is_whitespace())
                })
        })
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // reqwest re-exports url::Url. HTTPS uses the same special-host
        // parser as url::Host::parse. DNS syntax above excludes URL escapes
        // and delimiters, and domain() excludes all IP spellings.
        && reqwest::Url::parse(&format!("https://{host}"))
            .is_ok_and(|url| url.domain() == Some(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_message_bytes: 100,
        require_size: false,
        eight_bit_mime: true,
        smtp_utf8: true,
    };

    fn admit(argument: &str) -> Result<EnvelopeSenderSizeGuard, Error> {
        EnvelopeSenderSizeGuard::admit(POLICY, argument)
    }

    fn transfer(declared_size: Option<usize>, message_bytes: usize) -> Transfer {
        Transfer {
            declared_size,
            message_bytes,
            has_utf8_headers: false,
            has_eight_bit_body: false,
        }
    }

    #[test]
    fn policy_and_size_requirements_apply_even_to_bounces() {
        for max_message_bytes in [0, MAX_MESSAGE + 1, usize::MAX] {
            let policy = Policy {
                max_message_bytes,
                ..POLICY
            };
            assert_eq!(
                EnvelopeSenderSizeGuard::admit(policy, "FROM:<>"),
                Err(Error::InvalidPolicy)
            );
        }
        let required = Policy {
            require_size: true,
            ..POLICY
        };
        assert_eq!(
            EnvelopeSenderSizeGuard::admit(required, "FROM:<>"),
            Err(Error::SizeRequired)
        );
        let mail = EnvelopeSenderSizeGuard::admit(required, "from:<> size=0").unwrap();
        assert!(mail.is_null_sender());
        assert_eq!(mail.declared_size(), Some(0));
        assert_eq!(mail.limit(), 0);
        assert_eq!(mail.finish(transfer(Some(0), 0)), Ok(()));
        assert_eq!(
            admit("FROM:<> SIZE=0")
                .unwrap()
                .finish(transfer(Some(0), 1)),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn size_is_decimal_bounded_and_never_wraps() {
        let mail = admit("FrOm:<A.b+tag@xn--bcher-kva.test> SiZe=00000000000000000100").unwrap();
        assert!(!mail.is_null_sender());
        assert_eq!(mail.declared_size(), Some(100));
        assert_eq!(mail.limit(), 100);
        assert_eq!(mail.finish(transfer(Some(100), 100)), Ok(()));
        for value in ["101", "18446744073709551616", "99999999999999999999"] {
            assert_eq!(
                admit(&format!("FROM:<> SIZE={value}")),
                Err(Error::TooLarge)
            );
        }
        for value in [
            "",
            "+1",
            "-1",
            " 1",
            "1.0",
            "1e2",
            "0x10",
            "１",
            "000000000000000000000",
        ] {
            assert_eq!(admit(&format!("FROM:<> SIZE={value}")), Err(Error::Syntax));
        }
        assert_eq!(admit(&"x".repeat(MAX_ARGUMENT + 1)), Err(Error::Syntax));
    }

    #[test]
    fn transfer_cannot_change_drop_or_invent_a_size() {
        for size in [None, Some(0), Some(49), Some(51)] {
            assert_eq!(
                admit("FROM:<> SIZE=50").unwrap().finish(transfer(size, 50)),
                Err(Error::SizeMismatch)
            );
        }
        assert_eq!(
            admit("FROM:<> SIZE=50")
                .unwrap()
                .finish(transfer(Some(50), 49)),
            Err(Error::SizeMismatch)
        );
        assert_eq!(
            admit("FROM:<> SIZE=50")
                .unwrap()
                .finish(transfer(Some(50), 51)),
            Err(Error::TooLarge)
        );
        let mail = admit("FROM:<>").unwrap();
        assert_eq!(mail.limit(), 100);
        assert_eq!(mail.finish(transfer(None, 100)), Ok(()));
        assert_eq!(
            admit("FROM:<>").unwrap().finish(transfer(Some(0), 0)),
            Err(Error::SizeMismatch)
        );
        assert_eq!(
            admit("FROM:<>").unwrap().finish(transfer(None, usize::MAX)),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn path_and_local_limits_count_octets_without_the_brackets() {
        let local = "é".repeat(32);
        let label = "x".repeat(63);
        let host = format!("{label}.{label}.{}", "y".repeat(61));
        let address = format!("{local}@{host}");
        assert_eq!(address.len(), 254);
        assert!(admit(&format!("FROM:<{address}> SMTPUTF8")).is_ok());
        for invalid in [
            format!("{address}z"),
            format!("{local}x@example.test"),
            format!("a@{label}z.test"),
        ] {
            assert_eq!(
                admit(&format!("FROM:<{invalid}> SMTPUTF8")),
                Err(Error::InvalidSender)
            );
        }
    }

    #[test]
    fn malformed_or_ambiguous_paths_never_become_null() {
        for argument in [
            "",
            "FROM:",
            "TO:<>",
            "FROM: <>",
            "FROM:< >",
            "FROM:<<>>",
            "FROM:<>x",
            "FROM:<> SIZE=1 ",
            "FROM:<>  SIZE=1",
            "FROM:<>SIZE=1",
            "FROM:a@example.test",
            "FROM:Name <a@example.test>",
            "FROM:<a@example.test",
            "FROM:<@example.test>",
            "FROM:<a@@example.test>",
            "FROM:<a@b@example.test>",
            "FROM:<.a@example.test>",
            "FROM:<a..b@example.test>",
            "FROM:<a.@example.test>",
            "FROM:<a b@example.test>",
            "FROM:<a(b)@example.test>",
            "FROM:<a@example.test> <>",
        ] {
            assert!(admit(argument).is_err(), "{argument:?}");
        }
    }

    #[test]
    fn canonical_dns_only_even_with_smtputf8() {
        for host in [
            "",
            "localhost",
            "Example.test",
            ".example.test",
            "example.test.",
            "a..test",
            "-a.test",
            "a-.test",
            "a_b.test",
            "xn--a.test",
            "例子.test",
            "%61.test",
            "a.test:25",
            "a.test/path",
            "a.test#fragment",
            "192.0.2.1",
            "[192.0.2.1]",
            "[IPv6:2001:db8::1]",
            "0xc0000201",
            "0xc0.0.2.1",
            "0300.0.2.1",
            "192.1",
        ] {
            assert_eq!(
                admit(&format!("FROM:<a@{host}> SMTPUTF8")),
                Err(Error::InvalidSender),
                "{host:?}"
            );
        }
    }

    #[test]
    fn single_line_fields_reject_controls_and_invisible_text() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            assert_eq!(
                admit(&format!("FROM:<a{c}b@example.test> SMTPUTF8")),
                Err(Error::Syntax)
            );
            assert_eq!(admit(&format!("FROM:<> SIZE=1{c}")), Err(Error::Syntax));
        }
    }

    #[test]
    fn reject_duplicates_and_unsupported_extensions() {
        for params in [
            "SIZE=1 size=1",
            "SIZE=2 size=1",
            "BODY=8BITMIME body=7bit",
            "SMTPUTF8 smtputf8",
            "SMTPUTF8=1",
            "BODY=8BIT",
            "8BITMIME",
            "OTHER=1",
        ] {
            assert_eq!(admit(&format!("FROM:<> {params}")), Err(Error::Syntax));
        }
        assert_eq!(
            admit("FROM:<> BODY=BINARYMIME"),
            Err(Error::BinaryMimeUnsupported)
        );
    }

    #[test]
    fn utf8_and_body_extensions_must_be_offered_and_requested_independently() {
        let mut policy = POLICY;
        policy.eight_bit_mime = false;
        assert_eq!(
            EnvelopeSenderSizeGuard::admit(policy, "FROM:<>"),
            Err(Error::InvalidPolicy)
        );
        policy.smtp_utf8 = false;
        assert!(EnvelopeSenderSizeGuard::admit(policy, "FROM:<a@example.test>").is_ok());
        assert_eq!(
            EnvelopeSenderSizeGuard::admit(policy, "FROM:<> SMTPUTF8"),
            Err(Error::ExtensionNotAdvertised)
        );
        for arg in ["FROM:<> BODY=7BIT", "FROM:<> BODY=8BITMIME"] {
            assert_eq!(
                EnvelopeSenderSizeGuard::admit(policy, arg),
                Err(Error::ExtensionNotAdvertised)
            );
        }
        assert!(admit("FROM:<é@example.test> BODY=8BITMIME").is_err());
    }

    #[test]
    fn header_and_body_requirements_are_independent_at_completion() {
        let mut facts = transfer(Some(50), 50);
        facts.has_utf8_headers = true;
        let mail = admit("FROM:<é@example.test> SIZE=50 SMTPUTF8 BODY=7BIT").unwrap();
        assert_eq!(mail.finish(facts), Ok(()));
        facts.has_eight_bit_body = true;
        let mail = admit("FROM:<é@example.test> body=8bitmime size=50 smtputf8").unwrap();
        assert_eq!(mail.finish(facts), Ok(()));
        let mail = admit("FROM:<> SIZE=50 BODY=8BITMIME").unwrap();
        assert_eq!(mail.finish(facts), Err(Error::SmtpUtf8Required));
        for arg in [
            "FROM:<> SMTPUTF8 SIZE=50",
            "FROM:<> SIZE=50 SMTPUTF8 BODY=7BIT",
        ] {
            assert_eq!(
                admit(arg).unwrap().finish(facts),
                Err(Error::EightBitMimeRequired)
            );
        }
        facts.has_utf8_headers = false;
        let mail = admit("FROM:<> SIZE=50 BODY=8BITMIME").unwrap();
        assert_eq!(mail.finish(facts), Ok(()));
    }

    #[test]
    fn diagnostics_retain_no_sender_or_parameter_text() {
        let mail = admit("FROM:<private@example.test> ENVID=confidential").unwrap();
        let err = admit("FROM:<private@example.test> ENVID=confidential SIZE=101").unwrap_err();
        let diagnostics = format!("{mail:?} {err:?}");
        for secret in ["private", "@", "example.test", "confidential"] {
            assert!(!diagnostics.contains(secret));
        }
    }
}
