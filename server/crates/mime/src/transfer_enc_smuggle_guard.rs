//! RFC 2045 preflight for a single MIME entity, before transfer decoding.
//! Inspect each entity separately, with its original headers and wire body.
//! Use [inspect_digest_part] for direct children of multipart/digest.
//! Require CRLF for line breaks except in opaque binary bodies. Encoded
//! lines allow 76 octets. Quoted-printable requires uppercase hex escapes
//! and rejects trailing transport whitespace and dangling soft breaks.
//! Only the effective encoding or a fixed error category leaves the guard.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};

use crate::content_type_param_guard::validate_content_type;
use crate::header_folding_abuse_guard::{self as headers, HeaderError};

/// Inclusive wire octet budgets. Count field terminators and folds in the
/// headers, exclude the blank separator, and count all body line endings.
/// Both limits must be positive and at most their values in [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_header_bytes: headers::MAX_HEADER_BYTES,
        max_body_bytes: crate::journal_envelope::MAX_ORIGINAL_BYTES,
    };
}

impl Default for Policy {
    fn default() -> Self {
        Self::MAX
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    SevenBit,
    EightBit,
    Binary,
    Base64,
    QuotedPrintable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    HeaderBytesLimit,
    BodyBytesLimit,
    Headers(HeaderError),
    InvalidContentType,
    InvalidEncoding,
    EncodedContainer,
    InvalidLineEnding,
    LineTooLong,
    InvalidIdentity,
    InvalidBase64,
    InvalidQuotedPrintable,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME transfer validation failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Require a nonempty CRLF-framed header block and blank separator. Missing CTE
/// defaults to 7bit. Missing Content-Type defaults to text/plain.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Encoding, Error> {
    inspect_entity(raw, policy, false)
}

/// RFC 2046 §5.1.5 defaults a direct multipart/digest child's missing
/// Content-Type to message/rfc822, so its body cannot hide behind a CTE.
pub fn inspect_digest_part(raw: &[u8], policy: Policy) -> Result<Encoding, Error> {
    inspect_entity(raw, policy, true)
}

fn inspect_entity(raw: &[u8], policy: Policy, digest_part: bool) -> Result<Encoding, Error> {
    if !(1..=Policy::MAX.max_header_bytes).contains(&policy.max_header_bytes)
        || !(1..=Policy::MAX.max_body_bytes).contains(&policy.max_body_bytes)
    {
        return Err(Error::InvalidPolicy);
    }
    let window = policy
        .max_header_bytes
        .checked_add(2)
        .ok_or(Error::InvalidPolicy)?;
    let prefix = raw.get(..window).unwrap_or(raw);
    let end = crate::bytes::find(prefix, b"\r\n\r\n").ok_or(if raw.len() > window {
        Error::HeaderBytesLimit
    } else {
        Error::Headers(HeaderError::InvalidFraming)
    })?;
    let (block, tail) = raw.split_at_checked(end).ok_or(Error::HeaderBytesLimit)?;
    let body = tail
        .strip_prefix(b"\r\n\r\n")
        .ok_or(Error::Headers(HeaderError::InvalidFraming))?;
    if body.len() > policy.max_body_bytes {
        return Err(Error::BodyBytesLimit);
    }

    // Prove uniqueness of both singleton fields before extracting either.
    // This also rejects hidden fields in folds, controls and invisible text.
    headers::validate_headers(prefix).map_err(Error::Headers)?;
    let block =
        std::str::from_utf8(block).map_err(|_| Error::Headers(HeaderError::InvalidValue))?;
    let encoding = parse_encoding(field(block, "Content-Transfer-Encoding")?.as_deref())?;
    let composite = match field(block, "Content-Type")? {
        None => digest_part,
        Some(value) => {
            validate_content_type(value.as_bytes()).map_err(|_| Error::InvalidContentType)?;
            let (major, _) = value
                .trim_ascii()
                .split_once('/')
                .ok_or(Error::InvalidContentType)?;
            major.eq_ignore_ascii_case("multipart") || major.eq_ignore_ascii_case("message")
        }
    };
    match encoding {
        Encoding::Base64 | Encoding::QuotedPrintable if composite => {
            return Err(Error::EncodedContainer);
        }
        Encoding::Base64 => base64_body(body)?,
        Encoding::QuotedPrintable => quoted_printable_body(body)?,
        Encoding::SevenBit | Encoding::EightBit => {
            for line in lines(body, headers::MAX_LINE_BYTES) {
                let line = line?;
                if line.contains(&0) || (encoding == Encoding::SevenBit && !line.is_ascii()) {
                    return Err(Error::InvalidIdentity);
                }
            }
        }
        Encoding::Binary => {}
    }
    Ok(encoding)
}

// Unfold just the requested singleton, preserving SP and HTAB across folds.
// Never apply encoded-word decoding to a declaration or its parameters.
fn field(block: &str, wanted: &str) -> Result<Option<String>, Error> {
    let mut lines = block.split("\r\n");
    while let Some(line) = lines.next() {
        let Some((name, first)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case(wanted) {
            continue;
        }
        let mut value = String::new();
        let folds = lines.take_while(|line| line.starts_with([' ', '\t']));
        for part in std::iter::once(first).chain(folds) {
            value
                .try_reserve(part.len())
                .map_err(|_| Error::Allocation)?;
            value.push_str(part);
        }
        return Ok(Some(value));
    }
    Ok(None)
}

fn parse_encoding(value: Option<&str>) -> Result<Encoding, Error> {
    let Some(value) = value else {
        return Ok(Encoding::SevenBit);
    };
    let token = value.trim_matches([' ', '\t']);
    [
        ("7bit", Encoding::SevenBit),
        ("8bit", Encoding::EightBit),
        ("binary", Encoding::Binary),
        ("base64", Encoding::Base64),
        ("quoted-printable", Encoding::QuotedPrintable),
    ]
    .into_iter()
    .find_map(|(name, encoding)| token.eq_ignore_ascii_case(name).then_some(encoding))
    .ok_or(Error::InvalidEncoding)
}

fn lines(body: &[u8], limit: usize) -> impl Iterator<Item = Result<&[u8], Error>> {
    body.split_inclusive(|&b| b == b'\n').map(move |raw| {
        let line = raw.strip_suffix(b"\r\n").unwrap_or(raw);
        if line.len() > limit {
            return Err(Error::LineTooLong);
        }
        if line.ends_with(b"\n") || line.contains(&b'\r') {
            return Err(Error::InvalidLineEnding);
        }
        Ok(line)
    })
}

fn base64_body(body: &[u8]) -> Result<(), Error> {
    // Decode whole quartets across arbitrary CRLF wraps. STANDARD checks
    // alphabet, canonical padding and unused low bits in the last symbol.
    const BATCH: usize = 4096;
    let mut symbols = Vec::new();
    symbols.try_reserve(BATCH).map_err(|_| Error::Allocation)?;
    let mut scratch = [0; BATCH];
    for line in lines(body, 76) {
        for &byte in line? {
            if symbols.len() == BATCH {
                // A padded batch must never precede another symbol.
                if symbols.ends_with(b"=") {
                    return Err(Error::InvalidBase64);
                }
                STANDARD
                    .decode_slice(&symbols, &mut scratch)
                    .map_err(|_| Error::InvalidBase64)?;
                symbols.clear();
            }
            symbols.push(byte);
        }
    }
    STANDARD
        .decode_slice(&symbols, &mut scratch)
        .map_err(|_| Error::InvalidBase64)?;
    Ok(())
}

fn quoted_printable_body(body: &[u8]) -> Result<(), Error> {
    use Error::InvalidQuotedPrintable as Invalid;

    let mut lines = lines(body, 76).peekable();
    while let Some(line) = lines.next() {
        let line = line?;
        if matches!(line.last(), Some(b' ' | b'\t')) {
            return Err(Invalid);
        }
        let mut bytes = line.iter().copied();
        while let Some(byte) = bytes.next() {
            match byte {
                b'=' if bytes.len() == 0 && lines.peek().is_some() => break,
                b'=' => {
                    // RFC 2045 §6.7 requires two uppercase hexadecimal digits.
                    for _ in 0..2 {
                        if !matches!(bytes.next(), Some(b'0'..=b'9' | b'A'..=b'F')) {
                            return Err(Invalid);
                        }
                    }
                }
                b'\t' | b' '..=b'~' => {}
                _ => return Err(Invalid),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Encoding::*, Error::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn check(token: &str, body: &[u8]) -> Result<Encoding, Error> {
        let mut raw = format!("Content-Transfer-Encoding: {token}\r\n\r\n").into_bytes();
        raw.extend_from_slice(body);
        inspect(&raw, Policy::default())
    }

    #[test]
    fn accepts_only_exact_tokens_with_surrounding_horizontal_whitespace() {
        for (token, encoding) in [
            ("7BIT", SevenBit),
            ("8Bit", EightBit),
            ("bInArY", Binary),
            ("BaSe64", Base64),
            ("Quoted-PRINTABLE", QuotedPrintable),
        ] {
            assert_eq!(check(&format!("\t{token} \t"), b""), Ok(encoding));
        }
        for token in [
            "",
            "\t ",
            "x-base64",
            "base64url",
            "base64;",
            "base64 (b)",
            "\"base64\"",
            "base64, binary",
            "7bit 8bit",
            "base\t64",
            "quoted_printable",
            "=?us-ascii?Q?base64?=",
            "\u{a0}base64",
            "base64\u{a0}",
        ] {
            assert_eq!(check(token, b""), Err(InvalidEncoding));
        }
        let raw = b"Subject: hi\r\n\r\nContent-Transfer-Encoding: base64\r\n\r\n!";
        assert_eq!(inspect(raw, Policy::MAX), Ok(SevenBit));
    }

    #[test]
    fn rejects_duplicate_conflicting_and_disguised_fields_before_lookup() {
        for token in ["BASE64", "binary", "", "bogus"] {
            let raw = format!(
                "Content-Transfer-Encoding:\r\n base64\r\nX: x\r\ncOnTent-traNSfer-encoding: {token}\r\n\r\nYQ=="
            );
            assert_eq!(
                inspect(raw.as_bytes(), Policy::MAX),
                Err(Headers(HeaderError::DuplicateSingleton))
            );
        }
        for fields in [
            "X: a\r\n Content-Transfer-Encoding: base64",
            "Content-Transfer-Encoding : base64",
            "Content-Transfer-Encoding: base\r\n 64",
            "Content-Type: text/plain\r\ncontent-type: message/global",
            "Content-Type: multipart /mixed",
            "Content-Type: message/rfc822; x=1; X=2",
            "Content-Type: text/plain; name*=utf-8''%E2%80%AE",
            "X: a\nContent-Transfer-Encoding: base64",
        ] {
            let raw = format!("{fields}\r\n\r\nYQ==");
            assert!(inspect(raw.as_bytes(), Policy::MAX).is_err());
        }
        assert!(inspect(b"X: no separator\r\n", Policy::MAX).is_err());
    }

    #[test]
    fn rejects_invisibles_in_any_wire_field_and_preserves_legal_folds() {
        let valid = concat!(
            "Subject: café\t東京\r\n",
            "Content-Type:\r\n text/plain;\r\n\tcharset=utf-8\r\n",
            "cOntent-Transfer-Encoding:\r\n\tbaSe64 \t\r\n\r\nYQ=="
        );
        assert_eq!(inspect(valid.as_bytes(), Policy::MAX), Ok(Base64));
        for c in [
            '\0',
            '\u{b}',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let raw = format!("X: safe\r\n\ttext{c}\r\n\r\n");
            assert_eq!(
                inspect(raw.as_bytes(), Policy::MAX),
                Err(Headers(HeaderError::InvalidValue))
            );
            assert!(check(&format!("base64{c}"), b"").is_err());
        }
        assert!(inspect(b"X: \xff\r\n\r\n", Policy::MAX).is_err());
    }

    #[test]
    fn composite_restriction_covers_all_subtypes_and_implicit_digest_children() {
        for kind in [
            "MuLtiPART/mixed;\r\n\tboundary=x",
            "multipart/x-future",
            "MESSAGE/rfc822",
            "message/global",
            "message/delivery-status",
            "message/x-future",
        ] {
            for token in ["base64", "quoted-printable"] {
                let raw = format!(
                    "Content-Transfer-Encoding: {token}\r\nContent-Type:\r\n\t{kind}\r\n\r\n"
                );
                assert_eq!(inspect(raw.as_bytes(), Policy::MAX), Err(EncodedContainer));
            }
            for token in ["7bit", "8bit", "binary"] {
                let raw =
                    format!("Content-Type: {kind}\r\nContent-Transfer-Encoding: {token}\r\n\r\n");
                assert!(inspect(raw.as_bytes(), Policy::MAX).is_ok());
            }
        }
        let implicit = b"Content-Transfer-Encoding: base64\r\n\r\nYQ==";
        assert_eq!(
            inspect_digest_part(implicit, Policy::MAX),
            Err(EncodedContainer)
        );
        let explicit = b"Content-Type: application/message; name=\"multipart/mixed\"\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ==";
        assert_eq!(inspect_digest_part(explicit, Policy::MAX), Ok(Base64));
    }

    #[test]
    fn wire_limits_are_inclusive_and_policy_is_never_clamped() {
        let fields = "Content-Transfer-Encoding:\r\n\tbase64\r\nX: é\r\n";
        let body = "YQ==\r\n";
        let raw = format!("{fields}\r\n{body}");
        let exact = Policy {
            max_header_bytes: fields.len(),
            max_body_bytes: body.len(),
        };
        assert_eq!(inspect(raw.as_bytes(), exact), Ok(Base64));
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_header_bytes: fields.len() - 1,
                    ..exact
                }
            ),
            Err(HeaderBytesLimit)
        );
        assert_eq!(
            inspect(
                raw.as_bytes(),
                Policy {
                    max_body_bytes: body.len() - 1,
                    ..exact
                }
            ),
            Err(BodyBytesLimit)
        );
        for max_header_bytes in [0, Policy::MAX.max_header_bytes + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"",
                    Policy {
                        max_header_bytes,
                        ..exact
                    }
                ),
                Err(InvalidPolicy)
            );
        }
        for max_body_bytes in [0, Policy::MAX.max_body_bytes + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"",
                    Policy {
                        max_body_bytes,
                        ..exact
                    }
                ),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn identity_encodings_have_distinct_wire_domains() {
        assert_eq!(check("7bit", &[b'a'; 998]), Ok(SevenBit));
        assert_eq!(check("7bit", b"\x80"), Err(InvalidIdentity));
        assert_eq!(check("8bit", b"\xff\r\n"), Ok(EightBit));
        assert_eq!(check("8bit", b"\0"), Err(InvalidIdentity));
        assert_eq!(check("8bit", &[b'a'; 999]), Err(LineTooLong));
        assert_eq!(check("binary", b"\0\xff\r\n\n"), Ok(Binary));
    }

    #[test]
    fn base64_checks_alphabet_padding_and_trailing_bits_across_lines() {
        for body in ["YQ==", "YWI=", "YWJj", "+/8=", "Y\r\nQ=\r\n=\r\n"] {
            assert_eq!(check("base64", body.as_bytes()), Ok(Base64));
        }
        for body in [
            "Y",
            "YQ",
            "YQ=",
            "=YQ=",
            "Y=Q=",
            "YQ===",
            "====",
            "YR==",
            "YWJ=",
            "YQ==YQ==",
            "YQ==\r\n\r\nYQ==",
            "YQ-_",
            "Y Q==",
            "YQ==\t",
            "YQ!\r\n==",
            "YQ\0==",
            "YQ\n==",
            "YQ\r==",
            "YQ==\r",
        ] {
            assert!(check("base64", body.as_bytes()).is_err());
        }
        assert_eq!(check("base64", &[b'A'; 76]), Ok(Base64));
        assert_eq!(check("base64", &[b'A'; 80]), Err(LineTooLong));
    }

    #[test]
    fn base64_never_ignores_an_inserted_non_alphabet_octet() {
        for byte in u8::MIN..=u8::MAX {
            if !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'/') {
                let body = [b'Y', byte, b'W', b'J', b'j'];
                assert!(check("base64", &body).is_err());
            }
        }
    }

    #[test]
    fn base64_padding_cannot_restart_at_a_scratch_buffer_boundary() {
        let mut wire = format!("{}\r\n", "A".repeat(64)).repeat(63);
        wire.push_str(&"A".repeat(60));
        wire.push_str("YQ==\r\n");
        assert_eq!(check("base64", wire.as_bytes()), Ok(Base64));
        wire.push_str("YQ==");
        assert_eq!(check("base64", wire.as_bytes()), Err(InvalidBase64));
        assert_eq!(
            check("base64", wire.replace("YQ==", "YWJj").as_bytes()),
            Ok(Base64)
        );
    }

    #[test]
    fn quoted_printable_checks_each_escape_and_requires_a_real_continuation() {
        let qp = "quoted-printable";
        for body in [
            "=00=3D=FF",
            "a\tb =\r\nc=20\r\n",
            "plain\r\n\r\n",
            "=3D=\r\n=3D",
        ] {
            assert_eq!(check(qp, body.as_bytes()), Ok(QuotedPrintable));
        }
        for body in [
            "=".as_bytes(),
            b"=F",
            b"=GG",
            b"=0Z",
            b"=af",
            b"=A\r\nB",
            b"==\r\nx",
            b"= \r\nx",
            b"=\t\r\nx",
            b"=\nx",
            b"=\rx",
            b"=\r\n",
            b"x\r",
            b"trail ",
            b"trail\t\r\n",
            b"\x00",
            b"\x7f",
            b"\x80",
            b"\xff",
        ] {
            assert!(check(qp, body).is_err());
        }
        assert_eq!(
            check(qp, format!("{}=\r\nb", "a".repeat(75)).as_bytes()),
            Ok(QuotedPrintable)
        );
        assert_eq!(check(qp, &[b'a'; 77]), Err(LineTooLong));
    }

    #[test]
    fn diagnostics_and_success_cannot_echo_message_data() {
        for token in ["base64", "binary", "private-token"] {
            let raw = format!("Subject: private-subject\r\nContent-Type: text/plain; name=private-file\r\nContent-Transfer-Encoding: {token}\r\n\r\nprivate-body!");
            let verdict = inspect(raw.as_bytes(), Policy::MAX);
            assert!(!format!("{verdict:?}").contains("private"));
            if let Err(error) = verdict {
                assert!(!error.to_string().contains("private"));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0066),
            ..ProptestConfig::default()
        })]

        #[test]
        fn canonical_encodings_pass_and_accepted_bodies_decode(
            bytes in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            use crate::TransferEncoding;
            let _ = inspect(&bytes, Policy::MAX);
            for (token, codec, encoding) in [
                ("base64", TransferEncoding::Base64, Base64),
                ("quoted-printable", TransferEncoding::QuotedPrintable, QuotedPrintable),
            ] {
                prop_assert_eq!(check(token, &codec.encode(&bytes)), Ok(encoding));
                if check(token, &bytes).is_ok() {
                    prop_assert!(codec.decode(&bytes).is_ok());
                }
            }
        }
    }
}
