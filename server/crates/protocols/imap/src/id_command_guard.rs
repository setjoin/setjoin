//! RFC 2971 ID guard for one command. The host supplies the current session
//! state and the complete UTF-8 argument after ID, without the final CRLF.
//! The host owns framing, literal continuations and the tagged completion.
//! Client metadata is never identity, authorization or capability evidence.
#![forbid(unsafe_code)]

pub const MAX_FIELDS: usize = 30;
pub const MAX_KEY_BYTES: usize = 30;
pub const MAX_VALUE_BYTES: usize = 1024;
/// Bound the entire argument even when assembled across literal continuations.
pub const MAX_ARGUMENT_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Session {
    Unauthenticated,
    /// Includes selected sessions. Only the host's admission gate sets this.
    Authenticated,
}

/// Trusted, case-insensitive client key allowlist. Each key may occur once.
/// The host can impose a smaller pair budget than the size of the allowlist.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_keys: &'a [&'a str],
    pub max_fields: usize,
    pub disclose_name_after_auth: bool,
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self {
            allowed_keys: &[
                "name",
                "version",
                "vendor",
                "os",
                "os-version",
                "support-url",
            ],
            max_fields: MAX_FIELDS,
            disclose_name_after_auth: false,
        }
    }
}

/// Safe rejection descriptors. Never append the offending input to a log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    ArgumentTooLong,
    InvalidSyntax,
    ForbiddenCharacter,
    TooManyFields,
    KeyTooLong,
    InvalidKey,
    KeyNotAllowed,
    DuplicateKey,
    ValueTooLong,
}

/// Success descriptor. No client strings, key sets or session identifiers
/// survive parsing. Rejections return only an [Error], never a partial reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    session: Session,
    pub field_count: usize,
    pub nil_value_count: usize,
    disclose_name: bool,
}

impl Audit {
    #[must_use]
    pub fn session(&self) -> Session {
        self.session
    }

    /// Untagged response body for the listener's reply("*", body) helper.
    /// Even an opted-in authenticated session gets only a fixed product name.
    #[must_use]
    pub fn response(&self) -> &'static str {
        if self.disclose_name {
            r#"ID ("name" "Setjoin")"#
        } else {
            "ID NIL"
        }
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_BYTES
        && key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Error> {
        if !(1..=MAX_FIELDS).contains(&self.max_fields)
            || !(1..=MAX_FIELDS).contains(&self.allowed_keys.len())
        {
            return Err(Error::InvalidPolicy);
        }
        for (index, key) in self.allowed_keys.iter().enumerate() {
            if !valid_key(key)
                || self
                    .allowed_keys
                    .iter()
                    .take(index)
                    .any(|other| other.eq_ignore_ascii_case(key))
            {
                return Err(Error::InvalidPolicy);
            }
        }
        Ok(())
    }
}

fn forbidden(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// Return the encoded payload and remainder without allocating. Count decoded
/// octets. Neither legal quoted escape can occur in an allowed key.
fn parse_string(input: &str, limit: usize, too_long: Error) -> Result<(&str, &str), Error> {
    if let Some(literal) = input.strip_prefix('{') {
        let (digits, data) = literal.split_once("}\r\n").ok_or(Error::InvalidSyntax)?;
        if digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidSyntax);
        }
        // RFC 3501 number is unsigned 32-bit even on a 64-bit host.
        let len = digits.parse::<u32>().map_err(|_| Error::InvalidSyntax)?;
        let len = usize::try_from(len).map_err(|_| too_long)?;
        if len > limit {
            return Err(too_long);
        }
        let (text, rest) = data.split_at_checked(len).ok_or(Error::InvalidSyntax)?;
        if text.chars().any(forbidden) {
            return Err(Error::ForbiddenCharacter);
        }
        return Ok((text, rest));
    }

    let quoted = input.strip_prefix('"').ok_or(Error::InvalidSyntax)?;
    let mut chars = quoted.char_indices();
    let mut bytes = 0usize;
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' => {
                let text = quoted.get(..index).ok_or(Error::InvalidSyntax)?;
                return Ok((text, chars.as_str()));
            }
            '\\' => {
                if !matches!(chars.next(), Some((_, '"' | '\\'))) {
                    return Err(Error::InvalidSyntax);
                }
            }
            _ if forbidden(ch) => return Err(Error::ForbiddenCharacter),
            _ => {}
        }
        bytes = bytes
            .checked_add(ch.len_utf8())
            .filter(|&size| size <= limit)
            .ok_or(too_long)?;
    }
    Err(Error::InvalidSyntax)
}

/// Validate policy even for NIL. Accept exactly one list of string/nstring
/// pairs or NIL. Only synchronizing literals and IMAP quoted escapes are
/// supported. Discard values immediately, including those received pre-auth.
pub fn guard(session: Session, policy: Policy<'_>, args: &str) -> Result<Audit, Error> {
    policy.validate()?;
    if args.len() > MAX_ARGUMENT_BYTES {
        return Err(Error::ArgumentTooLong);
    }
    let mut audit = Audit {
        session,
        field_count: 0,
        nil_value_count: 0,
        disclose_name: session == Session::Authenticated && policy.disclose_name_after_auth,
    };
    if args.eq_ignore_ascii_case("NIL") || args == "()" {
        return Ok(audit);
    }

    let mut rest = args.strip_prefix('(').ok_or(Error::InvalidSyntax)?;
    let mut seen = [false; MAX_FIELDS];
    loop {
        audit.field_count = audit
            .field_count
            .checked_add(1)
            .filter(|&count| count <= policy.max_fields)
            .ok_or(Error::TooManyFields)?;
        let (key, tail) = parse_string(rest, MAX_KEY_BYTES, Error::KeyTooLong)?;
        if !valid_key(key) {
            return Err(Error::InvalidKey);
        }
        let index = policy
            .allowed_keys
            .iter()
            .position(|allowed| allowed.eq_ignore_ascii_case(key))
            .ok_or(Error::KeyNotAllowed)?;
        let used = seen.get_mut(index).ok_or(Error::InvalidPolicy)?;
        if *used {
            return Err(Error::DuplicateKey);
        }
        *used = true;

        let value = tail.strip_prefix(' ').ok_or(Error::InvalidSyntax)?;
        rest = if let Some((_, tail)) = value
            .split_at_checked(3)
            .filter(|(token, _)| token.eq_ignore_ascii_case("NIL"))
        {
            audit.nil_value_count = audit
                .nil_value_count
                .checked_add(1)
                .ok_or(Error::TooManyFields)?;
            tail
        } else {
            parse_string(value, MAX_VALUE_BYTES, Error::ValueTooLong)?.1
        };
        if rest == ")" {
            return Ok(audit);
        }
        rest = rest.strip_prefix(' ').ok_or(Error::InvalidSyntax)?;
    }
}

#[cfg(test)]
mod tests {
    use super::{Error::*, Session::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn check(args: &str) -> Result<Audit, Error> {
        guard(Unauthenticated, Policy::default(), args)
    }

    #[test]
    fn disclosure_depends_only_on_admission_and_opt_in() -> Result<(), Error> {
        let enabled = Policy {
            disclose_name_after_auth: true,
            ..Policy::default()
        };
        for args in ["nIl", "()", r#"("name" "Setjoin" "version" NIL)"#] {
            for policy in [Policy::default(), enabled] {
                assert_eq!(guard(Unauthenticated, policy, args)?.response(), "ID NIL");
            }
            assert_eq!(
                guard(Authenticated, Policy::default(), args)?.response(),
                "ID NIL"
            );
            assert_eq!(
                guard(Authenticated, enabled, args)?.response(),
                r#"ID ("name" "Setjoin")"#
            );
        }
        assert_eq!(check("NIL")?.field_count, 0);
        Ok(())
    }

    #[test]
    fn audit_and_errors_discard_all_client_text() -> Result<(), Error> {
        let first = check(r#"("NAME" "user@example.invalid" "os" "" "version" Nil)"#)?;
        assert_eq!(first.session(), Unauthenticated);
        let second =
            check(r#"("vendor" NIL "name" "NIL" "os-version" "a \"quoted\" (\\) value")"#)?;
        assert_eq!(first.field_count, 3);
        assert_eq!(first.nil_value_count, 1);
        assert_eq!(first, second);
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        let denied = check(r#"("name" "private" "device-id" "unique")"#);
        assert_eq!(denied, Err(KeyNotAllowed));
        assert_eq!(format!("{denied:?}"), "Err(KeyNotAllowed)");
        Ok(())
    }

    #[test]
    fn invalid_policy_denies_even_nil() {
        let defaults = Policy::default();
        let excess = ["name"; MAX_FIELDS + 1];
        let long = "a".repeat(MAX_KEY_BYTES + 1);
        for allowed_keys in [
            &[][..],
            &[""],
            &["bad key"],
            &["name", "NAME"],
            &["os", "os\u{202e}"],
            &[long.as_str()],
            &excess,
        ] {
            let policy = Policy {
                allowed_keys,
                ..defaults
            };
            assert_eq!(guard(Authenticated, policy, "NIL"), Err(InvalidPolicy));
        }
        for max_fields in [0, MAX_FIELDS + 1, usize::MAX] {
            let policy = Policy {
                max_fields,
                ..defaults
            };
            assert_eq!(guard(Unauthenticated, policy, "()"), Err(InvalidPolicy));
        }
    }

    #[test]
    fn allowlist_is_exact_and_duplicates_include_nil_and_literals() {
        for key in [
            "address",
            "command",
            "arguments",
            "environment",
            "name-extra",
        ] {
            assert_eq!(check(&format!(r#"("{key}" NIL)"#)), Err(KeyNotAllowed));
        }
        for key in ["", " name", "name ", "n\u{0430}me", "na-me!", r#"na\"me"#] {
            assert_eq!(check(&format!(r#"("{key}" NIL)"#)), Err(InvalidKey));
        }
        for args in [
            r#"("name" NIL "Name" "x")"#,
            r#"("os" "" "vendor" NIL "OS" NIL)"#,
            "({4}\r\nNaMe \"x\" \"name\" NIL)",
        ] {
            assert_eq!(check(args), Err(DuplicateKey));
        }
    }

    #[test]
    fn pair_budget_counts_nil_and_stops_at_the_hard_cap() -> Result<(), Error> {
        let keys: Vec<_> = (0..MAX_FIELDS).map(|i| format!("key{i}")).collect();
        let allowed_keys: Vec<_> = keys.iter().map(String::as_str).collect();
        let pairs = keys
            .iter()
            .map(|key| format!(r#""{key}" NIL"#))
            .collect::<Vec<_>>()
            .join(" ");
        let policy = Policy {
            allowed_keys: &allowed_keys,
            ..Policy::default()
        };
        let audit = guard(Unauthenticated, policy, &format!("({pairs})"))?;
        assert_eq!(audit.field_count, MAX_FIELDS);
        assert_eq!(audit.nil_value_count, MAX_FIELDS);
        let extra = format!(r#"({pairs} "extra" NIL)"#);
        assert_eq!(guard(Unauthenticated, policy, &extra), Err(TooManyFields));
        let small = Policy {
            max_fields: 1,
            ..Policy::default()
        };
        assert_eq!(
            guard(Authenticated, small, r#"("name" NIL "os" "")"#),
            Err(TooManyFields)
        );
        Ok(())
    }

    #[test]
    fn byte_limits_apply_to_decoded_utf8_and_escapes() -> Result<(), Error> {
        let key = "k".repeat(MAX_KEY_BYTES);
        let policy = Policy {
            allowed_keys: &[&key],
            ..Policy::default()
        };
        guard(Authenticated, policy, &format!(r#"("{key}" NIL)"#))?;
        assert_eq!(check(&format!(r#"("{key}z" NIL)"#)), Err(KeyTooLong));

        for value in [
            "é".repeat(MAX_VALUE_BYTES / 2),
            r#"\\"#.repeat(MAX_VALUE_BYTES),
        ] {
            check(&format!(r#"("os" "{value}")"#))?;
            assert_eq!(check(&format!(r#"("os" "{value}z")"#)), Err(ValueTooLong));
        }
        assert_eq!(
            check(&"x".repeat(MAX_ARGUMENT_BYTES + 1)),
            Err(ArgumentTooLong)
        );
        Ok(())
    }

    #[test]
    fn literal_number_overflow_is_syntax_not_a_field_limit() {
        assert_eq!(check("(\"os\" {4294967295}\r\n"), Err(ValueTooLong));
        assert_eq!(check("(\"os\" {4294967296}\r\n"), Err(InvalidSyntax));
        assert_eq!(check("({9999999999}\r\n"), Err(InvalidSyntax));
    }

    #[test]
    fn literal_framing_requires_exact_octets_and_utf8_boundaries() -> Result<(), Error> {
        let audit = check("({4}\r\nname {3}\r\né) \"os\" {0}\r\n)")?;
        assert_eq!(audit.field_count, 2);
        assert_eq!(audit.nil_value_count, 0);
        for header in ["", "+1", "1+", "-1", "1 ", "18446744073709551616"] {
            assert_eq!(
                check(&format!("(\"os\" {{{header}}}\r\nx)")),
                Err(InvalidSyntax)
            );
        }
        for args in [
            "(\"os\" {1}\r\né)",
            "(\"os\" {1}\r\nxy)",
            "(\"os\" {3}\r\nx)",
            "(\"os\" {1}\nx)",
            "(\"os\" {2}\r\n\r\n)",
            "(\"os\" {3}\r\n\u{2066})",
        ] {
            assert!(check(args).is_err());
        }
        assert_eq!(check("(\"os\" {1025}\r\n"), Err(ValueTooLong));
        assert_eq!(check("({31}\r\n"), Err(KeyTooLong));
        Ok(())
    }

    #[test]
    fn rejects_controls_and_direction_changes_in_either_position() {
        for ch in [
            '\0', '\r', '\n', '\t', '\u{7f}', '\u{85}', '\u{061c}', '\u{200b}', '\u{200e}',
            '\u{200f}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
            '\u{feff}',
        ] {
            for args in [format!(r#"("o{ch}s" NIL)"#), format!(r#"("os" "x{ch}y")"#)] {
                assert_eq!(check(&args), Err(ForbiddenCharacter));
            }
        }
    }

    #[test]
    fn malformed_or_trailing_input_never_returns_a_valid_prefix() {
        for args in [
            "",
            "ID NIL",
            "NIL ",
            "NIL()",
            "( )",
            "(NIL NIL)",
            "(name NIL)",
            r#"("name")"#,
            r#"("name" atom)"#,
            r#"("name"NIL)"#,
            r#"("name"  NIL)"#,
            r#"("name" NILx)"#,
            r#"("name" NIL"version" NIL)"#,
            r#"("name" NIL )"#,
            r#"("name" "\n")"#,
            r#"("name" "a\"#,
            r#"("name" "value)"#,
            r#"("name" "value""#,
            r#"("name" NIL) ()"#,
            "(\"os\"\tNIL)",
            "(\"os\" NIL)\r\nA1 NOOP",
        ] {
            assert_eq!(check(args), Err(InvalidSyntax), "{args:?}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_2971_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_arguments_cannot_change_pre_auth_disclosure(raw in ".{0,256}") {
            let policy = Policy { disclose_name_after_auth: true, ..Policy::default() };
            let literal = format!("(\"name\" {{{}}}\r\n{raw})", raw.len());
            let quoted = raw.replace('\\', "\\\\").replace('"', "\\\"");
            let args = format!(r#"("name" "{quoted}")"#);
            let parsed = guard(Unauthenticated, policy, &literal);
            prop_assert_eq!(parsed, guard(Unauthenticated, policy, &args));
            prop_assert_eq!(parsed.is_ok(), !raw.chars().any(forbidden));
            let results = [guard(Unauthenticated, policy, &raw), parsed];
            for audit in results.into_iter().flatten() {
                prop_assert_eq!(audit.response(), "ID NIL");
                prop_assert!(audit.nil_value_count <= audit.field_count);
                prop_assert!(audit.field_count <= MAX_FIELDS);
            }
        }
    }
}
