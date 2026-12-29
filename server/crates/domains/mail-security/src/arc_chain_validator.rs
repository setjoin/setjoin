//! Structural validation of unfolded ARC sets (RFC 8617 §5.2, steps 1–3).
//! This checks the chain claimed by the headers. The caller still needs AMS,
//! body and seal verification and a local trust decision before using it.
#![forbid(unsafe_code)]

use std::{collections::BTreeMap, fmt};

pub const MAX_SETS: usize = 50;
pub const MAX_HEADER_VALUE_BYTES: usize = 8192;
/// Includes field names, colons and line delimiters before normalization.
pub const MAX_CHAIN_BYTES: usize = 256 * 1024;
const MAX_TAGS: usize = 32;
const DOMAIN: &str = "setjoin/arc-chain/v1\0";
const RESULTS: &str = "arc-authentication-results";
const SIGNATURE: &str = "arc-message-signature";
const SEAL: &str = "arc-seal";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArcError {
    TooManySets,
    HeaderTooLong,
    ChainTooLong,
    InvalidHeader,
    DuplicateHeader,
    MissingHeader,
    InvalidInstance,
    UnexpectedInstance,
    InvalidTag,
    DuplicateTag,
    MissingTag,
    TooManyTags,
    InvalidResults,
    InvalidCv,
    ChainFailed { instance: usize },
}

/// A nonempty, structurally consistent chain. Keep header contents out of logs.
pub struct ArcChain {
    instances: usize,
    canonical: String,
}

impl fmt::Debug for ArcChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArcChain")
            .field("instances", &self.instances)
            .finish_non_exhaustive()
    }
}

impl ArcChain {
    pub fn instances(&self) -> usize {
        self.instances
    }

    /// Local evidence format. A versioned domain prefix precedes complete
    /// relaxed headers in §5.1.1 order, including every signature value.
    /// Do not use these bytes as the wire input to a seal signature check.
    pub fn canonical_headers(&self) -> &[u8] {
        self.canonical.as_bytes()
    }
}

/// Supply only ARC name/value pairs, grouped oldest set first, preserving
/// duplicates. The three fields within a set may arrive in any order.
/// This strict profile accepts printable ASCII and spaces, with no folding.
/// Absence yields Ok(None). Every error is terminal, including any failed seal.
pub fn validate_arc_chain(headers: &[(&str, &str)]) -> Result<Option<ArcChain>, ArcError> {
    if headers.is_empty() {
        return Ok(None);
    }
    if headers.len() > MAX_SETS * 3 {
        return Err(ArcError::TooManySets);
    }
    let mut total = 0usize;
    for &(name, value) in headers {
        if name.len() > RESULTS.len() || value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(ArcError::HeaderTooLong);
        }
        total = total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .and_then(|n| n.checked_add(3))
            .filter(|&n| n <= MAX_CHAIN_BYTES)
            .ok_or(ArcError::ChainTooLong)?;
    }

    let capacity = total
        .checked_add(DOMAIN.len())
        .ok_or(ArcError::ChainTooLong)?;
    let mut canonical = String::with_capacity(capacity);
    canonical.push_str(DOMAIN);
    for (instance, fields) in (1..=MAX_SETS).zip(headers.chunks(3)) {
        let (mut results, mut signature, mut seal) = (None, None, None);
        for &(name, value) in fields {
            if !value.bytes().all(|b| (b' '..=b'~').contains(&b)) {
                return Err(ArcError::InvalidHeader);
            }
            let slot = if name.eq_ignore_ascii_case(RESULTS) {
                &mut results
            } else if name.eq_ignore_ascii_case(SIGNATURE) {
                &mut signature
            } else if name.eq_ignore_ascii_case(SEAL) {
                &mut seal
            } else {
                return Err(ArcError::InvalidHeader);
            };
            if slot.replace(value).is_some() {
                return Err(ArcError::DuplicateHeader);
            }
        }
        let results = results.ok_or(ArcError::MissingHeader)?;
        let signature = signature.ok_or(ArcError::MissingHeader)?;
        let seal = seal.ok_or(ArcError::MissingHeader)?;
        check_seal(seal, instance)?;
        check_signature(signature, instance)?;
        check_results(results, instance)?;

        // No value can inject a delimiter. Collapsing spaces only shrinks it.
        for (name, value) in [(RESULTS, results), (SIGNATURE, signature), (SEAL, seal)] {
            canonical.push_str(name);
            canonical.push(':');
            let mut words = value.split_ascii_whitespace();
            if let Some(first) = words.next() {
                canonical.push_str(first);
            }
            for word in words {
                canonical.push(' ');
                canonical.push_str(word);
            }
            canonical.push_str("\r\n");
        }
    }
    Ok(Some(ArcChain {
        instances: headers.len() / 3,
        canonical,
    }))
}

fn check_instance(digits: &str, expected: usize) -> Result<(), ArcError> {
    let digits = digits.trim();
    if !(1..=2).contains(&digits.len())
        || digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ArcError::InvalidInstance);
    }
    let instance = digits
        .parse::<usize>()
        .map_err(|_| ArcError::InvalidInstance)?;
    if instance > MAX_SETS {
        return Err(ArcError::InvalidInstance);
    }
    if instance != expected {
        return Err(ArcError::UnexpectedInstance);
    }
    Ok(())
}

fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Split once so base64 padding remains part of the value. Only lowercase
// tag names are admitted, including extensions, to avoid ambiguous aliases.
fn tags(input: &str, instance: usize) -> Result<BTreeMap<&str, &str>, ArcError> {
    let input = input.trim();
    let pairs = input.strip_suffix(';').unwrap_or(input).split(';');
    // AMS and AS carry i as an ordinary tag, outside the other tags' budget.
    let mut instances = pairs.clone().filter_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name.trim() == "i").then_some(value)
    });
    check_instance(instances.next().ok_or(ArcError::InvalidInstance)?, instance)?;
    if instances.next().is_some() {
        return Err(ArcError::DuplicateTag);
    }
    let mut tags = BTreeMap::new();
    for pair in pairs {
        let (name, value) = pair.split_once('=').ok_or(ArcError::InvalidTag)?;
        let (name, value) = (name.trim(), value.trim());
        if name == "i" {
            continue;
        }
        if tags.len() >= MAX_TAGS {
            return Err(ArcError::TooManyTags);
        }
        if !name.starts_with(|c: char| c.is_ascii_lowercase())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || value.is_empty()
        {
            return Err(ArcError::InvalidTag);
        }
        if tags.insert(name, value).is_some() {
            return Err(ArcError::DuplicateTag);
        }
    }
    for key in ["a", "b", "d", "s"] {
        if !tags.contains_key(key) {
            return Err(ArcError::MissingTag);
        }
    }
    for (&key, &value) in &tags {
        let valid = match key {
            "a" => matches!(value, "rsa-sha256" | "ed25519-sha256"),
            "d" => dns_name(value) && value.contains('.'),
            "s" => dns_name(value),
            "t" | "x" => value.len() <= 12 && value.bytes().all(|b| b.is_ascii_digit()),
            "l" => value.len() <= 76 && value.bytes().all(|b| b.is_ascii_digit()),
            "c" => {
                let (header, body) = value.split_once('/').unwrap_or((value, "simple"));
                canonicalization_name(header.trim()) && canonicalization_name(body.trim())
            }
            "b" | "bh" => valid_base64_shape(value),
            _ => true,
        };
        if !valid {
            return Err(ArcError::InvalidTag);
        }
    }
    Ok(tags)
}

// RFC 6376 §3.5 permits extension names. Algorithm support belongs to the verifier.
fn canonicalization_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && !name.ends_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_base64_shape(value: &str) -> bool {
    let mut symbols = 0usize;
    let mut padding = 0usize;
    for byte in value.bytes() {
        match byte {
            b' ' => continue,
            b'=' if padding < 2 => padding += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if padding == 0 => {}
            _ => return false,
        }
        symbols += 1;
    }
    symbols != 0 && symbols.is_multiple_of(4)
}

fn check_seal(input: &str, instance: usize) -> Result<(), ArcError> {
    let tags = tags(input, instance)?;
    if tags
        .keys()
        .any(|k| !matches!(*k, "a" | "b" | "cv" | "d" | "s" | "t"))
    {
        return Err(ArcError::InvalidTag);
    }
    let cv = tags.get("cv").ok_or(ArcError::MissingTag)?;
    if cv.eq_ignore_ascii_case("fail") {
        return Err(ArcError::ChainFailed { instance });
    }
    let expected = if instance == 1 { "none" } else { "pass" };
    if !cv.eq_ignore_ascii_case(expected) {
        return Err(ArcError::InvalidCv);
    }
    Ok(())
}

fn check_signature(input: &str, instance: usize) -> Result<(), ArcError> {
    let tags = tags(input, instance)?;
    let signed = tags.get("h").ok_or(ArcError::MissingTag)?;
    if !tags.contains_key("bh") {
        return Err(ArcError::MissingTag);
    }
    if let (Some(start), Some(end)) = (tags.get("t"), tags.get("x")) {
        let seconds = |value: &str| value.parse::<u64>().map_err(|_| ArcError::InvalidTag);
        if seconds(start)? >= seconds(end)? {
            return Err(ArcError::InvalidTag);
        }
    }
    let mut from = false;
    for field in signed.split(':').map(str::trim) {
        if field.is_empty()
            || !field.bytes().all(|b| b.is_ascii_graphic())
            || [RESULTS, SIGNATURE, SEAL, "authentication-results"]
                .iter()
                .any(|name| field.eq_ignore_ascii_case(name))
        {
            return Err(ArcError::InvalidTag);
        }
        from |= field.eq_ignore_ascii_case("from");
    }
    if !from || tags.contains_key("cv") {
        return Err(ArcError::InvalidTag);
    }
    Ok(())
}

// AAR methods can repeat. Semicolons inside comments or quoted property
// values are data, so only check for additional i= at method boundaries.
fn check_results(input: &str, instance: usize) -> Result<(), ArcError> {
    let (prefix, input) = input.split_once(';').ok_or(ArcError::InvalidInstance)?;
    let (name, digits) = prefix.split_once('=').ok_or(ArcError::InvalidInstance)?;
    if name.trim() != "i" {
        return Err(ArcError::InvalidInstance);
    }
    check_instance(digits, instance)?;
    let (service, results) = input.split_once(';').ok_or(ArcError::InvalidResults)?;
    if !dns_name(service.trim()) {
        return Err(ArcError::InvalidResults);
    }
    if results.trim().eq_ignore_ascii_case("none") {
        return Ok(());
    }
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (offset, ch) in results.char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' if quoted || depth > 0 => escaped = true,
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => depth = depth.checked_add(1).ok_or(ArcError::InvalidResults)?,
            ')' if !quoted => depth = depth.checked_sub(1).ok_or(ArcError::InvalidResults)?,
            ';' if !quoted && depth == 0 => {
                check_method(results.get(start..offset).ok_or(ArcError::InvalidResults)?)?;
                start = offset.checked_add(1).ok_or(ArcError::InvalidResults)?;
            }
            _ => {}
        }
    }
    if quoted || depth != 0 {
        return Err(ArcError::InvalidResults);
    }
    check_method(results.get(start..).ok_or(ArcError::InvalidResults)?)
}

fn check_method(input: &str) -> Result<(), ArcError> {
    let (method, result) = input.split_once('=').ok_or(ArcError::InvalidResults)?;
    let method = method.trim();
    if method.eq_ignore_ascii_case("i") {
        return Err(ArcError::DuplicateTag);
    }
    let method = if let Some((name, version)) = method.split_once('/') {
        if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ArcError::InvalidResults);
        }
        name
    } else {
        method
    };
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !has_result_keyword(result)
    {
        return Err(ArcError::InvalidResults);
    }
    Ok(())
}

// RFC 8601 allows comments before the result. Neither a comment nor a
// property assignment can stand in for the method's result keyword.
fn has_result_keyword(result: &str) -> bool {
    let mut depth = 0usize;
    let mut chars = result.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            '\\' if depth > 0 => {
                chars.next();
            }
            ' ' => {}
            _ if depth > 0 => {}
            _ => {
                return ch.is_ascii_alphanumeric()
                    && chars
                        .take_while(|&c| !matches!(c, ' ' | '('))
                        .all(|c| c.is_ascii_alphanumeric() || c == '-');
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use ArcError::*;

    const FIRST: [(&str, &str); 3] = [
        (
            "ARC-Seal",
            "i=1; a=rsa-sha256; d=mx.test; s=k; cv=none; b=YQ==",
        ),
        (
            "ARC-Message-Signature",
            "i=1; a=rsa-sha256; d=sender.test; s=m; h=From:Date; bh=Yg==; b=Yw==",
        ),
        ("ARC-Authentication-Results", "i=1; mx.test; none"),
    ];

    fn chain(count: usize) -> Vec<(&'static str, String)> {
        let mut fields = Vec::new();
        for i in 1..=count {
            for (name, template) in FIRST {
                let mut value = template.replace("i=1", &format!("i={i}"));
                if i > 1 {
                    value = value.replace("cv=none", "cv=pass");
                }
                fields.push((name, value));
            }
        }
        fields
    }

    fn validate(fields: &[(&str, String)]) -> Result<Option<ArcChain>, ArcError> {
        let borrowed: Vec<_> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        validate_arc_chain(&borrowed)
    }

    #[test]
    fn absence_and_set_count_boundaries() {
        assert!(validate_arc_chain(&[]).unwrap().is_none());
        for count in 1..=50 {
            assert_eq!(validate(&chain(count)).unwrap().unwrap().instances(), count);
        }
        assert_eq!(validate(&chain(51)).unwrap_err(), TooManySets);
    }

    #[test]
    fn exact_evidence_preserves_signature_case_and_padding_but_relaxes_spaces() {
        let expected = concat!(
            "setjoin/arc-chain/v1\0",
            "arc-authentication-results:i=1; mx.test; none\r\n",
            "arc-message-signature:i=1; a=rsa-sha256; d=sender.test; s=m; h=From:Date; bh=Yg==; b=Yw==\r\n",
            "arc-seal:i=1; a=rsa-sha256; d=mx.test; s=k; cv=none; b=YQ==\r\n",
        );
        let mut fields = FIRST;
        fields[2] = ("arc-AUTHENTICATION-results", "  i=1;   mx.test; none  ");
        fields.reverse();
        for headers in [FIRST, fields] {
            let parsed = validate_arc_chain(&headers).unwrap().unwrap();
            assert_eq!(parsed.canonical_headers(), expected.as_bytes());
            assert!(!format!("{parsed:?}").contains("mx.test"));
        }
        let two = validate(&chain(2)).unwrap().unwrap();
        assert!(two
            .canonical_headers()
            .starts_with(format!("{expected}arc-authentication-results:i=2;").as_bytes()));
    }

    #[test]
    fn exactly_one_field_of_each_kind_per_instance() {
        for index in 0..3 {
            let mut fields = FIRST.to_vec();
            fields.remove(index);
            assert_eq!(validate_arc_chain(&fields).unwrap_err(), MissingHeader);
            fields.push(fields[0]);
            assert_eq!(validate_arc_chain(&fields).unwrap_err(), DuplicateHeader);

            let mut mixed = chain(2);
            mixed.swap(index, index + 3);
            assert_eq!(validate(&mixed).unwrap_err(), UnexpectedInstance);
        }
        assert_eq!(
            validate_arc_chain(&[("Subject", "i=1")]).unwrap_err(),
            InvalidHeader
        );
    }

    #[test]
    fn never_sort_or_skip_instances() {
        for sequence in [[2, 3, 4], [1, 3, 4], [1, 2, 2], [1, 3, 2], [3, 2, 1]] {
            let mut fields = chain(3);
            for (set, i) in fields.chunks_mut(3).zip(sequence) {
                for (_, value) in set {
                    value.replace_range(..3, &format!("i={i}"));
                }
            }
            assert_eq!(validate(&fields).unwrap_err(), UnexpectedInstance);
        }
    }

    #[test]
    fn instance_is_an_unordered_tag_only_in_signatures_and_seals() {
        for index in [0, 1] {
            let mut fields = chain(1);
            let rest = fields[index].1.strip_prefix("i=1; ").unwrap().to_owned();
            fields[index].1 = rest.clone();
            assert_eq!(validate(&fields).unwrap_err(), InvalidInstance);
            for value in [rest.replacen("; ", "; i = 1; ", 1), format!("{rest}; i=1")] {
                fields[index].1 = value.clone();
                let parsed = validate(&fields).unwrap().unwrap();
                assert!(std::str::from_utf8(parsed.canonical_headers())
                    .unwrap()
                    .contains(&value));
                fields[index].1.push_str("; i=1");
                assert_eq!(validate(&fields).unwrap_err(), DuplicateTag);
            }
            fields[index].1 = format!("{rest}; i=2");
            assert_eq!(validate(&fields).unwrap_err(), UnexpectedInstance);
        }
        let mut fields = FIRST;
        fields[2].1 = "mx.test; i=1; none";
        assert_eq!(validate_arc_chain(&fields).unwrap_err(), InvalidInstance);
    }

    #[test]
    fn strict_instance_syntax_on_all_fields() {
        for bad in [
            "",
            "I=1",
            "i=",
            "i=0",
            "i=01",
            "i=+1",
            "i=-1",
            "i=51",
            "i=1 0",
            "i=99999999999999999999",
        ] {
            for index in 0..3 {
                let mut fields = chain(1);
                fields[index].1 = fields[index].1.replace("i=1", bad);
                assert_eq!(validate(&fields).unwrap_err(), InvalidInstance);
            }
        }
    }

    #[test]
    fn cv_depends_on_position_and_failure_cannot_heal() {
        for (index, before, after) in [
            (0, "none", "pass"),
            (0, "none", "unknown"),
            (3, "pass", "none"),
            (3, "pass", "pass more"),
        ] {
            let mut fields = chain(2);
            fields[index].1 = fields[index].1.replace(before, after);
            assert_eq!(validate(&fields).unwrap_err(), InvalidCv);
        }
        let mut fields = chain(4);
        for (i, index) in [(4, 9), (2, 3), (1, 0)] {
            fields[index].1 = fields[index]
                .1
                .replace("cv=pass", "cv=FaIl")
                .replace("cv=none", "cv=fail");
            let expected = ChainFailed { instance: i };
            assert_eq!(validate(&fields[..i * 3]).unwrap_err(), expected);
            assert_eq!(validate(&fields).unwrap_err(), expected);
        }
        let mut fields = chain(3);
        fields[3].1 = fields[3].1.replace("cv=pass", "cv=fail");
        assert_eq!(validate(&fields).unwrap_err(), ChainFailed { instance: 2 });
    }

    #[test]
    fn missing_empty_or_repeated_tags_are_errors() {
        for (index, (_, original)) in FIRST.iter().take(2).enumerate() {
            for pair in original.split("; ").skip(1) {
                let (name, _) = pair.split_once('=').unwrap();
                for invalid in [
                    original.replace(&format!("; {pair}"), ""),
                    original.replace(pair, &format!("{name}=  ")),
                    format!("{original}; {pair}"),
                ] {
                    let mut fields = FIRST;
                    fields[index].1 = &invalid;
                    assert!(validate_arc_chain(&fields).is_err(), "{invalid}");
                }
            }
            for extra in ["i=1", "I=1", "CV=pass", "broken", ";", "a=b;"] {
                let mut fields = FIRST;
                let value = format!("{original}; {extra}");
                fields[index].1 = &value;
                assert!(validate_arc_chain(&fields).is_err(), "{extra}");
            }
        }
    }

    #[test]
    fn base64_quartets_ignore_spaces_without_rewriting_evidence() {
        for (index, original) in [(0, "YQ=="), (1, "Yg=="), (1, "Yw==")] {
            let mut fields = chain(1);
            fields[index].1 = fields[index].1.replace(original, "Y Q= =");
            let parsed = validate(&fields).unwrap().unwrap();
            assert!(std::str::from_utf8(parsed.canonical_headers())
                .unwrap()
                .contains("Y Q= ="));
            for bad in ["Y", "YQ=", "Y=Q=", "Y= = =", "YQ== YQ=="] {
                fields[index].1 = FIRST[index].1.replace(original, bad);
                assert_eq!(validate(&fields).unwrap_err(), InvalidTag);
            }
        }
    }

    #[test]
    fn seal_and_signature_have_distinct_tag_rules() {
        let mut valid = chain(2);
        valid[0].1.push_str("; t=12345;");
        valid[1].1.push_str("; v=1; c=relaxed/relaxed;");
        valid[3].1 = valid[3].1.replace("i=2", "i = 2 ").replace("pass", "PASS");
        assert!(validate(&valid).is_ok());
        for (index, old, new) in [
            (0, "s=k", "s=k; h=from"),
            (0, "s=k", "s=k; bh=YQ=="),
            (0, "s=k", "s=k; t=+12"),
            (0, "d=mx.test", "d=mx..test"),
            (0, "b=YQ==", "b===="),
            (1, "s=m", "s=m; cv=none"),
            (1, "s=m", "s=m; x=1; x=2"),
            (1, "From", "To"),
            (1, "Date", "ARC-Seal"),
            (1, "Date", "Authentication-Results"),
            (1, "Date", ""),
        ] {
            let mut fields = chain(1);
            fields[index].1 = fields[index].1.replace(old, new);
            assert!(validate(&fields).is_err(), "{new}");
        }
    }

    #[test]
    fn results_method_version_requires_one_decimal_component() {
        let mut fields = FIRST;
        fields[2].1 = "i=1; mx.test; dkim/1=pass; spf=fail";
        assert!(validate_arc_chain(&fields).is_ok());
        for method in ["/1", "dkim/", "dkim/one", "dkim/1/2"] {
            let value = format!("i=1; mx.test; spf=pass; {method}=fail");
            let mut fields = FIRST;
            fields[2].1 = &value;
            assert_eq!(validate_arc_chain(&fields).unwrap_err(), InvalidResults);
        }
    }

    #[test]
    fn result_keyword_is_required_after_comments_and_before_properties() {
        let mut fields = FIRST;
        fields[2].1 = r"i=1; mx.test; spf=(a (b\); c)) pass smtp.mailfrom=sender.test";
        assert!(validate_arc_chain(&fields).is_ok());
        for result in [
            "(pass)",
            "=pass",
            "smtp.mailfrom=sender.test",
            "(a) reason=missing",
        ] {
            let value = format!("i=1; mx.test; spf={result}; dkim=pass");
            let mut fields = FIRST;
            fields[2].1 = &value;
            assert_eq!(validate_arc_chain(&fields).unwrap_err(), InvalidResults);
        }
    }

    #[test]
    fn repeated_methods_and_embedded_semicolons_are_not_instance_tags() {
        let mut fields = FIRST;
        fields[2].1 = r#"i=1; mx.test; dkim=pass (key (ok); i=2); dkim=fail reason="a\"; i=2""#;
        assert!(validate_arc_chain(&fields).is_ok());
        for invalid in [
            "i=1;",
            "i=1; i=1; none",
            "i=1; mx.test;",
            "i=1; mx.test; dkim=pass; i = 2",
            "i=1; mx.test; dkim=pass; I=1",
            "i=1; mx.test; spf=fail (",
            "i=1; mx.test; spf=fail )",
            "i=1; mx.test; spf=fail reason=\"",
        ] {
            fields[2].1 = invalid;
            assert!(validate_arc_chain(&fields).is_err(), "{invalid}");
        }
    }

    #[test]
    fn reject_controls_before_trimming() {
        for bad in [
            "\r",
            "\n",
            "\t",
            "\0",
            "\x1f",
            "\x7f",
            "\u{85}",
            "\r\nARC-Seal: i=2",
        ] {
            for index in 0..3 {
                let mut fields = FIRST;
                let (name, value) = fields[index];
                let bad_name = format!("{name}{bad}");
                fields[index].0 = &bad_name;
                assert!(validate_arc_chain(&fields).is_err());
                let bad_value = format!("{value}{bad}");
                fields[index] = (name, &bad_value);
                assert_eq!(validate_arc_chain(&fields).unwrap_err(), InvalidHeader);
            }
        }
    }

    #[test]
    fn raw_size_and_tag_limits_apply_before_normalizing() {
        let mut fields = chain(1);
        for (_, value) in &mut fields {
            *value = format!("{value:<MAX_HEADER_VALUE_BYTES$}");
        }
        assert!(validate(&fields).is_ok());
        fields[0].1.push(' ');
        assert_eq!(validate(&fields).unwrap_err(), HeaderTooLong);

        let mut fields = chain(50);
        let used: usize = fields.iter().map(|(k, v)| k.len() + v.len() + 3).sum();
        let mut remaining = MAX_CHAIN_BYTES - used;
        for (_, value) in &mut fields {
            let padding = remaining.min(MAX_HEADER_VALUE_BYTES - value.len());
            value.push_str(&" ".repeat(padding));
            remaining -= padding;
        }
        assert_eq!(remaining, 0);
        assert!(validate(&fields).is_ok());
        fields.last_mut().unwrap().1.push(' ');
        assert_eq!(validate(&fields).unwrap_err(), ChainTooLong);

        let mut fields = chain(1);
        for i in 6..MAX_TAGS {
            fields[1].1.push_str(&format!("; ext{i}=v"));
        }
        assert!(validate(&fields).is_ok());
        fields[1].1.push_str("; overflow=v");
        assert_eq!(validate(&fields).unwrap_err(), TooManyTags);
    }
}
