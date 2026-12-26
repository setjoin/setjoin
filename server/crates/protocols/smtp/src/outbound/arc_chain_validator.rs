//! Structural ARC checks for already unfolded header fields (RFC 8617 §5.2,
//! steps 1–3). A structural pass alone cannot authenticate a sealer or justify
//! a DMARC override. Signature and body verification remain with mail-auth.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

const MAX_INSTANCE: u8 = 50;
const SEAL: &str = "ARC-Seal";
const SIGNATURE: &str = "ARC-Message-Signature";
const RESULTS: &str = "ARC-Authentication-Results";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArcCv {
    None,
    Pass,
    Fail,
}

/// A complete set. The seal's declared status describes the preceding chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArcSet<'a> {
    pub instance: u8,
    pub cv: ArcCv,
    pub sealer: &'a str,
    /// Complete AMS field value, including the instance.
    pub message_signature: &'a str,
    /// Authentication-Results payload after the instance.
    pub authentication_results: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArcError {
    InvalidHeader,
    InvalidInstance,
    InvalidTags,
    InvalidCv,
    InvalidResults,
    DuplicateHeader,
    MissingHeader,
    InstanceGap,
}

#[derive(Default)]
struct PendingSet<'a> {
    seal: Option<(ArcCv, &'a str)>,
    signature: Option<&'a str>,
    results: Option<&'a str>,
}

/// Supply separate name/value pairs, preserving repeated fields. Physical
/// header order can vary. Returned sets are in ascending instance order.
pub fn parse_arc_chain<'a>(headers: &[(&str, &'a str)]) -> Result<Vec<ArcSet<'a>>, ArcError> {
    let mut sets = BTreeMap::<u8, PendingSet<'a>>::new();
    for &(name, value) in headers {
        let seal = name.eq_ignore_ascii_case(SEAL);
        let signature = name.eq_ignore_ascii_case(SIGNATURE);
        let is_arc = seal || signature || name.eq_ignore_ascii_case(RESULTS);
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value
                .chars()
                .any(|c| c.is_control() && (is_arc || c != '\t'))
        {
            return Err(ArcError::InvalidHeader);
        }
        if !is_arc {
            continue;
        }
        let (prefix, payload) = value.split_once(';').ok_or(ArcError::InvalidInstance)?;
        let instance = parse_instance(prefix)?;
        let set = sets.entry(instance).or_default();
        let duplicate = if seal {
            set.seal.replace(parse_seal(instance, payload)?).is_some()
        } else if signature {
            check_signature(payload)?;
            set.signature.replace(value).is_some()
        } else {
            check_results(payload)?;
            set.results.replace(payload.trim_matches(' ')).is_some()
        };
        if duplicate {
            return Err(ArcError::DuplicateHeader);
        }
    }

    let mut chain = Vec::with_capacity(sets.len());
    for (expected, (instance, set)) in (1..=MAX_INSTANCE).zip(sets) {
        if instance != expected {
            return Err(ArcError::InstanceGap);
        }
        let (cv, sealer) = set.seal.ok_or(ArcError::MissingHeader)?;
        chain.push(ArcSet {
            instance,
            cv,
            sealer,
            message_signature: set.signature.ok_or(ArcError::MissingHeader)?,
            authentication_results: set.results.ok_or(ArcError::MissingHeader)?,
        });
    }
    Ok(chain)
}

fn parse_instance(prefix: &str) -> Result<u8, ArcError> {
    let (key, value) = prefix.split_once('=').ok_or(ArcError::InvalidInstance)?;
    let digits = value.trim_matches(' ');
    if key.trim_matches(' ') != "i"
        || digits.len() > 2
        || digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ArcError::InvalidInstance);
    }
    digits
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=MAX_INSTANCE).contains(n))
        .ok_or(ArcError::InvalidInstance)
}

// DKIM tag names are case sensitive. Split only the first '=' so padded
// signature and body-hash values survive intact.
fn signature_tags(payload: &str) -> Result<BTreeMap<&str, &str>, ArcError> {
    let mut tags = BTreeMap::new();
    let payload = payload.trim_end_matches(' ');
    for tag in payload.strip_suffix(';').unwrap_or(payload).split(';') {
        let (key, value) = tag.split_once('=').ok_or(ArcError::InvalidTags)?;
        let key = key.trim_matches(' ');
        let value = value.trim_matches(' ');
        if !key.starts_with(|c: char| c.is_ascii_alphabetic())
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || key == "i"
            || value.is_empty()
            || tags.insert(key, value).is_some()
        {
            return Err(ArcError::InvalidTags);
        }
    }
    if !["a", "b", "s"].iter().all(|key| tags.contains_key(key))
        || !tags.get("d").is_some_and(|d| valid_domain(d))
    {
        return Err(ArcError::InvalidTags);
    }
    Ok(tags)
}

fn parse_seal(instance: u8, payload: &str) -> Result<(ArcCv, &str), ArcError> {
    let tags = signature_tags(payload)?;
    if tags
        .keys()
        .any(|k| !matches!(*k, "a" | "b" | "cv" | "d" | "s" | "t"))
    {
        return Err(ArcError::InvalidTags);
    }
    let cv = tags.get("cv").ok_or(ArcError::InvalidCv)?;
    let status = if instance == 1 && cv.eq_ignore_ascii_case("none") {
        ArcCv::None
    } else if instance > 1 && cv.eq_ignore_ascii_case("pass") {
        ArcCv::Pass
    } else if instance > 1 && cv.eq_ignore_ascii_case("fail") {
        ArcCv::Fail
    } else {
        return Err(ArcError::InvalidCv);
    };
    Ok((status, tags.get("d").copied().ok_or(ArcError::InvalidTags)?))
}

fn check_signature(payload: &str) -> Result<(), ArcError> {
    let tags = signature_tags(payload)?;
    let signed = tags.get("h").ok_or(ArcError::InvalidTags)?;
    let mut from = false;
    for name in signed.split(':').map(|s| s.trim_matches(' ')) {
        if name.is_empty()
            || [SEAL, SIGNATURE, RESULTS, "Authentication-Results"]
                .iter()
                .any(|field| name.eq_ignore_ascii_case(field))
        {
            return Err(ArcError::InvalidTags);
        }
        from |= name.eq_ignore_ascii_case("From");
    }
    if !from || !tags.contains_key("bh") || tags.contains_key("cv") {
        return Err(ArcError::InvalidTags);
    }
    Ok(())
}

// AAR carries an Authentication-Results payload, not a DKIM tag list.
// Method results (including repeated DKIM results) are untrusted evidence.
fn check_results(payload: &str) -> Result<(), ArcError> {
    let (service, results) = payload.split_once(';').ok_or(ArcError::InvalidResults)?;
    if service.trim().is_empty() || service.contains('=') {
        return Err(ArcError::InvalidResults);
    }
    if results.trim().eq_ignore_ascii_case("none") {
        return Ok(());
    }
    // Quoted values and nested comments may contain literal semicolons.
    let mut comments = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, ch) in results.char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' if quoted || comments > 0 => escaped = true,
            '"' if comments == 0 => quoted = !quoted,
            '(' if !quoted => comments = comments.checked_add(1).ok_or(ArcError::InvalidResults)?,
            ')' if !quoted => comments = comments.checked_sub(1).ok_or(ArcError::InvalidResults)?,
            ';' if !quoted && comments == 0 => {
                check_method(results.get(start..index).ok_or(ArcError::InvalidResults)?)?;
                start = index.checked_add(1).ok_or(ArcError::InvalidResults)?;
            }
            _ => {}
        }
    }
    if quoted || comments != 0 {
        return Err(ArcError::InvalidResults);
    }
    check_method(results.get(start..).ok_or(ArcError::InvalidResults)?)
}

fn check_method(result: &str) -> Result<(), ArcError> {
    let (method, outcome) = result.split_once('=').ok_or(ArcError::InvalidResults)?;
    if method.trim().eq_ignore_ascii_case("i") {
        return Err(ArcError::InvalidInstance);
    }
    if method.trim().is_empty() || outcome.trim().is_empty() {
        return Err(ArcError::InvalidResults);
    }
    Ok(())
}

fn valid_domain(domain: &str) -> bool {
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };
    domain.len() <= 253
        && !last.bytes().all(|b| b.is_ascii_digit())
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Bare ASCII DNS names with at least two labels. Compare complete labels at any depth.
#[must_use]
pub fn is_trusted_sealer(domain: &str, trusted_sealers: &[&str]) -> bool {
    valid_domain(domain)
        && trusted_sealers.iter().all(|allowed| valid_domain(allowed))
        && std::iter::successors(Some(domain), |name| {
            name.split_once('.').map(|(_, rest)| rest)
        })
        .any(|suffix| {
            trusted_sealers
                .iter()
                .any(|d| suffix.eq_ignore_ascii_case(d))
        })
}

/// Only the newest seal's d= can establish local trust. An earlier failure
/// is permanent. An empty or malformed allowlist trusts nobody.
#[must_use]
pub fn evaluate_arc_chain(headers: &[(&str, &str)], trusted_sealers: &[&str]) -> ArcCv {
    let Ok(chain) = parse_arc_chain(headers) else {
        return ArcCv::Fail;
    };
    let Some(last) = chain.last() else {
        return ArcCv::None;
    };
    if chain.iter().any(|set| set.cv == ArcCv::Fail)
        || !is_trusted_sealer(last.sealer, trusted_sealers)
    {
        return ArcCv::Fail;
    }
    ArcCv::Pass
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUSTED: &[&str] = &["example.org"];
    const FIRST: [(&str, &str); 3] = [
        (
            "arc-seal",
            " i = 1 ; a=rsa-sha256; d=Example.ORG; s=k; cv=none; b=YQ==; ",
        ),
        (
            SIGNATURE,
            "i=1; a=rsa-sha256; d=signer.test; s=k; h=From:Date; bh=Yg==; b=YQ==",
        ),
        (
            RESULTS,
            "i=1; mx.test; dkim=pass header.i=@example.org; dkim=fail",
        ),
    ];
    const SECOND: [(&str, &str); 3] = [
        (
            SEAL,
            "i=2; cv=pass; d=mx.relay.test; a=rsa-sha256; s=k; b=YQ==",
        ),
        (
            "arc-message-signature",
            "i=2; a=rsa-sha256; d=example.org; s=k; h=from; bh=Yg==; b=YQ==",
        ),
        ("ARC-AUTHENTICATION-RESULTS", "i=2; example.org; none"),
    ];

    #[test]
    fn absent_chain_and_single_set_have_distinct_verdicts() {
        assert_eq!(evaluate_arc_chain(&[], &[]), ArcCv::None);
        assert_eq!(
            evaluate_arc_chain(&[("Subject", "ARC-Seal: i=2")], TRUSTED),
            ArcCv::None
        );
        assert_eq!(evaluate_arc_chain(&FIRST, TRUSTED), ArcCv::Pass);
        assert_eq!(evaluate_arc_chain(&FIRST, &[]), ArcCv::Fail);
        assert_eq!(
            evaluate_arc_chain(&FIRST, &["signer.test", "mx.test"]),
            ArcCv::Fail
        );
    }

    #[test]
    fn newest_seal_controls_trust_regardless_of_wire_order() {
        let mut headers = [SECOND, FIRST].concat();
        for _ in 0..2 {
            let chain = parse_arc_chain(&headers).unwrap();
            assert_eq!(chain.len(), 2);
            assert_eq!((chain[0].instance, chain[0].cv), (1, ArcCv::None));
            assert_eq!((chain[1].instance, chain[1].cv), (2, ArcCv::Pass));
            assert_eq!(chain[1].sealer, "mx.relay.test");
            assert_eq!(chain[1].authentication_results, "example.org; none");
            assert_eq!(evaluate_arc_chain(&headers, TRUSTED), ArcCv::Fail);
            assert_eq!(evaluate_arc_chain(&headers, &["relay.test"]), ArcCv::Pass);
            headers.reverse();
        }
    }

    #[test]
    fn exactly_one_of_each_field_per_instance() {
        for (index, field) in FIRST.iter().enumerate() {
            let mut headers = FIRST.to_vec();
            headers.push(*field);
            assert_eq!(parse_arc_chain(&headers), Err(ArcError::DuplicateHeader));
            headers.pop();
            headers.remove(index);
            assert_eq!(parse_arc_chain(&headers), Err(ArcError::MissingHeader));
            headers.push(SECOND[index]);
            assert_eq!(evaluate_arc_chain(&headers, TRUSTED), ArcCv::Fail);
        }
        assert_eq!(parse_arc_chain(&SECOND), Err(ArcError::InstanceGap));
    }

    #[test]
    fn reject_noncanonical_or_out_of_range_instances_in_each_field() {
        for bad in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1x",
            "1 0",
            "51",
            "256",
            "99999999999999999999",
        ] {
            for (index, (_, original)) in FIRST.iter().enumerate() {
                let value = original.replacen('1', bad, 1);
                let mut headers = FIRST;
                headers[index].1 = &value;
                assert_eq!(
                    parse_arc_chain(&headers),
                    Err(ArcError::InvalidInstance),
                    "{bad:?}"
                );
            }
        }
    }

    #[test]
    fn fifty_sets_are_valid_but_a_gap_or_any_failed_seal_is_terminal() {
        let mut owned = Vec::new();
        for instance in 1..=50 {
            for (name, value) in SECOND {
                let value = value.replacen("i=2;", &format!("i={instance};"), 1);
                owned.push((
                    name,
                    if instance == 1 {
                        value.replace("cv=pass", "cv=none")
                    } else {
                        value
                    },
                ));
            }
        }
        let mut headers: Vec<_> = owned
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let trusted = &["relay.test"];
        assert_eq!(evaluate_arc_chain(&headers, trusted), ArcCv::Pass);
        headers[3].1 = "i=2; cv=fail; d=mx.relay.test; a=rsa-sha256; s=k; b=YQ==";
        assert_eq!(parse_arc_chain(&headers).unwrap()[1].cv, ArcCv::Fail);
        assert_eq!(evaluate_arc_chain(&headers[..6], trusted), ArcCv::Fail);
        assert_eq!(evaluate_arc_chain(&headers, trusted), ArcCv::Fail);
        headers.drain(3..6);
        assert_eq!(parse_arc_chain(&headers), Err(ArcError::InstanceGap));
    }

    #[test]
    fn invalid_cv_never_passes() {
        for (original, bad) in [
            ("none", "pass"),
            ("none", "fail"),
            ("none", ""),
            ("pass", "none"),
            ("pass", "unknown"),
        ] {
            let mut headers = [FIRST, SECOND].concat();
            let index = if original == "none" { 0 } else { 3 };
            let value = headers[index].1.replace(original, bad);
            headers[index].1 = &value;
            assert_eq!(evaluate_arc_chain(&headers, &["relay.test"]), ArcCv::Fail);
        }
    }

    #[test]
    fn results_keep_quoted_and_commented_semicolons_inside_the_method() {
        let mut headers = FIRST;
        headers[2].1 = r#"i=1; mx.test; dkim=pass (key (ok); i=2); spf=fail reason="a\";b""#;
        assert_eq!(evaluate_arc_chain(&headers, TRUSTED), ArcCv::Pass);
        for malformed in [
            "i=1; mx.test; spf=pass (open",
            "i=1; mx.test; spf=pass )",
            "i=1; mx.test; spf=fail reason=\"open",
        ] {
            headers[2].1 = malformed;
            assert_eq!(parse_arc_chain(&headers), Err(ArcError::InvalidResults));
        }
    }

    #[test]
    fn malformed_tags_and_results_fail_closed() {
        for (index, value) in [
            (0, "i=1; a=rsa-sha256; d=example.org; s=k; b=YQ=="),
            (0, "i=1; a=rsa-sha256; cv=none; s=k; b=YQ=="),
            (0, "i=1; a=rsa-sha256; cv=none; d=example.org; s=k; b="),
            (1, "i=1; a=rsa-sha256; d=example.org; s=k; b=YQ=="),
            (
                1,
                "i=1; a=rsa-sha256; d=example.org; s=k; h=from:arc-seal; bh=Yg==; b=YQ==",
            ),
            (2, "i=1;"),
            (2, "i=1; i=1; none"),
            (2, "i=1; mx.test; spf=pass; i=2"),
            (2, "i=1; mx.test;"),
        ] {
            let mut headers = FIRST;
            headers[index].1 = value;
            assert_eq!(
                evaluate_arc_chain(&headers, TRUSTED),
                ArcCv::Fail,
                "{value}"
            );
        }
        for extra in [
            "i=1",
            "cv=none",
            "d=example.org",
            "b=Yg==",
            "h=from",
            "broken",
        ] {
            let mut headers = FIRST;
            let value = format!("{}{extra}", FIRST[0].1);
            headers[0].1 = &value;
            assert_eq!(
                evaluate_arc_chain(&headers, TRUSTED),
                ArcCv::Fail,
                "{extra}"
            );
        }
    }

    #[test]
    fn trust_matches_dns_labels_only() {
        assert!(is_trusted_sealer("EXAMPLE.ORG", TRUSTED));
        assert!(is_trusted_sealer(
            "a.b.example.org",
            &["other.test", "Example.Org"]
        ));
        for invalid in [
            "badexample.org",
            "example.org.evil",
            ".example.org",
            "a..example.org",
            "a-.example.org",
            "-a.example.org",
            "a@example.org",
            "*.example.org",
            "example.org.",
            "example.org\r\n",
            "例.example.org",
            "",
        ] {
            assert!(!is_trusted_sealer(invalid, TRUSTED), "{invalid:?}");
        }
        assert!(!is_trusted_sealer(
            &format!("{}.example.org", "a".repeat(64)),
            TRUSTED
        ));
        assert!(!is_trusted_sealer("example.org", &["example.org", "bad\n"]));
    }

    #[test]
    fn single_labels_cannot_sign_or_grant_suffix_trust() {
        assert!(!is_trusted_sealer("example.org", &["org"]));
        assert!(!is_trusted_sealer("example.org", &["example.org", "org"]));
        let [seal, signature, _] = FIRST;
        for ((name, value), domain) in [(seal, "Example.ORG"), (signature, "signer.test")] {
            let invalid = value.replace(domain, "localhost");
            assert_eq!(
                parse_arc_chain(&[(name, &invalid)]),
                Err(ArcError::InvalidTags)
            );
        }
    }

    #[test]
    fn unrelated_values_allow_tabs_but_reject_other_controls() {
        let mut headers = FIRST.to_vec();
        headers.push(("Subject", "one\ttwo"));
        assert_eq!(evaluate_arc_chain(&headers, TRUSTED), ArcCv::Pass);
        for bad in ["one\ntwo", "one\rtwo", "one\0two", "one\u{85}two"] {
            assert_eq!(
                parse_arc_chain(&[("Subject", bad)]),
                Err(ArcError::InvalidHeader)
            );
        }
    }

    #[test]
    fn controls_are_rejected_before_trimming_or_matching() {
        for control in ['\r', '\n', '\0', '\t', '\x7f', '\u{85}'] {
            for (index, (name, value)) in FIRST.iter().enumerate() {
                let mut headers = FIRST;
                let bad_name = format!("{name}{control}");
                headers[index].0 = &bad_name;
                assert_eq!(parse_arc_chain(&headers), Err(ArcError::InvalidHeader));
                let bad_value = format!("{value}{control}");
                headers[index] = (name, &bad_value);
                assert_eq!(parse_arc_chain(&headers), Err(ArcError::InvalidHeader));
            }
        }
    }
}
