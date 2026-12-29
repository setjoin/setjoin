//! RFC 8617 §5.2 admission for a complete ARC chain. Header claims alone
//! cannot establish a pass. The caller owns cryptographic verification on
//! the original message and the separate decision to trust a sealer.
#![forbid(unsafe_code)]

use crate::arc_chain_validator::{
    self, ArcChain, ArcError, MAX_CHAIN_BYTES, MAX_HEADER_VALUE_BYTES, MAX_SETS,
};
use crate::arc_signer_policy::{ChainEvidence, Verification};
use base64::{engine::general_purpose::STANDARD, Engine as _};

const RESULTS: &str = "ARC-Authentication-Results";
const SIGNATURE: &str = "ARC-Message-Signature";
const SEAL: &str = "ARC-Seal";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Structure(ArcError),
    InvalidSigner,
    InvalidEncoding,
    Capacity,
    MessageSignature,
    Seal,
}

/// Each request refers to the same original message. Return only a local
/// verification verdict, never a received cv= or Authentication-Results value.
/// Do not log these inputs.
pub enum Check<'a> {
    /// Verify the newest AMS, including its body hash.
    MessageSignature { instance: usize, value: &'a str },
    /// Verify this AS over precisely these sets, oldest first. Apply §5.1.1
    /// ordering within each triplet and empty only the current seal's b=.
    /// The chain validator's local evidence bytes are unsuitable for signing.
    Seal {
        instance: usize,
        value: &'a str,
        headers: &'a [(&'a str, &'a str)],
    },
}

/// Supply all unfolded ARC fields, retaining duplicates and grouping sets
/// oldest first. Fields within a set and tags within AS/AMS may be reordered.
/// Only an empty input means absence. A denial is terminal, even if a later
/// seal declares pass. Never retry with a shorter chain.
pub fn validate_arc_chain(
    headers: &[(&str, &str)],
    mut verify: impl FnMut(Check<'_>) -> Verification,
) -> Result<ChainEvidence, Denial> {
    let structure = preflight(headers)?;
    let count = structure.as_ref().map_or(0, ArcChain::instances);
    let verification = if count == 0 {
        Verification::Absent
    } else {
        let mut prefix = headers;
        for instance in (1..=count).rev() {
            let (prior, set) = prefix
                .split_last_chunk::<3>()
                .ok_or(Denial::Structure(ArcError::MissingHeader))?;
            let field = |name: &str| {
                set.iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|&(_, value)| value)
                    .ok_or(Denial::Structure(ArcError::MissingHeader))
            };
            if instance == count
                && verify(Check::MessageSignature {
                    instance,
                    value: field(SIGNATURE)?,
                }) != Verification::Pass
            {
                return Err(Denial::MessageSignature);
            }
            if verify(Check::Seal {
                instance,
                value: field(SEAL)?,
                headers: prefix,
            }) != Verification::Pass
            {
                return Err(Denial::Seal);
            }
            prefix = prior;
        }
        Verification::Pass
    };

    // The structural check proved exactly one of each field per raw triplet.
    Ok(ChainEvidence {
        structure: Ok(structure),
        verification,
        seals: count,
        message_signatures: count,
        authentication_results: count,
    })
}

fn preflight(headers: &[(&str, &str)]) -> Result<Option<ArcChain>, Denial> {
    if headers.len() > MAX_SETS * 3 {
        return Err(Denial::Structure(ArcError::TooManySets));
    }
    let mut total = 0usize;
    for &(name, value) in headers {
        if name.len() > RESULTS.len() || value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(Denial::Structure(ArcError::HeaderTooLong));
        }
        total = total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .and_then(|n| n.checked_add(3))
            .filter(|&n| n <= MAX_CHAIN_BYTES)
            .ok_or(Denial::Structure(ArcError::ChainTooLong))?;
    }

    // The shared parser accepts SP only. Map HTAB to SP for its relaxed
    // evidence without trimming controls or changing any verifier inputs.
    let mut values = [const { String::new() }; MAX_SETS * 3];
    let mut fields = Vec::new();
    fields
        .try_reserve_exact(headers.len())
        .map_err(|_| Denial::Capacity)?;
    for (&(name, value), text) in headers.iter().zip(&mut values) {
        let value = if value.contains('\t') {
            text.try_reserve_exact(value.len())
                .map_err(|_| Denial::Capacity)?;
            text.extend(value.chars().map(|c| if c == '\t' { ' ' } else { c }));
            text.as_str()
        } else {
            value
        };
        fields.push((name, value));
    }

    // This enforces canonical i=1..=n on all three fields, unique tags,
    // none at i=1 and pass thereafter. The first fail short-circuits the
    // whole chain, so neither none nor pass can reset it.
    let chain = arc_chain_validator::validate_arc_chain(&fields).map_err(Denial::Structure)?;
    for &(name, value) in &fields {
        if !name.eq_ignore_ascii_case(RESULTS) {
            check_signer(value)?;
        }
    }
    Ok(chain)
}

// The parser has established unique, lowercase names, LDH labels and
// mandatory AS/AMS tags. Check both signers independently before any DNS.
fn check_signer(value: &str) -> Result<(), Denial> {
    let mut domain = None;
    let mut selector = None;
    let mut algorithm = None;
    let mut signature_len = None;
    for (name, data) in value.split(';').filter_map(|pair| pair.split_once('=')) {
        let data = data.trim();
        match name.trim() {
            "a" => algorithm = Some(data),
            "d" => domain = Some(data),
            "s" => selector = Some(data),
            "b" => signature_len = Some(decoded_len(data)?),
            "bh" if decoded_len(data)? != 32 => return Err(Denial::InvalidEncoding),
            _ => {}
        }
    }
    // Apply the same pre-lookup bounds as the DKIM guard. Only the key
    // verifier can establish the actual RSA modulus and signature match.
    match (algorithm, signature_len) {
        (Some("rsa-sha256"), Some(128..=1024)) | (Some("ed25519-sha256"), Some(64)) => {}
        _ => return Err(Denial::InvalidEncoding),
    }
    let domain = domain.ok_or(Denial::InvalidSigner)?;
    let selector = selector.ok_or(Denial::InvalidSigner)?;
    if selector
        .len()
        .checked_add("._domainkey.".len())
        .and_then(|n| n.checked_add(domain.len()))
        .is_none_or(|n| n > 253)
        || !matches!(url::Host::parse(domain), Ok(url::Host::Domain(host))
            if host.eq_ignore_ascii_case(domain))
    {
        return Err(Denial::InvalidSigner);
    }
    Ok(())
}

// Reject misplaced padding and noncanonical trailing bits.
fn decoded_len(value: &str) -> Result<usize, Denial> {
    let mut encoded = [0; 1368]; // RSA up to 8192 bits
    let mut len = 0usize;
    for byte in value.bytes().filter(|&b| b != b' ') {
        *encoded.get_mut(len).ok_or(Denial::InvalidEncoding)? = byte;
        len = len.checked_add(1).ok_or(Denial::InvalidEncoding)?;
    }
    let data = encoded.get(..len).ok_or(Denial::InvalidEncoding)?;
    STANDARD
        .decode_slice(data, &mut [0; 1024])
        .map_err(|_| Denial::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Fields = Vec<(&'static str, String)>;

    fn chain(count: usize) -> Fields {
        let mut fields = Vec::new();
        let seal = STANDARD.encode([1; 256]);
        let hash = STANDARD.encode([2; 32]);
        let mut ams = STANDARD.encode([3; 64]);
        ams.insert(4, '\t');
        for i in 1..=count {
            let cv = if i == 1 { "none" } else { "pass" };
            fields.extend([
                (
                    "arc-SEAL",
                    format!("b={seal};\td=MX.test; cv={cv}; s=k; i = {i}; a=rsa-sha256;"),
                ),
                (RESULTS, format!("i={i};\tmx.test; dkim=pass; dkim=fail")),
                (
                    SIGNATURE,
                    format!(
                        "s=m; d=sender.test; a=ed25519-sha256; h=From:Date; bh={hash}; b={ams}; i={i}"
                    ),
                ),
            ]);
        }
        fields
    }

    fn borrow(fields: &Fields) -> Vec<(&str, &str)> {
        fields.iter().map(|(k, v)| (*k, v.as_str())).collect()
    }

    fn rejected(fields: &Fields) -> Denial {
        validate_arc_chain(&borrow(fields), |_| panic!("verification before admission"))
            .err()
            .expect("invalid ARC accepted")
    }

    #[test]
    fn absence_is_distinct_from_a_verified_chain() {
        let empty = validate_arc_chain(&[], |_| panic!("no signature")).unwrap();
        assert_eq!(empty.verification, Verification::Absent);
        assert!(empty.structure.unwrap().is_none());
        assert_eq!(
            (
                empty.seals,
                empty.message_signatures,
                empty.authentication_results
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn latest_ams_then_all_seals_newest_first_over_original_prefixes() {
        for count in [1, 3, 50] {
            let mut fields = chain(count);
            for set in fields.as_chunks_mut::<3>().0 {
                set.reverse();
            }
            let headers = borrow(&fields);
            let mut calls = Vec::new();
            let evidence = validate_arc_chain(&headers, |check| {
                match check {
                    Check::MessageSignature { instance, value } => {
                        assert_eq!(instance, count);
                        assert_eq!(value, fields[count * 3 - 3].1);
                        assert!(value.contains('\t'));
                        calls.push(0);
                    }
                    Check::Seal {
                        instance,
                        value,
                        headers: prefix,
                    } => {
                        assert_eq!(prefix, &headers[..instance * 3]);
                        assert_eq!(value, fields[instance * 3 - 1].1);
                        assert!(value.contains(";\td="));
                        calls.push(instance);
                    }
                }
                Verification::Pass
            })
            .unwrap();
            assert_eq!(
                calls,
                std::iter::once(0)
                    .chain((1..=count).rev())
                    .collect::<Vec<_>>()
            );
            assert_eq!(evidence.verification, Verification::Pass);
            assert_eq!(evidence.structure.unwrap().unwrap().instances(), count);
            assert_eq!(
                [
                    evidence.seals,
                    evidence.message_signatures,
                    evidence.authentication_results
                ],
                [count; 3]
            );
        }
        assert_eq!(
            rejected(&chain(51)),
            Denial::Structure(ArcError::TooManySets)
        );
    }

    #[test]
    fn every_local_check_must_pass_even_when_all_claims_look_valid() {
        let fields = chain(3);
        for verdict in [
            Verification::Fail,
            Verification::Absent,
            Verification::Unverified,
        ] {
            for failure in 0..=3 {
                let mut calls = 0;
                let result = validate_arc_chain(&borrow(&fields), |_| {
                    calls += 1;
                    if calls == failure + 1 {
                        verdict
                    } else {
                        Verification::Pass
                    }
                });
                let denial = if failure == 0 {
                    Denial::MessageSignature
                } else {
                    Denial::Seal
                };
                assert_eq!(result.err(), Some(denial));
                assert_eq!(calls, failure + 1);
            }
        }
    }

    #[test]
    fn no_cv_transition_recovers_from_failure() {
        for next in ["none", "pass", "fail"] {
            let mut fields = chain(3);
            fields[3].1 = fields[3].1.replace("cv=pass", "cv=FaIl");
            fields[6].1 = fields[6].1.replace("cv=pass", &format!("cv={next}"));
            assert_eq!(
                rejected(&fields),
                Denial::Structure(ArcError::ChainFailed { instance: 2 })
            );
        }
        for (index, old, bad) in [
            (0, "none", "pass"),
            (0, "none", "fail"),
            (3, "pass", "none"),
            (3, "pass", "unknown"),
            (3, "pass", "fail"),
        ] {
            let mut fields = chain(2);
            fields[index].1 = fields[index].1.replace(old, bad);
            assert!(matches!(rejected(&fields), Denial::Structure(_)));
        }
    }

    #[test]
    fn instances_are_contiguous_and_triplets_cannot_borrow_from_neighbors() {
        for index in 0..3 {
            let mut fields = chain(2);
            fields.swap(index, index + 3);
            assert_eq!(
                rejected(&fields),
                Denial::Structure(ArcError::UnexpectedInstance)
            );
            let mut fields = chain(1);
            fields.remove(index);
            assert_eq!(
                rejected(&fields),
                Denial::Structure(ArcError::MissingHeader)
            );
            fields.push(fields[0].clone());
            assert_eq!(
                rejected(&fields),
                Denial::Structure(ArcError::DuplicateHeader)
            );
        }
        for digits in ["0", "01", "+2", "1", "3", "51", "18446744073709551616"] {
            let mut fields = chain(2);
            for (_, value) in &mut fields[3..] {
                *value = value
                    .replace("i = 2", &format!("i = {digits}"))
                    .replace("i=2", &format!("i={digits}"));
            }
            let error = match digits {
                "1" | "3" => ArcError::UnexpectedInstance,
                _ => ArcError::InvalidInstance,
            };
            assert_eq!(rejected(&fields), Denial::Structure(error));
        }
    }

    #[test]
    fn duplicate_tags_and_malformed_seals_never_reach_verification() {
        for (index, extra) in [
            (0, " cv=pass"),
            (0, " i=1"),
            (0, " d=other.test"),
            (1, "; i=1"),
            (2, "; i = 2"),
            (2, "; b=YQ=="),
            (2, "; ext=x; ext=y"),
        ] {
            let mut fields = chain(1);
            fields[index].1.push_str(extra);
            assert_eq!(rejected(&fields), Denial::Structure(ArcError::DuplicateTag));
        }
        for extra in ["h=From;", "CV=pass;", "bh=YQ==;"] {
            let mut fields = chain(1);
            fields[0].1.push_str(extra);
            assert_eq!(rejected(&fields), Denial::Structure(ArcError::InvalidTag));
        }
        for bad in ["", "b=;", "b=YR==;", "b=A;"] {
            let mut fields = chain(1);
            fields[0].1 = fields[0]
                .1
                .replace(&format!("b={};", STANDARD.encode([1; 256])), bad);
            rejected(&fields);
        }
    }

    #[test]
    fn malformed_optional_ams_tags_stop_verification_even_on_older_sets() {
        let mut valid = chain(2);
        valid[2].1.push_str("; c=relaxed; l=0; x=10; t=9");
        valid[5].1.push_str("; c=simple / relaxed; x=123456789012");
        assert!(validate_arc_chain(&borrow(&valid), |_| Verification::Pass).is_ok());

        for extra in [
            "c=/simple",
            "c=relaxed/",
            "c=simple/relaxed/simple",
            "c=rel axed",
            "l=-1",
            "x=tomorrow",
            "x=1234567890123",
            "t=9; x=09",
            "x=9; t=10",
            &format!("l={}", "1".repeat(77)),
        ] {
            let mut fields = chain(2);
            fields[2].1.push_str(&format!("; {extra}"));
            assert_eq!(rejected(&fields), Denial::Structure(ArcError::InvalidTag));
        }
    }

    #[test]
    fn reject_impossible_signature_and_hash_lengths_even_on_older_sets() {
        for (index, key, len) in [(0, "b", 127), (0, "b", 1025), (2, "b", 65), (2, "bh", 31)] {
            let mut fields = chain(2);
            let field = &mut fields[index].1;
            let prefix = format!("{key}=");
            let original = field
                .split(';')
                .map(str::trim)
                .find(|tag| tag.starts_with(&prefix))
                .unwrap();
            *field = field.replace(
                original,
                &format!("{prefix}{}", STANDARD.encode(vec![4; len])),
            );
            assert_eq!(rejected(&fields), Denial::InvalidEncoding);
        }
    }

    #[test]
    fn both_signers_are_checked_before_verification_and_denials_are_static() {
        let mut valid = chain(1);
        for (_, value) in &mut valid {
            *value = value
                .replace('\t', " ")
                .replace("MX.test", "xn--bcher-kva.test");
        }
        assert!(validate_arc_chain(&borrow(&valid), |_| Verification::Pass).is_ok());
        for (index, domain) in [(0, "MX.test"), (2, "sender.test")] {
            for bad in [
                "0x7f.0x1",
                "127.0.0.1",
                "xn--a.test",
                "secret..test",
                "a%2etest",
            ] {
                let mut fields = chain(3);
                fields[index].1 = fields[index].1.replace(domain, bad);
                let denial = rejected(&fields);
                assert!(!format!("{denial:?}").contains(bad));
                if bad.starts_with("0x") || bad.starts_with("xn--") {
                    assert_eq!(denial, Denial::InvalidSigner);
                }
            }
        }
    }

    #[test]
    fn reject_injection_and_enforce_raw_budgets_before_tab_normalization() {
        for bad in ["\r", "\n", "\0", "\x7f", "\u{202e}", "\u{200b}", "\u{feff}"] {
            for index in 0..3 {
                let mut fields = chain(1);
                fields[index].1.push_str(bad);
                assert_eq!(
                    rejected(&fields),
                    Denial::Structure(ArcError::InvalidHeader)
                );
            }
        }
        let mut fields = chain(1);
        fields[0].1.push_str(&"\t".repeat(MAX_HEADER_VALUE_BYTES));
        assert_eq!(
            rejected(&fields),
            Denial::Structure(ArcError::HeaderTooLong)
        );
        let mut fields = chain(MAX_SETS);
        for (_, value) in &mut fields {
            value.push_str(&"\t".repeat(2048));
        }
        assert_eq!(rejected(&fields), Denial::Structure(ArcError::ChainTooLong));
    }
}
