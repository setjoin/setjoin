//! RFC 8617 §5.2 admission with local depth and time limits. A denial is
//! terminal for this message. Never retry with a shorter or edited chain.
//! Trust in the sealer remains a separate decision.
#![forbid(unsafe_code)]

use crate::arc_chain_seal_guard;
pub use crate::arc_chain_seal_guard::Check;
use crate::arc_chain_validator::{MAX_CHAIN_BYTES, MAX_HEADER_VALUE_BYTES, MAX_SETS};
pub use crate::arc_signer_policy::Verification;
use crate::dkim_body_hash_cap_guard::MAX_SKEW_SECS;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{digest::CtOutput, Sha256};

const SEAL: &str = "ARC-Seal";
const SIGNATURE: &str = "ARC-Message-Signature";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive, 1 through 50.
    pub max_depth: usize,
    /// Tolerance for a future t= only, in seconds (0 through 3600).
    pub clock_skew_secs: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_depth: MAX_SETS,
            clock_skew_secs: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Absent,
    Verified { instances: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidClock,
    DepthExceeded,
    InputTooLarge,
    ChainFailed,
    InvalidTime,
    FutureSignature,
    Expired,
    InvalidBodyHash,
    Validation(arc_chain_seal_guard::Denial),
}

/// Supply every unfolded ARC field, including duplicates, grouped oldest
/// instance first. Within a triplet any order is valid. Use trusted Unix
/// seconds for `now`. Check any AS/AMS t= and AMS x= before verification.
///
/// The local verifier must check the original message, including the body
/// hash for the latest AMS and each seal over its complete prefix. Keep
/// verifier inputs private. Only the outcome is suitable for diagnostics.
pub fn validate_arc_chain(
    policy: Policy,
    now: i64,
    headers: &[(&str, &str)],
    verify: impl FnMut(Check<'_>) -> Verification,
) -> Result<Outcome, Denial> {
    check_seals(headers)?;
    if !(1..=MAX_SETS).contains(&policy.max_depth)
        || !(0..=MAX_SKEW_SECS).contains(&policy.clock_skew_secs)
    {
        return Err(Denial::InvalidPolicy);
    }
    let latest = now
        .checked_add(policy.clock_skew_secs)
        .filter(|_| now >= 0 && jiff::Timestamp::from_second(now).is_ok())
        .ok_or(Denial::InvalidClock)?;
    let limit = policy
        .max_depth
        .checked_mul(3)
        .ok_or(Denial::InvalidPolicy)?;
    if headers.len() > limit {
        return Err(Denial::DepthExceeded);
    }
    if headers.is_empty() {
        return Ok(Outcome::Absent);
    }
    for &(name, value) in headers {
        if name.eq_ignore_ascii_case(SEAL) || name.eq_ignore_ascii_case(SIGNATURE) {
            check_signature_tags(value, now, latest)?;
        }
    }

    // The shared validator requires exactly one AS, AMS and AAR with
    // matching i= in each successive 1..=N triplet, cv=none then cv=pass,
    // and a local Pass for the newest AMS and every seal.
    let evidence =
        arc_chain_seal_guard::validate_arc_chain(headers, verify).map_err(Denial::Validation)?;
    Ok(Outcome::Verified {
        instances: evidence.seals,
    })
}

// Inspect individual tags without deduplication. The shared parser still
// enforces the full grammar, including duplicate and missing tags.
fn tags(value: &str) -> impl Iterator<Item = (&str, &str)> {
    value.split(';').filter_map(|tag| {
        let (key, data) = tag.split_once('=')?;
        Some((
            key.trim_matches([' ', '\t']),
            data.trim_matches([' ', '\t']),
        ))
    })
}

// Only hard input budgets precede the failure latch. Look at every bounded
// seal before considering a local limit, clock, or another hop's validity.
fn check_seals(headers: &[(&str, &str)]) -> Result<(), Denial> {
    if headers.len() > MAX_SETS * 3 {
        return Err(Denial::DepthExceeded);
    }
    let mut remaining = MAX_CHAIN_BYTES;
    for &(name, value) in headers {
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(Denial::InputTooLarge);
        }
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3))
            .ok_or(Denial::InputTooLarge)?;
        if name.eq_ignore_ascii_case(SEAL)
            && tags(value).any(|(key, data)| {
                key.eq_ignore_ascii_case("cv") && data.eq_ignore_ascii_case("fail")
            })
        {
            return Err(Denial::ChainFailed);
        }
    }
    Ok(())
}

fn timestamp(value: &str) -> Result<i64, Denial> {
    if !(1..=12).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::InvalidTime);
    }
    value.parse().map_err(|_| Denial::InvalidTime)
}

fn check_signature_tags(value: &str, now: i64, latest: i64) -> Result<(), Denial> {
    let mut signed = None;
    let mut expires = None;
    for (key, data) in tags(value) {
        match key {
            "t" => signed = Some(timestamp(data)?),
            "x" => expires = Some(timestamp(data)?),
            "bh" => check_body_hash(data)?,
            _ => {}
        }
    }
    if let Some(end) = expires {
        if signed.is_some_and(|start| start >= end) {
            return Err(Denial::InvalidTime);
        }
        if now >= end {
            return Err(Denial::Expired);
        }
    }
    if signed.is_some_and(|start| start > latest) {
        return Err(Denial::FutureSignature);
    }
    Ok(())
}

// Both admitted algorithms use SHA-256. Reject a zero placeholder even
// on an older AMS where the original body is no longer available.
fn check_body_hash(value: &str) -> Result<(), Denial> {
    let mut encoded = [0; 44];
    let mut bytes = value.bytes().filter(|b| !matches!(b, b' ' | b'\t'));
    for slot in &mut encoded {
        *slot = bytes.next().ok_or(Denial::InvalidBodyHash)?;
    }
    let mut hash = [0; 32];
    if bytes.next().is_some()
        || STANDARD.decode_slice(encoded, &mut hash) != Ok(hash.len())
        || CtOutput::<Sha256>::new(hash.into()) == CtOutput::new([0; 32].into())
    {
        return Err(Denial::InvalidBodyHash);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arc_chain_seal_guard::Denial as Validation;
    use crate::arc_chain_validator::ArcError;

    type Fields = Vec<(&'static str, String)>;
    const NOW: i64 = 100;

    fn chain(count: usize) -> Fields {
        let mut fields = Vec::new();
        let signer = format!(
            "a=ed25519-sha256; d=relay.test; s=private; b={}",
            STANDARD.encode([7; 64])
        );
        let mut hash = STANDARD.encode([9; 32]);
        hash.insert(10, '\t');
        for i in 1..=count {
            let cv = if i == 1 { "none" } else { "pass" };
            fields.extend([
                ("arc-SEAL", format!("{signer}; i={i};\tcv={cv}")),
                (SIGNATURE, format!("i={i}; h=From; bh={hash}; {signer}")),
                (
                    "ARC-Authentication-Results",
                    format!("i={i}; relay.test; dkim=pass"),
                ),
            ]);
        }
        fields
    }

    fn borrow(fields: &Fields) -> Vec<(&str, &str)> {
        fields.iter().map(|(k, v)| (*k, v.as_str())).collect()
    }

    fn rejected(fields: &Fields, policy: Policy, now: i64) -> Denial {
        validate_arc_chain(policy, now, &borrow(fields), |_| {
            panic!("premature verification")
        })
        .unwrap_err()
    }

    fn invalid(fields: &Fields) -> Denial {
        rejected(fields, Policy::default(), NOW)
    }

    #[test]
    fn only_an_empty_chain_is_absent_and_every_supported_depth_can_verify() {
        assert_eq!(
            validate_arc_chain(Policy::default(), 0, &[], |_| panic!("no ARC fields")),
            Ok(Outcome::Absent)
        );
        for instances in 1..=50 {
            let mut fields = chain(instances);
            for triplet in fields.as_chunks_mut::<3>().0 {
                triplet.reverse();
            }
            let policy = Policy {
                max_depth: instances,
                ..Policy::default()
            };
            let mut calls = 0;
            let result = validate_arc_chain(policy, NOW, &borrow(&fields), |check| {
                match check {
                    Check::MessageSignature { instance, value } => {
                        assert_eq!((calls, instance), (0, instances));
                        assert!(value.contains('\t'));
                    }
                    Check::Seal {
                        instance, headers, ..
                    } => {
                        assert_eq!(instance, instances + 1 - calls);
                        assert_eq!(headers.len(), instance * 3);
                    }
                }
                calls += 1;
                Verification::Pass
            });
            assert_eq!(calls, instances + 1);
            assert_eq!(result, Ok(Outcome::Verified { instances }));
        }
    }

    #[test]
    fn neither_the_policy_nor_the_chain_is_truncated() {
        let fields = chain(2);
        for max_depth in [0, 51, usize::MAX] {
            let policy = Policy {
                max_depth,
                ..Policy::default()
            };
            assert_eq!(rejected(&fields, policy, NOW), Denial::InvalidPolicy);
        }
        let policy = Policy {
            max_depth: 1,
            ..Policy::default()
        };
        assert_eq!(rejected(&fields, policy, NOW), Denial::DepthExceeded);
        assert_eq!(invalid(&chain(51)), Denial::DepthExceeded);
    }

    #[test]
    fn failure_at_any_hop_is_terminal_even_before_clock_and_policy_checks() {
        for hop in 0..50 {
            let mut fields = chain(50);
            let seal = &mut fields[hop * 3].1;
            *seal = seal.replace(if hop == 0 { "cv=none" } else { "cv=pass" }, "cv \t= FaIl");
            assert_eq!(invalid(&fields), Denial::ChainFailed);
            fields[1].1.push_str("; x=0");
            fields[0].1.push_str("; cv=pass");
            let policy = Policy {
                max_depth: 1,
                clock_skew_secs: 1,
            };
            for now in [-1, NOW, i64::MAX] {
                assert_eq!(rejected(&fields, policy, now), Denial::ChainFailed);
            }
            assert_eq!(
                rejected(
                    &fields,
                    Policy {
                        max_depth: 0,
                        ..policy
                    },
                    NOW
                ),
                Denial::ChainFailed
            );
        }
    }

    #[test]
    fn cv_belongs_only_to_seals_and_has_exact_transitions() {
        let mut fields = chain(2);
        fields[2].1.push_str(" reason=\"forwarded; cv=fail\"");
        assert_eq!(
            validate_arc_chain(Policy::default(), NOW, &borrow(&fields), |_| {
                Verification::Pass
            }),
            Ok(Outcome::Verified { instances: 2 })
        );
        for (index, old, new) in [
            (0, "cv=none", "cv=pass"),
            (3, "cv=pass", "cv=none"),
            (3, "cv=pass", "cv=unknown"),
            (3, "cv=pass", "cv=pass; cv=pass"),
            (3, "cv=pass", "t=5"),
        ] {
            let mut bad = fields.clone();
            bad[index].1 = bad[index].1.replace(old, new);
            assert!(matches!(
                invalid(&bad),
                Denial::Validation(Validation::Structure(_))
            ));
        }
    }

    #[test]
    fn no_zero_gap_duplicate_or_reordered_instances() {
        for digits in ["0", "02", "+2", "1", "3", "51", "18446744073709551616"] {
            let mut fields = chain(2);
            for (_, value) in fields.iter_mut().skip(3) {
                *value = value.replace("i=2", &format!("i={digits}"));
            }
            assert!(matches!(
                invalid(&fields),
                Denial::Validation(Validation::Structure(
                    ArcError::UnexpectedInstance | ArcError::InvalidInstance
                ))
            ));
        }
        for index in 0..3 {
            let mut fields = chain(2);
            fields.swap(index, index + 3);
            assert_eq!(
                invalid(&fields),
                Denial::Validation(Validation::Structure(ArcError::UnexpectedInstance))
            );
        }
    }

    #[test]
    fn triplets_require_each_field_and_each_instance_tag_exactly_once() {
        for index in 0..3 {
            let mut fields = chain(1);
            fields[index].1.push_str("; i = 1");
            assert_eq!(
                invalid(&fields),
                Denial::Validation(Validation::Structure(ArcError::DuplicateTag))
            );
            let mut fields = chain(1);
            fields.remove(index);
            assert_eq!(
                invalid(&fields),
                Denial::Validation(Validation::Structure(ArcError::MissingHeader))
            );
            fields.push(fields[0].clone());
            assert_eq!(
                invalid(&fields),
                Denial::Validation(Validation::Structure(ArcError::DuplicateHeader))
            );
        }
    }

    #[test]
    fn clock_and_skew_are_checked_before_any_verification() {
        let fields = chain(1);
        for clock_skew_secs in [-1, MAX_SKEW_SECS + 1, i64::MAX] {
            let policy = Policy {
                clock_skew_secs,
                ..Policy::default()
            };
            assert_eq!(rejected(&fields, policy, NOW), Denial::InvalidPolicy);
        }
        let policy = Policy {
            clock_skew_secs: 1,
            ..Policy::default()
        };
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(rejected(&fields, policy, now), Denial::InvalidClock);
        }
        assert_eq!(
            rejected(&fields, Policy::default(), i64::MAX),
            Denial::InvalidClock
        );
        for index in [0, 1, 3, 4] {
            let mut fields = chain(2);
            fields[index].1.push_str("; t \t= 101");
            assert_eq!(invalid(&fields), Denial::FutureSignature);
            assert!(
                validate_arc_chain(policy, NOW, &borrow(&fields), |_| Verification::Pass).is_ok()
            );
        }
    }

    #[test]
    fn timestamp_syntax_order_and_expiry_are_strict_even_on_prior_hops() {
        for (index, key) in [(0, "t"), (1, "t"), (1, "x")] {
            for value in [
                "",
                "-1",
                "+1",
                "1 0",
                "0000000000000",
                "9223372036854775808",
            ] {
                let mut fields = chain(2);
                fields[index].1.push_str(&format!("; {key}={value}"));
                assert_eq!(invalid(&fields), Denial::InvalidTime);
            }
        }
        let policy = Policy {
            clock_skew_secs: MAX_SKEW_SECS,
            ..Policy::default()
        };
        for (tags, denial) in [
            ("t=10; x=10", Denial::InvalidTime),
            ("x=99; t=100", Denial::InvalidTime),
            ("t=0; x=100", Denial::Expired),
            ("x=99", Denial::Expired),
        ] {
            let mut fields = chain(2);
            fields[1].1.push_str(&format!("; {tags}"));
            assert_eq!(rejected(&fields, policy, NOW), denial);
        }
        let mut fields = chain(2);
        fields[1].1.push_str("; x=101; t=0");
        assert!(validate_arc_chain(policy, NOW, &borrow(&fields), |_| Verification::Pass).is_ok());
    }

    #[test]
    fn zero_or_malformed_body_hash_and_oversize_inputs_fail_closed() {
        for hash in [
            STANDARD.encode([0; 32]),
            STANDARD.encode([1; 33]),
            "AA".into(),
        ] {
            let mut fields = chain(2);
            fields[1].1 = fields[1]
                .1
                .split(';')
                .map(|tag| {
                    if tag.trim().starts_with("bh=") {
                        format!(" bh={hash}")
                    } else {
                        tag.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(";");
            assert_eq!(invalid(&fields), Denial::InvalidBodyHash);
        }
        let mut fields = chain(1);
        fields[0].1.push_str(&"\t".repeat(MAX_HEADER_VALUE_BYTES));
        assert_eq!(invalid(&fields), Denial::InputTooLarge);
        let mut fields = chain(50);
        for (_, value) in &mut fields {
            value.push_str(&" ".repeat(2048));
        }
        assert_eq!(invalid(&fields), Denial::InputTooLarge);
    }

    #[test]
    fn only_local_pass_can_verify_and_diagnostics_omit_message_data() {
        let fields = chain(2);
        let policy = Policy::default();
        for verdict in [
            Verification::Absent,
            Verification::Fail,
            Verification::Unverified,
        ] {
            for fail_at in 0..3 {
                let mut calls = 0;
                let result = validate_arc_chain(policy, NOW, &borrow(&fields), |_| {
                    calls += 1;
                    if calls == fail_at + 1 {
                        verdict
                    } else {
                        Verification::Pass
                    }
                });
                assert_eq!(calls, fail_at + 1);
                let reason = if fail_at == 0 {
                    Validation::MessageSignature
                } else {
                    Validation::Seal
                };
                assert_eq!(result, Err(Denial::Validation(reason)));
            }
        }
        let result = validate_arc_chain(policy, NOW, &borrow(&fields), |_| Verification::Pass);
        assert_eq!(format!("{result:?}"), "Ok(Verified { instances: 2 })");
        for bad in [
            "\r",
            "\n",
            "\0",
            "\u{85}",
            "\u{202e}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe0f}",
            "\u{e0100}",
        ] {
            let mut bad_fields = fields.clone();
            bad_fields[2].1.push_str(bad);
            assert_eq!(
                format!("{:?}", invalid(&bad_fields)),
                "Validation(Structure(InvalidHeader))"
            );
        }
    }
}
