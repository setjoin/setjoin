//! Admission for one outbound ARC set (RFC 8617 §5.1). The caller supplies the
//! hosted sealing domain, a current rotation snapshot and verification of the
//! same message. This module never handles private keys or modifies headers.
//! On any error leave the chain intact. Never retry as an empty chain.
#![forbid(unsafe_code)]

use crate::arc_chain_validator::{ArcChain, ArcError, MAX_SETS};
use crate::dkim_key_rotation_plan::{PublicKey, RotationError, Selector};
use std::fmt;

/// Pin the selector authorized by the rotation controller. During overlap
/// both keys may be valid, but only this selector can sign. A revoked plan
/// has no authorized selector and must not fall back to a previous one.
#[derive(Clone, Copy)]
pub struct SignerPolicy<'a> {
    pub domain: &'a str,
    pub active_selector: Option<&'a str>,
    pub max_instance: usize,
}

/// Provider-validated public component of a signing key. Times are Unix
/// seconds. The signer must use the corresponding private key for both fields.
#[derive(Clone, Copy)]
pub struct SigningKey<'a> {
    pub domain: &'a str,
    pub selector: &'a str,
    pub public_key: PublicKey<'a>,
    pub active: bool,
    pub not_before: u64,
    pub expires_at: u64,
}

/// Local verification of the body, AMS and seals. A received cv=pass alone
/// is insufficient. Use Absent only when there are no ARC fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verification {
    Absent,
    Pass,
    Fail,
    Unverified,
}

/// Preserve the complete result of validate_arc_chain, including failures.
/// Count each kind of ARC field independently on the original message before
/// parsing, filtering or deduplication. A dropped field must prevent signing.
pub struct ChainEvidence {
    pub structure: Result<Option<ArcChain>, ArcError>,
    pub verification: Verification,
    pub seals: usize,
    pub message_signatures: usize,
    pub authentication_results: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimit,
    InvalidDomain,
    InvalidSelector,
    WrongDomain,
    InvalidKey,
    AmbiguousKeys,
    NoActiveKey,
    KeyNotYetValid,
    KeyExpired,
    FrozenChain,
    InvalidChain,
    HeaderCountMismatch,
    UnverifiedChain,
    InstanceLimit,
}

/// Use the same i=, d=, s= and a= for the seal and AMS. Only the seal has cv=.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SigningPlan<'a> {
    pub instance: usize,
    pub cv: &'static str,
    pub domain: &'a str,
    pub selector: &'a str,
    pub algorithm: &'static str,
}

impl fmt::Debug for SigningPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningPlan")
            .field("instance", &self.instance)
            .field("cv", &self.cv)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Supply at most the old and new keys for this domain, in either order.
/// Re-evaluate at signing time so a cutover or expiry cannot reuse a stale plan.
pub fn admit<'a>(
    policy: SignerPolicy<'_>,
    keys: &[SigningKey<'a>],
    now: u64,
    chain: ChainEvidence,
) -> Result<SigningPlan<'a>, Denial> {
    if !(1..=MAX_SETS).contains(&policy.max_instance) {
        return Err(Denial::InvalidLimit);
    }
    let key = select_key(policy, keys, now)?;
    let (instance, cv) = chain.next(policy.max_instance)?;
    // The key type fixes the digest. No caller-selected algorithm or SHA-1.
    let algorithm = match key.public_key {
        PublicKey::RsaModulus(_) => "rsa-sha256",
        PublicKey::Ed25519(_) => "ed25519-sha256",
    };
    Ok(SigningPlan {
        instance,
        cv,
        domain: key.domain,
        selector: key.selector,
        algorithm,
    })
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn select_key<'a>(
    policy: SignerPolicy<'_>,
    keys: &[SigningKey<'a>],
    now: u64,
) -> Result<SigningKey<'a>, Denial> {
    let domain = policy.domain;
    if domain.len() > 253
        || !domain.split('.').all(valid_label)
        || !domain.contains('.')
        || !matches!(url::Host::parse(domain), Ok(url::Host::Domain(_)))
    {
        return Err(Denial::InvalidDomain);
    }
    let pinned = policy.active_selector.ok_or(Denial::NoActiveKey)?;
    if !valid_label(pinned) {
        return Err(Denial::InvalidSelector);
    }
    if keys.len() > 2 {
        return Err(Denial::AmbiguousKeys);
    }
    for key in keys {
        if !domain.eq_ignore_ascii_case(key.domain) {
            return Err(Denial::WrongDomain);
        }
        // Share the rotation profile: one LDH label, RSA 2048..=8192
        // significant bits or a nonzero 32-byte Ed25519 public key.
        Selector::new(key.selector, key.public_key).map_err(|error| match error {
            RotationError::InvalidSelector => Denial::InvalidSelector,
            _ => Denial::InvalidKey,
        })?;
        let owner_len = key
            .selector
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|len| len.checked_add(domain.len()));
        if owner_len.is_none_or(|len| len > 253) {
            return Err(Denial::InvalidSelector);
        }
        if key.not_before >= key.expires_at {
            return Err(Denial::InvalidKey);
        }
    }
    if let [old, new] = keys {
        if old.selector.eq_ignore_ascii_case(new.selector) || old.public_key == new.public_key {
            return Err(Denial::AmbiguousKeys);
        }
    }
    let key = keys
        .iter()
        .find(|key| pinned.eq_ignore_ascii_case(key.selector) && key.active)
        .copied()
        .ok_or(Denial::NoActiveKey)?;
    if now < key.not_before {
        return Err(Denial::KeyNotYetValid);
    }
    if now >= key.expires_at {
        return Err(Denial::KeyExpired);
    }
    Ok(key)
}

impl ChainEvidence {
    fn next(self, limit: usize) -> Result<(usize, &'static str), Denial> {
        let chain = self.structure.map_err(|error| match error {
            ArcError::ChainFailed { .. } => Denial::FrozenChain,
            _ => Denial::InvalidChain,
        })?;
        let count = chain.as_ref().map_or(0, ArcChain::instances);
        if [
            self.seals,
            self.message_signatures,
            self.authentication_results,
        ] != [count; 3]
        {
            return Err(Denial::HeaderCountMismatch);
        }
        let cv = match (chain, self.verification) {
            (None, Verification::Absent) => "none",
            (Some(_), Verification::Pass) => "pass",
            (_, Verification::Fail) => return Err(Denial::FrozenChain),
            _ => return Err(Denial::UnverifiedChain),
        };
        let instance = count
            .checked_add(1)
            .filter(|&i| i <= limit)
            .ok_or(Denial::InstanceLimit)?;
        Ok((instance, cv))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arc_chain_validator::validate_arc_chain;
    use Denial::*;

    const POLICY: SignerPolicy<'static> = SignerPolicy {
        domain: "relay.test",
        active_selector: Some("new-2"),
        max_instance: 50,
    };
    const NEW: SigningKey<'static> = SigningKey {
        domain: "relay.test",
        selector: "new-2",
        public_key: PublicKey::Ed25519(&[1; 32]),
        active: true,
        not_before: 10,
        expires_at: 20,
    };
    const OLD: SigningKey<'static> = SigningKey {
        selector: "old-1",
        public_key: PublicKey::RsaModulus(&[0x80; 256]),
        not_before: 1,
        expires_at: 30,
        ..NEW
    };

    fn evidence(count: usize, failed_at: Option<usize>) -> ChainEvidence {
        let mut fields = Vec::new();
        for i in 1..=count {
            let cv = match (i, failed_at) {
                (_, Some(failed)) if i == failed => "FaIl",
                (1, _) => "none",
                _ => "pass",
            };
            fields.push((
                "ARC-Seal",
                format!("i={i}; a=rsa-sha256; s=k; d=mx.test; cv={cv}; b=YQ=="),
            ));
            fields.push((
                "ARC-Message-Signature",
                format!("i={i}; a=rsa-sha256; s=k; d=mx.test; h=From; bh=YQ==; b=YQ=="),
            ));
            fields.push((
                "ARC-Authentication-Results",
                format!("i={i}; mx.test; none"),
            ));
        }
        let headers: Vec<_> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        ChainEvidence {
            structure: validate_arc_chain(&headers),
            verification: if count == 0 {
                Verification::Absent
            } else {
                Verification::Pass
            },
            seals: count,
            message_signatures: count,
            authentication_results: count,
        }
    }

    fn sign(chain: ChainEvidence) -> Result<SigningPlan<'static>, Denial> {
        admit(POLICY, &[NEW], 10, chain)
    }

    #[test]
    fn only_empty_chains_start_with_none_and_fifty_is_inclusive() {
        for i in 1..=50 {
            let plan = sign(evidence(i - 1, None)).unwrap();
            assert_eq!(plan.instance, i);
            assert_eq!(plan.cv, if i == 1 { "none" } else { "pass" });
        }
        assert_eq!(sign(evidence(50, None)), Err(InstanceLimit));
        assert_eq!(sign(evidence(51, None)), Err(InvalidChain));

        let policy = SignerPolicy {
            max_instance: 1,
            ..POLICY
        };
        assert!(admit(policy, &[NEW], 10, evidence(0, None)).is_ok());
        assert_eq!(
            admit(policy, &[NEW], 10, evidence(1, None)),
            Err(InstanceLimit)
        );
        for max_instance in [0, 51, usize::MAX] {
            let invalid = SignerPolicy {
                max_instance,
                ..POLICY
            };
            assert_eq!(
                admit(invalid, &[], 10, evidence(0, None)),
                Err(InvalidLimit)
            );
        }
    }

    #[test]
    fn a_failed_seal_anywhere_or_a_local_failure_freezes_the_chain() {
        for failed in 1..=3 {
            assert_eq!(sign(evidence(3, Some(failed))), Err(FrozenChain));
        }
        for count in [0, 1] {
            let mut chain = evidence(count, None);
            chain.verification = Verification::Fail;
            assert_eq!(sign(chain), Err(FrozenChain));
        }
        for (count, verification) in [
            (0, Verification::Pass),
            (1, Verification::Absent),
            (0, Verification::Unverified),
            (1, Verification::Unverified),
        ] {
            let mut chain = evidence(count, None);
            chain.verification = verification;
            assert_eq!(sign(chain), Err(UnverifiedChain));
        }
    }

    #[test]
    fn exact_raw_counts_prevent_partial_chains_and_false_absence() {
        for (count, seals, message_signatures, authentication_results) in [
            (0, 1, 0, 0),
            (0, 1, 1, 1),
            (1, 0, 2, 1),
            (1, 1, 0, 1),
            (1, 1, 1, 2),
            (1, usize::MAX, 1, 1),
        ] {
            let chain = ChainEvidence {
                seals,
                message_signatures,
                authentication_results,
                ..evidence(count, None)
            };
            assert_eq!(sign(chain), Err(HeaderCountMismatch));
        }
        let mut malformed = evidence(0, None);
        malformed.structure = validate_arc_chain(&[("ARC-Seal", "i=1")]);
        assert_eq!(sign(malformed), Err(InvalidChain));
    }

    #[test]
    fn cutover_is_explicit_case_insensitive_and_order_independent() {
        let before = SignerPolicy {
            domain: "RELAY.test",
            active_selector: Some("OLD-1"),
            ..POLICY
        };
        for keys in [[OLD, NEW], [NEW, OLD]] {
            let old = admit(before, &keys, 10, evidence(1, None)).unwrap();
            assert_eq!(
                (old.domain, old.selector, old.algorithm),
                ("relay.test", "old-1", "rsa-sha256")
            );
            let new = admit(POLICY, &keys, 10, evidence(1, None)).unwrap();
            assert_eq!(
                (new.domain, new.selector, new.algorithm),
                ("relay.test", "new-2", "ed25519-sha256")
            );
        }
        let revoked = SignerPolicy {
            active_selector: None,
            ..POLICY
        };
        assert_eq!(
            admit(revoked, &[OLD, NEW], 10, evidence(0, None)),
            Err(NoActiveKey)
        );
        assert_eq!(admit(POLICY, &[], 10, evidence(0, None)), Err(NoActiveKey));
        assert_eq!(
            admit(POLICY, &[OLD], 10, evidence(0, None)),
            Err(NoActiveKey)
        );
    }

    #[test]
    fn activation_window_is_half_open_with_no_fallback() {
        let check = |key, now| admit(POLICY, &[OLD, key], now, evidence(0, None));
        assert_eq!(check(NEW, 9), Err(KeyNotYetValid));
        assert!(check(NEW, 10).is_ok());
        assert!(check(NEW, 19).is_ok());
        assert_eq!(check(NEW, 20), Err(KeyExpired));
        assert_eq!(check(NEW, u64::MAX), Err(KeyExpired));
        assert_eq!(
            check(
                SigningKey {
                    active: false,
                    ..NEW
                },
                12
            ),
            Err(NoActiveKey)
        );
        for expires_at in [9, 10] {
            assert_eq!(check(SigningKey { expires_at, ..NEW }, 12), Err(InvalidKey));
        }
    }

    #[test]
    fn reject_ambiguous_and_out_of_scope_snapshots_before_chain_processing() {
        let check = |keys: &[SigningKey<'_>]| admit(POLICY, keys, 10, evidence(1, Some(1))).err();
        let foreign = SigningKey {
            domain: "sub.relay.test",
            ..OLD
        };
        let duplicate = SigningKey {
            selector: "NEW-2",
            ..OLD
        };
        let reused = SigningKey {
            public_key: NEW.public_key,
            ..OLD
        };
        assert_eq!(check(&[NEW, foreign]), Some(WrongDomain));
        assert_eq!(check(&[NEW, duplicate]), Some(AmbiguousKeys));
        assert_eq!(check(&[NEW, reused]), Some(AmbiguousKeys));
        assert_eq!(check(&[NEW, OLD, NEW]), Some(AmbiguousKeys));
    }

    #[test]
    fn enforce_public_key_floor_and_keep_diagnostics_static() {
        for public_key in [
            PublicKey::RsaModulus(&[0xff; 128]),
            PublicKey::RsaModulus(&[0x7f; 256]),
            PublicKey::RsaModulus(&[0x80; 1025]),
            PublicKey::Ed25519(&[0; 32]),
            PublicKey::Ed25519(&[1; 33]),
            PublicKey::Ed25519(b"do-not-log"),
        ] {
            let key = SigningKey { public_key, ..NEW };
            let error = admit(POLICY, &[key], 10, evidence(0, None)).unwrap_err();
            assert_eq!(error, InvalidKey);
            assert_eq!(format!("{error:?}"), "InvalidKey");
        }
        let debug = format!("{:?}", sign(evidence(0, None)).unwrap());
        assert!(!debug.contains(NEW.domain));
        assert!(!debug.contains(NEW.selector));
    }

    #[test]
    fn reject_invalid_dns_labels_and_invisible_characters_without_trimming() {
        let long = "a".repeat(64);
        for bad in [
            "",
            "-a",
            "a-",
            "a_b",
            "a b",
            "a;",
            "a\r\n",
            "a\0",
            "a\t",
            "a\u{85}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{2028}",
            "a\u{2029}",
            &long,
        ] {
            let domain = format!("{bad}.test");
            let policy = SignerPolicy {
                domain: &domain,
                ..POLICY
            };
            assert_eq!(
                admit(policy, &[NEW], 10, evidence(0, None)),
                Err(InvalidDomain)
            );
            let policy = SignerPolicy {
                active_selector: Some(bad),
                ..POLICY
            };
            assert_eq!(
                admit(policy, &[NEW], 10, evidence(0, None)),
                Err(InvalidSelector)
            );
            let key = SigningKey {
                selector: bad,
                ..NEW
            };
            assert_eq!(
                admit(POLICY, &[key], 10, evidence(0, None)),
                Err(InvalidSelector)
            );
        }
        for domain in [
            "relay",
            "relay..test",
            "relay.test.",
            "192.0.2.1",
            "0x7f.0x1",
            "xn--a.test",
        ] {
            let policy = SignerPolicy { domain, ..POLICY };
            let key = SigningKey { domain, ..NEW };
            assert_eq!(
                admit(policy, &[key], 10, evidence(0, None)),
                Err(InvalidDomain)
            );
        }
        let key = SigningKey {
            selector: "a.b",
            ..NEW
        };
        assert_eq!(
            admit(POLICY, &[key], 10, evidence(0, None)),
            Err(InvalidSelector)
        );
    }

    #[test]
    fn include_domainkey_and_separators_in_the_dns_limit() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(48));
        for (name, expected) in [
            (domain.clone(), Ok(())),
            (format!("{domain}b"), Err(InvalidSelector)),
        ] {
            let policy = SignerPolicy {
                domain: &name,
                active_selector: Some("k"),
                ..POLICY
            };
            let key = SigningKey {
                domain: &name,
                selector: "k",
                ..NEW
            };
            assert_eq!(
                admit(policy, &[key], 10, evidence(0, None)).map(|_| ()),
                expected
            );
        }
    }
}
