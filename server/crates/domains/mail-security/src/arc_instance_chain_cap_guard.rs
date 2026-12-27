//! RFC 8617 admission for a provisioned tenant, local domain and generation.
//! Serialize checks and status changes through one guard per binding. Preserve
//! the terminal state and policy and clock floors across restarts. A bad chain
//! denies only that message. Never retry with a prefix or edited fields.
#![forbid(unsafe_code)]

use crate::arc_chain_validator::{MAX_CHAIN_BYTES, MAX_HEADER_VALUE_BYTES, MAX_SETS};
use crate::arc_seal_chain_guard as arc;
use crate::dkim_body_hash_cap_guard::MAX_SKEW_SECS;
use crate::dkim_key_length_floor_guard::Scope;
pub use arc::{Check, Policy, Verification};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};

/// Trusted local configuration. Neither the remote d= nor the user's
/// session generation identifies this domain policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    MissingChain,
    DepthExceeded,
    InputTooLarge,
    InvalidSignature,
    Capacity,
    Chain(arc::Denial),
}

pub struct ArcInstanceChainCapGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

fn validate_policy(policy: Policy, ceiling: Policy) -> Result<(), Denial> {
    if !(1..=ceiling.max_depth).contains(&policy.max_depth)
        || !(0..=ceiling.clock_skew_secs).contains(&policy.clock_skew_secs)
    {
        return Err(Denial::InvalidPolicy);
    }
    Ok(())
}

impl ArcInstanceChainCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        validate_policy(
            ceiling,
            Policy {
                max_depth: MAX_SETS,
                clock_skew_secs: MAX_SKEW_SECS,
            },
        )?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Deliver trusted status changes even without a user, clock or policy.
    /// Revocation supersedes disablement. Neither can be undone by Active.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let reason = match (self.terminal, state) {
            (_, State::Revoked) => Denial::Revoked,
            (Some(reason), _) => return Err(reason),
            (None, State::Disabled) => Denial::Disabled,
            (None, State::Active) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply every unfolded ARC field, retaining duplicates, grouped oldest
    /// set first. Verify the newest AMS (including the body) and each seal over
    /// its complete prefix against the original message. Keep verifier inputs
    /// private. Successful depth alone does not establish sealer trust.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        headers: &[(&str, &str)],
        now: i64,
        verify: impl FnMut(Check<'_>) -> Verification,
    ) -> Result<usize, Denial> {
        self.check_with(
            live,
            headers,
            now,
            |tenant| Scope::require_direct_user(user, tenant).is_ok(),
            verify,
        )
    }

    fn check_with(
        &mut self,
        live: Live,
        headers: &[(&str, &str)],
        now: i64,
        authorized: impl FnOnce(i64) -> bool,
        verify: impl FnMut(Check<'_>) -> Verification,
    ) -> Result<usize, Denial> {
        self.observe(live.binding, live.state)?;
        if !authorized(self.binding.tenant_id) {
            return Err(Denial::Forbidden);
        }
        validate_policy(live.policy, self.ceiling)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }

        // Retain valid tightenings within this generation, even when the
        // message fails. Out-of-ceiling snapshots never advance either floor.
        let policy = Policy {
            max_depth: self.held_floor.max_depth.min(live.policy.max_depth),
            clock_skew_secs: self
                .held_floor
                .clock_skew_secs
                .min(live.policy.clock_skew_secs),
        };
        let limit = policy
            .max_depth
            .checked_mul(3)
            .ok_or(Denial::InvalidPolicy)?;
        self.last_now = now;
        self.held_floor = policy;
        if headers.len() > limit {
            return Err(Denial::DepthExceeded);
        }
        check_signatures(headers)?;

        // Shared preflight checks all three i= tags against each triplet's
        // ordinal, cv=none then pass, and every SHA-256 bh= with CtOutput.
        // It also checks signer syntax, signature widths and timestamps
        // before forwarding any original field to the local verifier.
        match arc::validate_arc_chain(policy, now, headers, verify).map_err(Denial::Chain)? {
            arc::Outcome::Absent => Err(Denial::MissingChain),
            arc::Outcome::Verified { instances } => Ok(instances),
        }
    }
}

// The shared validator checks b= encoding and width but only the newest
// AMS is cryptographically verified. Reject placeholders even in old sets.
fn check_signatures(headers: &[(&str, &str)]) -> Result<(), Denial> {
    let mut remaining = MAX_CHAIN_BYTES;
    let mut encoded = Vec::new();
    encoded
        .try_reserve(MAX_HEADER_VALUE_BYTES)
        .map_err(|_| Denial::Capacity)?;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3))
            .ok_or(Denial::InputTooLarge)?;
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(Denial::InputTooLarge);
        }
        if !name.eq_ignore_ascii_case("ARC-Message-Signature")
            && !name.eq_ignore_ascii_case("ARC-Seal")
        {
            continue;
        }
        let mut signatures = value.split(';').filter_map(|tag| {
            let (key, data) = tag.split_once('=')?;
            (key.trim_matches([' ', '\t']) == "b").then_some(data)
        });
        let data = signatures.next().ok_or(Denial::InvalidSignature)?;
        if signatures.next().is_some() {
            return Err(Denial::InvalidSignature);
        }
        encoded.clear();
        encoded.extend(data.bytes().filter(|b| !matches!(b, b' ' | b'\t')));
        let mut decoded = [0u8; 1024]; // Up to RSA-8192, zero padded.
        STANDARD
            .decode_slice(&encoded, &mut decoded)
            .map_err(|_| Denial::InvalidSignature)?;

        // OR cannot cancel nonzero bytes. Include the final partial
        // block and avoid a data-dependent exit on the first nonzero.
        let mut combined = [0u8; 32];
        for block in decoded.as_chunks::<32>().0 {
            for (out, byte) in combined.iter_mut().zip(block) {
                *out |= byte;
            }
        }
        if CtOutput::<Sha256>::new(combined.into()) == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidSignature);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Policy {
            max_depth: 50,
            clock_skew_secs: 0,
        },
    };
    type Fields = Vec<(&'static str, String)>;

    fn chain(count: usize) -> Fields {
        let mut fields = Vec::new();
        let signer = format!(
            "a=ed25519-sha256; d=relay.test; s=private; b={}",
            STANDARD.encode([7; 64])
        );
        let hash = STANDARD.encode([9; 32]);
        for i in 1..=count {
            let cv = if i == 1 { "none" } else { "pass" };
            fields.extend([
                (
                    "ARC-Authentication-Results",
                    format!("i={i}; relay.test; dkim=pass"),
                ),
                (
                    "ARC-Message-Signature",
                    format!("i={i}; h=From; bh={hash}; {signer}"),
                ),
                ("arc-SEAL", format!("{signer}; i={i};\tcv={cv}")),
            ]);
        }
        fields
    }

    fn borrow(fields: &Fields) -> Vec<(&str, &str)> {
        fields
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect()
    }

    fn guard() -> ArcInstanceChainCapGuard {
        ArcInstanceChainCapGuard::new(BINDING, LIVE.policy).unwrap()
    }

    fn check(
        guard: &mut ArcInstanceChainCapGuard,
        live: Live,
        fields: &Fields,
        now: i64,
    ) -> Result<usize, Denial> {
        guard.check_with(
            live,
            &borrow(fields),
            now,
            |tenant| tenant == 1,
            |_| Verification::Pass,
        )
    }

    fn rejected(fields: &Fields) -> Denial {
        guard()
            .check_with(
                LIVE,
                &borrow(fields),
                0,
                |_| true,
                |_| panic!("premature verification"),
            )
            .unwrap_err()
    }

    #[test]
    fn inclusive_cap_and_original_prefixes() {
        let mut fields = chain(50);
        for set in fields.chunks_mut(3) {
            set.reverse();
        }
        let headers = borrow(&fields);
        let mut calls = 0;
        let result = guard().check_with(
            LIVE,
            &headers,
            0,
            |_| true,
            |request| {
                match request {
                    Check::MessageSignature { instance, .. } => {
                        assert_eq!((calls, instance), (0, 50))
                    }
                    Check::Seal {
                        instance,
                        value,
                        headers: prefix,
                    } => {
                        assert_eq!(instance, 51 - calls);
                        assert_eq!(prefix.len(), 3 * instance);
                        assert!(prefix.as_ptr() == headers.as_ptr());
                        assert!(value.contains('\t'));
                    }
                }
                calls += 1;
                Verification::Pass
            },
        );
        assert_eq!(result, Ok(50));
        assert_eq!(calls, 51);
        assert_eq!(rejected(&chain(51)), Denial::DepthExceeded);
        assert_eq!(rejected(&chain(0)), Denial::MissingChain);
    }

    #[test]
    fn binding_precedes_terminal_observation_and_disclosure() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                ArcInstanceChainCapGuard::new(bad, LIVE.policy),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut guard = guard();
        let foreign = [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                domain_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(
                guard.observe(binding, State::Revoked),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(check(&mut guard, LIVE, &chain(1), 0), Ok(1));
        assert_eq!(
            guard.observe(BINDING, State::Disabled),
            Err(Denial::Disabled)
        );
        for binding in foreign {
            assert_eq!(
                guard.observe(binding, State::Revoked),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(guard.observe(BINDING, State::Active), Err(Denial::Disabled));
        assert_eq!(guard.observe(BINDING, State::Revoked), Err(Denial::Revoked));
        assert_eq!(
            guard.observe(BINDING, State::Disabled),
            Err(Denial::Revoked)
        );
    }

    #[test]
    fn terminal_evidence_precedes_authorization_clock_and_policy() {
        for (state, reason) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
        ] {
            let mut guard = guard();
            let mut live = Live { state, ..LIVE };
            live.policy.max_depth = 0;
            for snapshot in [live, LIVE] {
                assert_eq!(
                    guard.check_with(
                        snapshot,
                        &[],
                        i64::MAX,
                        |_| panic!("authorization"),
                        |_| panic!("verification")
                    ),
                    Err(reason)
                );
            }
            assert_eq!(check(&mut guard, LIVE, &chain(1), 0), Err(reason));
        }
    }

    #[test]
    fn invalid_snapshots_cannot_advance_clock_or_tighten_policy() {
        let policy = |max_depth, clock_skew_secs| Policy {
            max_depth,
            clock_skew_secs,
        };
        let invalid = [
            policy(0, 0),
            policy(51, 0),
            policy(usize::MAX, 0),
            policy(1, -1),
            policy(1, MAX_SKEW_SECS + 1),
        ];
        for bad in invalid {
            assert!(matches!(
                ArcInstanceChainCapGuard::new(BINDING, bad),
                Err(Denial::InvalidPolicy)
            ));
        }
        let ceiling = policy(3, 10);
        let mut guard = ArcInstanceChainCapGuard::new(BINDING, ceiling).unwrap();
        let fields = chain(3);
        let normal = Live {
            policy: ceiling,
            ..LIVE
        };
        let strict = Live {
            policy: policy(1, 0),
            ..LIVE
        };
        assert_eq!(check(&mut guard, normal, &fields, 5), Ok(3));
        for bad in invalid.into_iter().chain([policy(4, 0), policy(1, 11)]) {
            assert_eq!(
                check(
                    &mut guard,
                    Live {
                        policy: bad,
                        ..LIVE
                    },
                    &fields,
                    100
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                check(&mut guard, strict, &fields, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.check_with(strict, &[], 100, |_| false, |_| panic!("verification")),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            check(&mut guard, strict, &fields, 4),
            Err(Denial::ClockRegression)
        );
        assert_eq!(guard.held_floor, ceiling);
        assert_eq!(guard.last_now, 5);
        assert_eq!(check(&mut guard, normal, &fields, 5), Ok(3));
        assert_eq!(
            check(&mut guard, strict, &fields, 6),
            Err(Denial::DepthExceeded)
        );
        assert_eq!(
            check(&mut guard, normal, &fields, 5),
            Err(Denial::ClockRegression)
        );
        assert_eq!(
            check(&mut guard, normal, &fields, 6),
            Err(Denial::DepthExceeded)
        );
        assert_eq!(check(&mut guard, normal, &chain(1), 6), Ok(1));
    }

    #[test]
    fn each_field_must_occur_once_at_its_canonical_instance() {
        for field in 0..3 {
            for tag in ["", "i=0", "i=1", "i=3", "i=02", "i=+2", "i=51", "i=2; i=2"] {
                let mut fields = chain(3);
                let value = &mut fields[3 + field].1;
                *value = value.replace("i=2", tag);
                rejected(&fields);
            }
            let mut missing = chain(3);
            missing.remove(3 + field);
            rejected(&missing);
            let mut duplicate = chain(3);
            duplicate.insert(field, duplicate[field].clone());
            rejected(&duplicate);
            let mut swapped = chain(3);
            swapped.swap(field, 3 + field);
            rejected(&swapped);
        }
        let mut gap = chain(3);
        gap.drain(3..6);
        rejected(&gap);
        let mut reordered = chain(3);
        reordered.rotate_left(3);
        rejected(&reordered);
    }

    #[test]
    fn fail_anywhere_denies_the_message_without_disabling_the_domain() {
        for (index, old, new) in [
            (2, "none", "pass"),
            (2, "none", "fail"),
            (5, "pass", "none"),
            (5, "pass", "FaIl"),
            (5, "pass", "pass; CV = fail"),
            (8, "pass", "fail"),
            (8, "pass", "unknown"),
        ] {
            let mut fields = chain(3);
            fields[index].1 = fields[index].1.replace(old, new);
            rejected(&fields);
        }
        let mut guard = guard();
        let mut bad = chain(3);
        bad[5].1.push_str("; cv=fail");
        assert_eq!(
            check(&mut guard, LIVE, &bad, 1),
            Err(Denial::Chain(arc::Denial::ChainFailed))
        );
        assert_eq!(check(&mut guard, LIVE, &chain(1), 2), Ok(1));
    }

    #[test]
    fn every_local_verdict_must_pass() {
        let fields = chain(2);
        for verdict in [
            Verification::Absent,
            Verification::Fail,
            Verification::Unverified,
        ] {
            for deny_at in 1..=3 {
                let mut calls = 0;
                let result = guard().check_with(
                    LIVE,
                    &borrow(&fields),
                    0,
                    |_| true,
                    |_| {
                        calls += 1;
                        if calls == deny_at {
                            verdict
                        } else {
                            Verification::Pass
                        }
                    },
                );
                assert!(result.is_err());
                assert_eq!(calls, deny_at);
            }
        }
    }

    #[test]
    fn require_a_single_signature_on_every_ams_and_seal() {
        for index in [1, 2, 4, 5] {
            let mut fields = chain(2);
            fields[index].1 = fields[index].1.replace("b=", "other=");
            assert_eq!(rejected(&fields), Denial::InvalidSignature);
            let mut fields = chain(2);
            fields[index]
                .1
                .push_str(&format!(";\tb = {}", STANDARD.encode([8; 64])));
            assert_eq!(rejected(&fields), Denial::InvalidSignature);
        }
    }

    #[test]
    fn empty_or_zero_hashes_and_signatures_never_reach_verification() {
        for i in [1, 2, 4, 5] {
            for bytes in [32, 64] {
                if bytes == 32 && i % 3 == 2 {
                    continue;
                }
                let original = STANDARD.encode(vec![if bytes == 32 { 9 } else { 7 }; bytes]);
                let mut zero = STANDARD.encode(vec![0; bytes]);
                zero.insert_str(10, " \t ");
                for replacement in ["", " \t ", &zero, "!!!!"] {
                    let mut fields = chain(2);
                    fields[i].1 = fields[i].1.replace(&original, replacement);
                    let error = rejected(&fields);
                    let expected = if bytes == 32 {
                        "Chain(InvalidBodyHash)"
                    } else {
                        "InvalidSignature"
                    };
                    assert_eq!(format!("{error:?}"), expected);
                }
            }
        }
    }

    #[test]
    fn variable_width_rsa_includes_the_last_partial_block() {
        for width in [128, 129, 1024] {
            let mut signature = vec![0; width];
            let mut fields = chain(1);
            let seal = &mut fields[2].1;
            *seal = seal
                .replace("ed25519", "rsa")
                .replace(&STANDARD.encode([7; 64]), &STANDARD.encode(&signature));
            assert_eq!(rejected(&fields), Denial::InvalidSignature);
            let zero = STANDARD.encode(&signature);
            signature[width - 1] = 1;
            let mut nonzero = STANDARD.encode(signature);
            nonzero.insert_str(10, "\t ");
            fields[2].1 = fields[2].1.replace(&zero, &nonzero);
            assert_eq!(check(&mut guard(), LIVE, &fields, 0), Ok(1));
        }
    }

    #[test]
    fn unfolded_ascii_only_with_bounded_field_and_chain_sizes() {
        for ch in [
            '\0',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for index in 0..3 {
                let mut fields = chain(1);
                fields[index].1.push(ch);
                rejected(&fields);
            }
        }
        let mut large = chain(1);
        large[0].1.push_str(&" ".repeat(MAX_HEADER_VALUE_BYTES));
        assert_eq!(rejected(&large), Denial::InputTooLarge);
        let mut huge = chain(50);
        for (_, value) in &mut huge {
            value.push_str(&" ".repeat(2048));
        }
        assert_eq!(rejected(&huge), Denial::InputTooLarge);
    }
}
