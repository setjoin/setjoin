//! RFC 8617 §5.2 admission for one local domain generation. Serialize
//! observations and checks and preserve terminal evidence, policy, clock
//! and outstanding evaluation keys across restarts. A failed chain consumes
//! only its own evaluation. Never retry with a repaired or truncated chain.
#![forbid(unsafe_code)]

use crate::arc_chain_validator::{MAX_CHAIN_BYTES, MAX_HEADER_VALUE_BYTES, MAX_SETS};
pub use crate::arc_instance_chain_cap_guard::Binding;
use crate::arc_seal_chain_guard as arc;
use crate::dkim_body_hash_cap_guard::MAX_SKEW_SECS;
pub use crate::dkim_key_bits_floor_guard::State;
use crate::dkim_key_length_floor_guard::Scope;
pub use arc::{Check, Verification};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_REPLAYS: usize = 1024;
type Key = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive, 1 through 50.
    pub max_hops: usize,
    /// Tolerance for future signature timestamps only.
    pub clock_skew_secs: i64,
    pub allow_rsa_sha256: bool,
    pub allow_ed25519_sha256: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_hops: MAX_SETS,
            clock_skew_secs: 0,
            allow_rsa_sha256: true,
            allow_ed25519_sha256: true,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_SETS).contains(&self.max_hops)
            || !(0..=MAX_SKEW_SECS).contains(&self.clock_skew_secs)
            || !(self.allow_rsa_sha256 || self.allow_ed25519_sha256)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_hops: self.max_hops.min(live.max_hops),
            clock_skew_secs: self.clock_skew_secs.min(live.clock_skew_secs),
            allow_rsa_sha256: self.allow_rsa_sha256 && live.allow_rsa_sha256,
            allow_ed25519_sha256: self.allow_ed25519_sha256 && live.allow_ed25519_sha256,
        }
        .validate()
    }
}

/// Fresh authority snapshot with the strongest applicable status.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Trusted per-message key and exclusive deadline, fixed across attempts.
    pub evaluation_sha256: [u8; 32],
    pub expires_at: i64,
    /// All unfolded ARC fields, retaining duplicates, oldest set first.
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidDigest,
    Expired,
    Replay,
    Capacity,
    MissingChain,
    DepthExceeded,
    InputTooLarge,
    UnsupportedAlgorithm,
    InvalidSignature,
    Chain(arc::Denial),
}

// Security column of admin-identity's private roles::PERM_CLASSES. The
// catalog test includes permissions shared with other classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Scope and OU reach aggregate across grants. Require one local role
    // so a second grant cannot supply the missing reach.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Checks the sealed user.domain_id() == Some(tenant), nonzero session
    // generation and absence of guest, agent and impersonation authority.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&crate::MAIL_SECURITY),
    )
}

pub struct ArcChainSealContinuityGuard {
    binding: Binding,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<(Key, i64)>,
}

impl ArcChainSealContinuityGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: policy.validate()?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless trusted updates. Quarantine is reversible and only visible
    /// to authorized callers through check.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(state);
        let reason = match strongest {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        Err(reason)
    }

    /// Supply trusted Unix seconds and fresh sealed principals. Verify the
    /// latest AMS including the body, then every seal against its complete
    /// prefix on the original message. Keep verifier inputs private. Returns
    /// the verified depth. Sealer trust remains a separate decision.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
        verify: impl FnMut(Check<'_>) -> Verification,
    ) -> Result<usize, Denial> {
        self.check_with(
            live,
            request,
            now,
            |tenant| authorize(tenant, user, admin),
            verify,
        )
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
        verify: impl FnMut(Check<'_>) -> Verification,
    ) -> Result<usize, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // Valid authority evidence survives even a malformed message.
        self.held_floor = floor;
        self.last_now = now;
        self.consume(request.evaluation_sha256, request.expires_at, now)?;
        validate(floor, now, request.headers, verify)
    }

    fn consume(&mut self, digest: [u8; 32], expires_at: i64, now: i64) -> Result<(), Denial> {
        let key = Key::new(digest.into());
        if key == Key::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if expires_at <= now || jiff::Timestamp::from_second(expires_at).is_err() {
            return Err(Denial::Expired);
        }
        self.replays.retain(|(_, end)| *end > now);
        if self.replays.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, expires_at));
        Ok(())
    }
}

fn validate(
    policy: Policy,
    now: i64,
    headers: &[(&str, &str)],
    verify: impl FnMut(Check<'_>) -> Verification,
) -> Result<usize, Denial> {
    let limit = policy
        .max_hops
        .checked_mul(3)
        .ok_or(Denial::InvalidPolicy)?;
    if headers.len() > limit {
        return Err(Denial::DepthExceeded);
    }
    let mut remaining = MAX_CHAIN_BYTES;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3))
            .ok_or(Denial::InputTooLarge)?;
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(Denial::InputTooLarge);
        }
        if name.eq_ignore_ascii_case("ARC-Seal")
            || name.eq_ignore_ascii_case("ARC-Message-Signature")
        {
            check_signer_tags(policy, value)?;
        }
    }

    // The shared parser requires one AAR, AMS and AS per consecutive i=,
    // cv=none then pass, and a nonzero CtOutput SHA-256 bh= on every AMS.
    // It rejects any cv=fail before calling the verifier.
    let limits = arc::Policy {
        max_depth: policy.max_hops,
        clock_skew_secs: policy.clock_skew_secs,
    };
    match arc::validate_arc_chain(limits, now, headers, verify).map_err(Denial::Chain)? {
        arc::Outcome::Absent => Err(Denial::MissingChain),
        arc::Outcome::Verified { instances } => Ok(instances),
    }
}

// Match the shared parser's SP/HTAB handling without changing verifier
// inputs. It enforces tag presence, uniqueness, encoding and signer syntax.
fn check_signer_tags(policy: Policy, value: &str) -> Result<(), Denial> {
    for (key, data) in value.split(';').filter_map(|tag| tag.split_once('=')) {
        let data = data.trim_matches([' ', '\t']);
        match key.trim_matches([' ', '\t']) {
            "a" => match data {
                "rsa-sha256" if policy.allow_rsa_sha256 => {}
                "ed25519-sha256" if policy.allow_ed25519_sha256 => {}
                _ => return Err(Denial::UnsupportedAlgorithm),
            },
            // Canonical base64 of an all-zero signature contains only A
            // and padding. Older AMS values are never locally reverified.
            "b" if data
                .bytes()
                .all(|b| matches!(b, b'A' | b'=' | b' ' | b'\t')) =>
            {
                return Err(Denial::InvalidSignature);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arc_chain_seal_guard::Denial as Validation;
    use crate::arc_chain_validator::ArcError;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_hops: MAX_SETS,
        clock_skew_secs: MAX_SKEW_SECS,
        allow_rsa_sha256: true,
        allow_ed25519_sha256: true,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };
    const ED_ONLY: Policy = Policy {
        allow_rsa_sha256: false,
        ..POLICY
    };
    const RSA_ONLY: Policy = Policy {
        allow_ed25519_sha256: false,
        ..POLICY
    };

    type Fields = Vec<(&'static str, String)>;

    fn chain(count: usize) -> Fields {
        let signer = format!(
            "a=ed25519-sha256; d=relay.test; s=private; b={}",
            STANDARD.encode([5; 64])
        );
        let hash = STANDARD.encode([7; 32]);
        let mut fields = Vec::new();
        for i in 1..=count {
            let cv = if i == 1 { "NoNe" } else { "PaSS" };
            fields.extend([
                ("ARC-Seal", format!("{signer}; i={i}; cv={cv}")),
                (
                    "ARC-Message-Signature",
                    format!("i={i}; h=From; bh={hash}; {signer}"),
                ),
                (
                    "ARC-Authentication-Results",
                    format!("i={i}; relay.test; none"),
                ),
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

    fn request<'a>(id: u8, headers: &'a [(&'a str, &'a str)]) -> Request<'a> {
        Request {
            binding: BINDING,
            evaluation_sha256: [id; 32],
            expires_at: 100,
            headers,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn pass(_: Check<'_>) -> Verification {
        Verification::Pass
    }

    fn unexpected(_: Check<'_>) -> Verification {
        panic!("verification before admission")
    }

    fn denied(fields: &Fields) -> Denial {
        validate(POLICY, 0, &borrow(fields), unexpected).unwrap_err()
    }

    #[test]
    fn verifies_latest_body_then_all_original_prefixes_through_fifty_hops() {
        for count in [1, 3, MAX_SETS] {
            let mut fields = chain(count);
            for (index, set) in fields.as_chunks_mut::<3>().0.iter_mut().enumerate() {
                set.rotate_left(index % 3);
            }
            let headers = borrow(&fields);
            let mut calls = Vec::new();
            let result = validate(POLICY, 0, &headers, |check| {
                match check {
                    Check::MessageSignature { instance, .. } => {
                        assert_eq!(instance, count);
                        calls.push(0);
                    }
                    Check::Seal {
                        instance,
                        headers: prefix,
                        ..
                    } => {
                        assert_eq!(prefix, &headers[..instance * 3]);
                        calls.push(instance);
                    }
                }
                Verification::Pass
            });
            assert_eq!(result, Ok(count));
            assert_eq!(
                calls,
                std::iter::once(0)
                    .chain((1..=count).rev())
                    .collect::<Vec<_>>()
            );
        }
        assert_eq!(denied(&chain(0)), MissingChain);
        assert_eq!(denied(&chain(MAX_SETS + 1)), DepthExceeded);
        let fields = chain(2);
        for fail_at in 1..=3 {
            let mut calls = 0;
            let result = validate(POLICY, 0, &borrow(&fields), |_| {
                calls += 1;
                if calls == fail_at {
                    Verification::Unverified
                } else {
                    Verification::Pass
                }
            });
            assert!(matches!(result, Err(Chain(arc::Denial::Validation(_)))));
            assert_eq!(calls, fail_at);
        }
    }

    #[test]
    fn every_field_must_be_unique_and_match_its_ordinal() {
        for index in 3..6 {
            let mut missing = chain(2);
            missing.remove(index);
            assert_eq!(
                denied(&missing),
                Chain(arc::Denial::Validation(Validation::Structure(
                    ArcError::MissingHeader
                )))
            );
            let mut duplicate = chain(2);
            duplicate[index] = duplicate[3 + (index + 1) % 3].clone();
            assert_eq!(
                denied(&duplicate),
                Chain(arc::Denial::Validation(Validation::Structure(
                    ArcError::DuplicateHeader
                )))
            );
            for token in ["", "0", "1", "3", "02", "+2", "-0.0", "2; i=2"] {
                let mut bad = chain(2);
                bad[index].1 = bad[index].1.replace("i=2", &format!("i={token}"));
                assert!(matches!(
                    denied(&bad),
                    Chain(arc::Denial::Validation(Validation::Structure(_)))
                ));
            }
        }
        for i in [1, 3] {
            let mut bad = chain(2);
            for (_, value) in &mut bad[3..] {
                *value = value.replace("i=2", &format!("i={i}"));
            }
            assert_eq!(
                denied(&bad),
                Chain(arc::Denial::Validation(Validation::Structure(
                    ArcError::UnexpectedInstance
                )))
            );
        }
    }

    #[test]
    fn fail_at_any_hop_halts_and_none_cannot_restart_the_chain() {
        for index in [0, 3, 6] {
            let old = if index == 0 { "NoNe" } else { "PaSS" };
            let mut bad = chain(3);
            bad[index].1 = bad[index].1.replace(old, "FaIl");
            assert_eq!(denied(&bad), Chain(arc::Denial::ChainFailed));
            for cv in [if index == 0 { "pass" } else { "none" }, "unknown"] {
                let mut bad = chain(3);
                bad[index].1 = bad[index].1.replace(old, cv);
                assert_eq!(
                    denied(&bad),
                    Chain(arc::Denial::Validation(Validation::Structure(
                        ArcError::InvalidCv
                    )))
                );
            }
        }
    }

    #[test]
    fn rejects_placeholder_hashes_and_signatures_even_on_old_hops() {
        for index in [1, 4] {
            let mut bad = chain(2);
            bad[index].1 = bad[index]
                .1
                .replace(&STANDARD.encode([7; 32]), &STANDARD.encode([0; 32]));
            assert_eq!(denied(&bad), Chain(arc::Denial::InvalidBodyHash));
        }
        for index in [0, 1, 3, 4] {
            let mut bad = chain(2);
            bad[index].1 = bad[index]
                .1
                .replace(&STANDARD.encode([5; 64]), &STANDARD.encode([0; 64]));
            assert_eq!(denied(&bad), InvalidSignature);
        }
    }

    #[test]
    fn budgets_and_non_ascii_or_control_input_fail_without_echoing_headers() {
        let mut bad = chain(1);
        bad[0].1.push_str(&" ".repeat(MAX_HEADER_VALUE_BYTES));
        assert_eq!(denied(&bad), InputTooLarge);
        let mut bad = chain(MAX_SETS);
        for (_, value) in &mut bad {
            value.push_str(&" ".repeat(2048));
        }
        assert_eq!(denied(&bad), InputTooLarge);
        for ch in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for index in 0..3 {
                let mut bad = chain(1);
                bad[index].1.push(ch);
                let message = format!("{:?}", denied(&bad));
                for private in ["relay.test", "private", &STANDARD.encode([5; 64])] {
                    assert!(!message.contains(private));
                }
            }
        }
        for domain in ["0x7f.0x1", "127.0.0.1", "invalid..test"] {
            let mut bad = chain(1);
            bad[1].1 = bad[1].1.replace("relay.test", domain);
            assert!(!format!("{:?}", denied(&bad)).contains(domain));
        }
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_set_any_latch() -> Result<(), Denial> {
        for invalid in [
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
                ArcChainSealContinuityGuard::new(invalid, POLICY),
                Err(InvalidBinding)
            ));
        }
        for foreign in [
            Binding {
                tenant_id: 4,
                ..BINDING
            },
            Binding {
                domain_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut guard = ArcChainSealContinuityGuard::new(BINDING, POLICY)?;
            let req = request(1, &[]);
            let other = Request {
                binding: foreign,
                ..req
            };
            let no_auth = |_| panic!("binding or terminal checks must precede authorization");
            for state in [State::Quarantined, State::LegalHold] {
                let live = Live { state, ..LIVE };
                assert_eq!(
                    guard.check_with(live, other, 0, no_auth, unexpected),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    guard.check_with(
                        Live {
                            binding: foreign,
                            ..live
                        },
                        req,
                        0,
                        no_auth,
                        unexpected
                    ),
                    Err(InvalidBinding)
                );
            }
            guard.observe(BINDING, State::Active)?;
            let revoked = Live {
                state: State::Revoked,
                ..LIVE
            };
            assert_eq!(
                guard.check_with(revoked, req, -1, no_auth, unexpected),
                Err(Revoked)
            );
            assert_eq!(
                guard.check_with(LIVE, other, 0, no_auth, unexpected),
                Err(InvalidBinding)
            );
            assert_eq!(
                guard.observe(foreign, State::LegalHold),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(BINDING, State::Active), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn clockless_evidence_only_escalates() -> Result<(), Denial> {
        let mut guard = ArcChainSealContinuityGuard::new(BINDING, POLICY)?;
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(guard.observe(BINDING, state), Err(reason));
            assert_eq!(guard.observe(BINDING, State::Active), Err(reason));
            assert_eq!(guard.observe(BINDING, State::Disabled), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_inventory() -> Result<(), Denial> {
        let mut guard = ArcChainSealContinuityGuard::new(BINDING, POLICY)?;
        let bad = Live {
            policy: Policy {
                max_hops: 0,
                ..POLICY
            },
            ..LIVE
        };
        let held = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let req = request(0, &[]);
        for (live, now) in [(held, 0), (bad, 0), (LIVE, i64::MAX), (LIVE, 42)] {
            assert_eq!(
                guard.check_with(live, req, now, |_| Err(Forbidden), unexpected),
                Err(Forbidden)
            );
        }
        assert_eq!(
            guard.check_with(held, req, 42, allow, unexpected),
            Err(Quarantined)
        );
        assert_eq!(guard.last_now, 0);
        assert!(guard.replays.is_empty());
        assert_eq!(
            guard.check_with(LIVE, req, 0, allow, unexpected),
            Err(InvalidDigest)
        );
        Ok(())
    }

    #[test]
    fn stale_snapshots_cannot_restore_hops_skew_or_either_algorithm() -> Result<(), Denial> {
        for only in [ED_ONLY, RSA_ONLY] {
            let mut guard = ArcChainSealContinuityGuard::new(BINDING, POLICY)?;
            let policy = Policy {
                max_hops: 1,
                clock_skew_secs: 0,
                ..only
            };
            let live = Live { policy, ..LIVE };
            let two = chain(2);
            let headers = borrow(&two);
            // Even a rejected chain pins all valid restrictions.
            assert_eq!(
                guard.check_with(live, request(1, &headers), 0, allow, unexpected),
                Err(DepthExceeded)
            );
            assert_eq!(
                guard.check_with(LIVE, request(2, &headers), 0, allow, unexpected),
                Err(DepthExceeded)
            );
            let ed = chain(1);
            let mut rsa = ed.clone();
            for (_, value) in rsa.iter_mut().take(2) {
                *value = value
                    .replace("ed25519-sha256", "rsa-sha256")
                    .replace(&STANDARD.encode([5; 64]), &STANDARD.encode([5; 256]));
            }
            let (accepted, banned) = if only == ED_ONLY {
                (ed, rsa)
            } else {
                (rsa, ed)
            };
            assert_eq!(
                guard.check_with(LIVE, request(3, &borrow(&accepted)), 0, allow, pass),
                Ok(1)
            );
            for (id, index) in [(4, 0usize), (5, 1)] {
                let mut bad = accepted.clone();
                bad[index] = banned[index].clone();
                assert_eq!(
                    guard.check_with(LIVE, request(id, &borrow(&bad)), 0, allow, unexpected),
                    Err(UnsupportedAlgorithm)
                );
            }
            assert_eq!(guard.held_floor, policy);
            let mut future = accepted;
            future[0].1.push_str("; t=1");
            assert_eq!(
                guard.check_with(LIVE, request(6, &borrow(&future)), 0, allow, unexpected),
                Err(Chain(arc::Denial::FutureSignature))
            );
        }
        Ok(())
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_cannot_poison_state() -> Result<(), Denial> {
        let mut guard = ArcChainSealContinuityGuard::new(BINDING, POLICY)?;
        let fields = chain(1);
        let headers = borrow(&fields);
        let first = request(1, &headers);
        let next = request(2, &headers);
        assert_eq!(
            guard.check_with(
                Live {
                    policy: ED_ONLY,
                    ..LIVE
                },
                first,
                7,
                allow,
                pass
            ),
            Ok(1)
        );
        for policy in [
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: MAX_SETS + 1,
                ..POLICY
            },
            Policy {
                clock_skew_secs: -1,
                ..POLICY
            },
            Policy {
                clock_skew_secs: i64::MAX,
                ..POLICY
            },
            Policy {
                allow_ed25519_sha256: false,
                ..ED_ONLY
            },
            Policy {
                max_hops: 1,
                clock_skew_secs: 0,
                ..RSA_ONLY
            },
        ] {
            let live = Live { policy, ..LIVE };
            for now in [8, 101, i64::MAX] {
                assert_eq!(
                    guard.check_with(live, next, now, allow, unexpected),
                    Err(InvalidPolicy)
                );
            }
        }
        let tighter = Live {
            policy: Policy {
                max_hops: 1,
                ..ED_ONLY
            },
            ..LIVE
        };
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.check_with(tighter, next, now, allow, unexpected),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.check_with(tighter, next, 6, allow, unexpected),
            Err(ClockRegression)
        );
        assert_eq!(guard.held_floor, ED_ONLY);
        assert_eq!(guard.last_now, 7);
        assert_eq!(guard.replays.len(), 1);
        assert_eq!(
            guard.check_with(LIVE, first, 7, allow, unexpected),
            Err(Replay)
        );
        assert_eq!(guard.check_with(LIVE, next, 7, allow, pass), Ok(1));
        Ok(())
    }

    #[test]
    fn failed_seal_consumes_only_its_key_and_expiry_frees_capacity() -> Result<(), Denial> {
        let mut guard = ArcChainSealContinuityGuard::new(BINDING, POLICY)?;
        let mut broken = chain(2);
        broken[3].1 = broken[3].1.replace("PaSS", "fail");
        let fields = chain(1);
        let headers = borrow(&fields);
        let retry = request(1, &headers);
        for expires_at in [0, i64::MAX] {
            assert_eq!(
                guard.check_with(
                    LIVE,
                    Request {
                        expires_at,
                        ..retry
                    },
                    0,
                    allow,
                    unexpected
                ),
                Err(Expired)
            );
        }
        assert_eq!(
            guard.check_with(LIVE, request(1, &borrow(&broken)), 0, allow, unexpected),
            Err(Chain(arc::Denial::ChainFailed))
        );
        assert_eq!(
            guard.check_with(LIVE, retry, 0, allow, unexpected),
            Err(Replay)
        );
        assert_eq!(
            guard.check_with(LIVE, request(2, &headers), 0, allow, pass),
            Ok(1)
        );
        for n in 2..MAX_REPLAYS {
            let mut digest = [0; 32];
            digest[..size_of::<usize>()].copy_from_slice(&n.to_be_bytes());
            guard.consume(digest, if n == 2 { 1 } else { 100 }, 0)?;
        }
        assert_eq!(guard.consume([3; 32], 10, 0), Err(Capacity));
        guard.consume([3; 32], 10, 1)?;
        assert_eq!(guard.replays.len(), MAX_REPLAYS);
        assert_eq!(guard.consume([1; 32], 10, 1), Err(Replay));
        assert_eq!(guard.consume([2; 32], 10, 1), Err(Replay));
        Ok(())
    }

    #[test]
    fn exact_security_catalog_and_one_local_unconfined_role() {
        let catalog = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let security: BTreeSet<_> = catalog
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            security,
            SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect()
        );
        let classes = BTreeSet::from([String::from("security")]);
        let mixed = BTreeSet::from([String::from("security"), String::from("audit")]);
        let grants = BTreeSet::from([String::from("mail.security")]);
        let local = Some(BINDING.tenant_id);
        let good = Some(&classes);
        let check = |scope, roles, unconfined, sod, perms: &BTreeSet<String>, global| {
            require_security(
                BINDING.tenant_id,
                scope,
                roles,
                unconfined,
                sod,
                perms,
                global,
            )
        };
        assert_eq!(check(local, 1, true, good, &grants, false), Ok(()));
        assert_eq!(check(local, 1, true, good, &security, false), Ok(()));
        for (scope, roles, unconfined, sod, global) in [
            (None, 1, true, good, false),
            (Some(2), 1, true, good, false),
            (local, 0, true, good, false),
            (local, 2, true, good, false),
            (local, 1, false, good, false),
            (local, 1, true, None, false),
            (local, 1, true, Some(&mixed), false),
            (local, 1, true, good, true),
        ] {
            assert_eq!(
                check(scope, roles, unconfined, sod, &grants, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(local, 1, true, good, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for extra in [
            "users.impersonate",
            "audit.read",
            "domains.write",
            "mail.security.extra",
        ] {
            let mut permissions = grants.clone();
            permissions.insert(extra.into());
            assert_eq!(
                check(local, 1, true, good, &permissions, false),
                Err(Forbidden)
            );
        }
    }
}
