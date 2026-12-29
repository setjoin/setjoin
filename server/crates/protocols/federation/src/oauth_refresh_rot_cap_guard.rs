//! RFC 9700 §4.14. Serialize issuance, trusted observations and rotation per
//! tenant. Resolve even spent credentials to the original binding, authenticate
//! the client and enforce the original grant and scopes upstream. Only the
//! issuer generates fresh family UUIDs and tokens. Never recycle either.
//!
//! Sample Unix seconds under the lock. Persist the transition before publishing
//! a successor, including terminal evidence on denial. Revoke the entire grant
//! on compromise. Replicas and restarts require shared durable history and
//! clock continuity. Never log inputs or expose denial distinctions to peers.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_FAMILY_SECONDS: i64 = 90 * 86_400;
pub const MAX_ROTATIONS: usize = 1024;
pub const MAX_FAMILIES_PER_TENANT: usize = 128;
pub const MAX_FAMILIES_PER_CLIENT: usize = 32;
pub const MAX_FAMILIES_PER_USER: usize = 16;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_TOKEN_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidToken,
    Ineligible,
    Expired,
    RotationLimit,
    Capacity,
    Revoked,
    Compromised,
}

/// Trusted issuance record. Generation belongs to the sealed direct user.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub family_id: [u8; 16],
    pub owner: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_rotations: usize,
    pub family_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ROTATIONS).contains(&self.max_rotations)
            || !(1..=MAX_FAMILY_SECONDS).contains(&self.family_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct LiveFamily<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
}

/// Trusted host adapter. Equality on Output must compare all 32 bytes in
/// constant time. Hash the exact decoded credential without normalization.
pub trait RefreshProvider {
    type User;
    type Output: Eq;

    fn sha256(&self, value: &str) -> Self::Output;
    fn zero(&self) -> Self::Output;
    fn require_direct_user(&self, user: &Self::User, binding: &Binding<'_>) -> bool;
}

/// Expand in the host with setjoin-authz and sha2 0.10 (digest/mac via hmac).
#[macro_export]
macro_rules! oauth_refresh_rot_cap_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::oauth_refresh_rot_cap_guard::RefreshProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Output = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn sha256(&self, value: &str) -> Self::Output {
                use ::sha2::{Digest, Sha256};
                Self::Output::new(Sha256::digest(value.as_bytes()))
            }

            fn zero(&self) -> Self::Output {
                Self::Output::new([0; 32].into())
            }

            fn require_direct_user(
                &self,
                user: &Self::User,
                binding: &$crate::oauth_refresh_rot_cap_guard::Binding<'_>,
            ) -> bool {
                user.domain_id() == Some(binding.tenant_id)
                    && user.user() == binding.owner
                    && user.generation() == binding.generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }
        }
    };
}

struct Family<D> {
    client: D,
    id: [u8; 16],
    owner: ActorId,
    generation: Generation,
    issued_at: i64,
    policy: Policy,
    current: D,
    // Every spent token shares the original exclusive family deadline. Keep
    // the whole chain even after tightening policy or observing revocation.
    retain_until: i64,
    spent: Vec<D>,
    sealed_until: Option<i64>,
    terminal: Option<Denial>,
}

impl<D: Eq> Family<D> {
    fn spent(&self, digest: &D) -> bool {
        let mut found = false;
        for previous in &self.spent {
            found |= previous == digest;
        }
        found
    }

    fn known(&self, digest: &D) -> bool {
        (&self.current == digest) | self.spent(digest)
    }

    fn observe(&mut self, state: State, reuse: bool) -> Result<(), Denial> {
        let reason = match (self.terminal, state) {
            _ if reuse => Denial::Compromised,
            (_, State::Compromised) | (Some(Denial::Compromised), _) => Denial::Compromised,
            (_, State::Revoked) | (Some(Denial::Revoked), _) => Denial::Revoked,
            (Some(reason), _) => return Err(reason),
            (None, State::Quarantined) => return Err(Denial::Ineligible),
            (None, State::Active) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn deadline(&self, policy: Policy) -> Result<i64, Denial> {
        policy.validate()?;
        if policy.max_rotations > self.policy.max_rotations
            || policy.family_seconds > self.policy.family_seconds
        {
            return Err(Denial::InvalidPolicy);
        }
        self.issued_at
            .checked_add(policy.family_seconds)
            .ok_or(Denial::InvalidTime)
    }
}

pub struct OAuthRefreshRotCapGuard<P: RefreshProvider> {
    tenant_id: i64,
    spent_per_family: usize,
    provider: P,
    families: Vec<Family<P::Output>>,
    last_now: i64,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

impl<P: RefreshProvider> OAuthRefreshRotCapGuard<P> {
    /// Independent storage quota per family. Exhaustion refuses rotation
    /// explicitly, without evicting evidence or reducing the configured policy.
    pub fn new(tenant_id: i64, spent_per_family: usize, provider: P) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_ROTATIONS).contains(&spent_per_family) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            spent_per_family,
            provider,
            families: Vec::new(),
            last_now: 0,
        })
    }

    // The issuer never assigns the same UUID to two families in one tenant.
    // Check the rest of the binding before exposing even a terminal denial.
    fn lookup(&self, binding: &Binding<'_>) -> Result<(P::Output, Option<usize>), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.generation == Generation(0)
            || binding.family_id == [0; 16]
            || !visible(binding.client_id, MAX_CLIENT_BYTES)
        {
            return Err(Denial::InvalidBinding);
        }
        let client = self.provider.sha256(binding.client_id);
        if client == self.provider.zero() {
            return Err(Denial::InvalidBinding);
        }
        for (index, family) in self.families.iter().enumerate() {
            if family.id != binding.family_id {
                continue;
            }
            if family.client != client
                || family.generation != binding.generation
                || family.owner != binding.owner
            {
                return Err(Denial::InvalidBinding);
            }
            return Ok((client, Some(index)));
        }
        Ok((client, None))
    }

    fn token(&self, raw: &str) -> Option<P::Output> {
        if !visible(raw, MAX_TOKEN_BYTES) {
            return None;
        }
        let digest = self.provider.sha256(raw);
        (digest != self.provider.zero()).then_some(digest)
    }

    fn check_time(&self, now: i64) -> Result<(), Denial> {
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    fn known(&self, token: &P::Output) -> bool {
        let mut found = false;
        for family in &self.families {
            found |= family.known(token);
        }
        found
    }

    /// Register only a fresh, authorized grant. Returns its exclusive expiry.
    pub fn issue(
        &mut self,
        binding: &Binding<'_>,
        user: &P::User,
        policy: Policy,
        initial: &str,
        now: i64,
    ) -> Result<i64, Denial> {
        let (client, existing) = self.lookup(binding)?;
        if let Some(index) = existing {
            let token = self.token(initial);
            let family = self.family(index)?;
            let reuse = token.as_ref().is_some_and(|t| family.known(t));
            family.observe(State::Active, reuse)?;
            return Err(Denial::InvalidBinding);
        }
        if !self.provider.require_direct_user(user, binding) {
            return Err(Denial::Ineligible);
        }
        policy.validate()?;
        self.check_time(now)?;
        let retain_until = now
            .checked_add(policy.family_seconds)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        let current = self.token(initial).ok_or(Denial::InvalidToken)?;
        if self.known(&current) {
            return Err(Denial::InvalidToken);
        }

        // Reclaim expired quotas, histories and seals together. Commit the
        // rollback fence before forgetting evidence, even if admission fails.
        self.last_now = now;
        self.families.retain(|f| now < f.retain_until);
        if self.families.len() >= MAX_FAMILIES_PER_TENANT
            || self.families.iter().filter(|f| f.client == client).count()
                >= MAX_FAMILIES_PER_CLIENT
            || self
                .families
                .iter()
                .filter(|f| f.owner == binding.owner)
                .count()
                >= MAX_FAMILIES_PER_USER
        {
            return Err(Denial::Capacity);
        }
        self.families.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let mut spent = Vec::new();
        spent
            .try_reserve_exact(self.spent_per_family)
            .map_err(|_| Denial::Capacity)?;
        self.families.push(Family {
            client,
            id: binding.family_id,
            owner: binding.owner,
            generation: binding.generation,
            issued_at: now,
            policy,
            current,
            retain_until,
            spent,
            sealed_until: None,
            terminal: None,
        });
        Ok(retain_until)
    }

    fn family_index(&self, binding: &Binding<'_>) -> Result<usize, Denial> {
        let (_, index) = self.lookup(binding)?;
        index.ok_or(Denial::InvalidBinding)
    }

    fn family(&mut self, index: usize) -> Result<&mut Family<P::Output>, Denial> {
        self.families.get_mut(index).ok_or(Denial::InvalidBinding)
    }

    /// Clockless trusted evidence. A denial can commit or upgrade a latch.
    pub fn observe(&mut self, binding: &Binding<'_>, state: State) -> Result<(), Denial> {
        let index = self.family_index(binding)?;
        self.family(index)?.observe(state, false)
    }

    /// Consume exactly the current token. Return the exclusive family deadline.
    pub fn rotate(
        &mut self,
        live: &LiveFamily<'_>,
        user: &P::User,
        presented: &str,
        successor: &str,
        now: i64,
    ) -> Result<i64, Denial> {
        let binding = &live.binding;
        let index = self.family_index(binding)?;
        let presented = self.token(presented);
        let successor = self.token(successor);
        let family = self.family(index)?;
        // Inspect both credentials independently. Even a malformed companion
        // or a concurrent revocation cannot mask evidence of reuse.
        let reuse = presented.as_ref().is_some_and(|t| family.spent(t))
            | successor.as_ref().is_some_and(|t| family.known(t));
        if let Err(reason) = family.observe(live.state, reuse) {
            if reason == Denial::Ineligible
                && self.provider.require_direct_user(user, binding)
                && self.check_time(now).is_ok()
                && self.family(index)?.deadline(live.policy).is_ok()
            {
                self.family(index)?.policy = live.policy;
                self.last_now = now;
            }
            return Err(reason);
        }
        let deadline = family.deadline(live.policy)?;
        let matches = presented.is_some_and(|t| t == family.current);
        if !self.provider.require_direct_user(user, binding) {
            return Err(Denial::Ineligible);
        }
        self.check_time(now)?;
        let successor = successor.ok_or(Denial::InvalidToken)?;
        if !matches || self.known(&successor) {
            return Err(Denial::InvalidToken);
        }
        let capacity = self.spent_per_family;
        let family = self.family(index)?;

        // Each successful hop contributes exactly one retained digest.
        // Policy tightening is irreversible, including at the limit itself.
        family.policy = live.policy;
        let result = if now >= deadline {
            family.terminal = Some(Denial::Expired);
            Err(Denial::Expired)
        } else if family.spent.len() >= live.policy.max_rotations {
            Err(Denial::RotationLimit)
        } else if family.sealed_until.is_some_and(|end| now < end) {
            Err(Denial::Capacity)
        } else {
            family
                .spent
                .push(std::mem::replace(&mut family.current, successor));
            if family.spent.len() == capacity {
                family.sealed_until = Some(family.retain_until);
            }
            Ok(deadline)
        };
        self.last_now = now;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_rotations: 3,
        family_seconds: 60,
    };

    struct Checks;
    type Guard = OAuthRefreshRotCapGuard<Checks>;
    type User = (Option<i64>, i64, Generation, bool);
    const USER: User = (Some(7), 1, Generation(2), true);

    impl RefreshProvider for Checks {
        type User = User;
        type Output = [u8; 32];

        fn sha256(&self, value: &str) -> Self::Output {
            if value == "zero" {
                return self.zero();
            }
            // Fixtures avoid all characters escaped by the contracts helper.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn zero(&self) -> Self::Output {
            [0; 32]
        }

        fn require_direct_user(&self, user: &User, binding: &Binding<'_>) -> bool {
            *user
                == (
                    Some(binding.tenant_id),
                    binding.owner.get(),
                    binding.generation,
                    true,
                )
        }
    }

    fn live(id: u8) -> LiveFamily<'static> {
        LiveFamily {
            binding: Binding {
                tenant_id: 7,
                client_id: "client",
                family_id: [id; 16],
                owner: ActorId::new(1).unwrap(),
                generation: Generation(2),
            },
            state: State::Active,
            policy: POLICY,
        }
    }

    fn issued(capacity: usize) -> Guard {
        let mut g = Guard::new(7, capacity, Checks).unwrap();
        assert_eq!(g.issue(&live(1).binding, &USER, POLICY, "a", 10), Ok(70));
        g
    }

    #[test]
    fn counts_only_successful_hops_and_keeps_the_first_spent_token() {
        let mut g = issued(3);
        let grant = live(1);
        assert_eq!(
            g.rotate(&grant, &USER, "unknown", "b", 11),
            Err(InvalidToken)
        );
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 11), Ok(70));
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 11), Ok(70));
        assert_eq!(g.rotate(&grant, &USER, "c", "d", 69), Ok(70));
        assert_eq!(g.rotate(&grant, &USER, "d", "e", 69), Err(RotationLimit));
        assert_eq!(g.rotate(&grant, &USER, "a", "e", 69), Err(Compromised));
        assert_eq!(g.rotate(&grant, &USER, "d", "e", 69), Err(Compromised));
    }

    #[test]
    fn exclusive_absolute_expiry_and_rollback() {
        let mut g = issued(4);
        let grant = live(1);
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 69), Ok(70));
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 68), Err(InvalidTime));
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 70), Err(Expired));
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 69), Err(Expired));
        assert_eq!(g.observe(&grant.binding, State::Revoked), Err(Revoked));
        assert_eq!(g.rotate(&grant, &USER, "a", "c", 70), Err(Compromised));
    }

    #[test]
    fn replay_beats_revocation_and_invalid_caller_policy_token_and_clock() {
        for state in [State::Active, State::Revoked, State::Quarantined] {
            let mut g = issued(1);
            let mut grant = live(1);
            assert_eq!(g.rotate(&grant, &USER, "a", "b", 12), Ok(70));
            grant.state = state;
            grant.policy.max_rotations = 0;
            let ineligible = (None, 1, Generation(2), false);
            assert_eq!(g.rotate(&grant, &ineligible, "a", "", -1), Err(Compromised));
            assert_eq!(g.last_now, 12);
            assert_eq!(g.observe(&grant.binding, State::Revoked), Err(Compromised));
            assert_eq!(g.rotate(&live(1), &USER, "b", "c", 13), Err(Compromised));
        }
    }

    #[test]
    fn clockless_observations_upgrade_but_never_reopen_a_family() {
        let mut g = issued(3);
        let mut grant = live(1);
        assert_eq!(
            g.observe(&grant.binding, State::Quarantined),
            Err(Ineligible)
        );
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 12), Ok(70));
        grant.state = State::Revoked;
        grant.policy.family_seconds = i64::MAX;
        assert_eq!(g.rotate(&grant, &USER, "", "zero", i64::MAX), Err(Revoked));
        assert_eq!(g.rotate(&live(1), &USER, "b", "c", -1), Err(Revoked));
        assert_eq!(
            g.observe(&grant.binding, State::Compromised),
            Err(Compromised)
        );
        assert_eq!(g.observe(&grant.binding, State::Active), Err(Compromised));
        assert_eq!(g.last_now, 12);
    }

    #[test]
    fn successor_cannot_repeat_the_current_or_any_earlier_token() {
        for duplicate in ["a", "b"] {
            let mut g = issued(3);
            let grant = live(1);
            assert_eq!(g.rotate(&grant, &USER, "a", "b", 12), Ok(70));
            assert_eq!(
                g.rotate(&grant, &USER, "b", duplicate, 13),
                Err(Compromised)
            );
            assert_eq!(g.observe(&grant.binding, State::Active), Err(Compromised));
        }
    }

    #[test]
    fn exact_binding_precedes_all_latches() {
        let mut g = issued(3);
        let grant = live(1);
        let b = grant.binding;
        let wrong = [
            Binding { tenant_id: 8, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(3),
                ..b
            },
            Binding {
                owner: ActorId::new(2).unwrap(),
                ..b
            },
            Binding {
                family_id: [2; 16],
                ..b
            },
            Binding {
                client_id: "Client",
                ..b
            },
        ];
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 11), Ok(70));
        for binding in wrong {
            let forged = LiveFamily {
                binding,
                state: State::Revoked,
                ..grant
            };
            assert_eq!(g.rotate(&forged, &USER, "a", "c", -1), Err(InvalidBinding));
        }
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 12), Ok(70));
        assert_eq!(g.observe(&b, State::Revoked), Err(Revoked));
        for binding in wrong {
            assert_eq!(g.observe(&binding, State::Compromised), Err(InvalidBinding));
        }
        assert_eq!(g.observe(&b, State::Active), Err(Revoked));
    }

    #[test]
    fn require_direct_user_at_issue_and_rotation() {
        let mut g = issued(4);
        for user in [
            (None, 1, Generation(2), true),
            (Some(8), 1, Generation(2), true),
            (Some(7), 2, Generation(2), true),
            (Some(7), 1, Generation(3), true),
            (Some(7), 1, Generation(2), false),
        ] {
            assert_eq!(
                g.issue(&live(2).binding, &user, POLICY, "b", 30),
                Err(Ineligible)
            );
            assert_eq!(g.rotate(&live(1), &user, "a", "b", 30), Err(Ineligible));
        }
        assert_eq!(g.rotate(&live(1), &USER, "a", "b", 11), Ok(70));
    }

    #[test]
    fn reject_malformed_bindings_and_credentials_without_consuming() {
        let mut g = issued(3);
        let grant = live(1);
        let b = live(2).binding;
        for binding in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                family_id: [0; 16],
                ..b
            },
            Binding {
                client_id: "zero",
                ..b
            },
            Binding { tenant_id: 0, ..b },
        ] {
            assert_eq!(
                g.issue(&binding, &USER, POLICY, "b", 50),
                Err(InvalidBinding)
            );
        }
        for raw in [
            "",
            "a b",
            "a\u{c}",
            "a\u{85}",
            "a\u{3164}",
            "a\u{e0100}",
            "zero",
            &"x".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            let binding = Binding {
                client_id: raw,
                ..b
            };
            assert_eq!(
                g.issue(&binding, &USER, POLICY, "b", 50),
                Err(InvalidBinding)
            );
            assert_eq!(g.issue(&b, &USER, POLICY, raw, 50), Err(InvalidToken));
            assert_eq!(g.rotate(&grant, &USER, raw, "b", 50), Err(InvalidToken));
            assert_eq!(g.rotate(&grant, &USER, "a", raw, 50), Err(InvalidToken));
        }
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 11), Ok(70));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_advance_time_or_consume_history() {
        let mut g = issued(4);
        let b = live(2).binding;
        for policy in [
            Policy {
                family_seconds: 0,
                ..POLICY
            },
            Policy {
                family_seconds: MAX_FAMILY_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_rotations: 0,
                ..POLICY
            },
            Policy {
                max_rotations: MAX_ROTATIONS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(g.issue(&b, &USER, policy, "b", 100), Err(InvalidPolicy));
            let grant = LiveFamily { policy, ..live(1) };
            assert_eq!(g.rotate(&grant, &USER, "a", "b", 100), Err(InvalidPolicy));
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(g.issue(&b, &USER, POLICY, "b", now), Err(InvalidTime));
            assert_eq!(g.rotate(&live(1), &USER, "a", "b", now), Err(InvalidTime));
        }
        assert_eq!(
            g.issue(&b, &USER, POLICY, "b", MAX_UNIX_SECONDS),
            Err(InvalidTime)
        );
        assert_eq!(g.last_now, 10);
        assert_eq!(g.rotate(&live(1), &USER, "a", "b", 10), Ok(70));
    }

    #[test]
    fn quarantine_preserves_lower_rotation_cap_without_rotating() {
        let mut g = issued(3);
        let mut strict = live(1);
        strict.policy.max_rotations = 1;
        let paused = LiveFamily {
            state: State::Quarantined,
            ..strict
        };
        assert_eq!(g.rotate(&paused, &USER, "a", "b", 11), Err(Ineligible));
        assert_eq!(g.rotate(&strict, &USER, "a", "b", 10), Err(InvalidTime));
        assert_eq!(g.rotate(&live(1), &USER, "a", "b", 12), Err(InvalidPolicy));
        assert_eq!(g.rotate(&strict, &USER, "a", "b", 12), Ok(70));
        assert_eq!(g.rotate(&strict, &USER, "b", "c", 13), Err(RotationLimit));
    }

    #[test]
    fn policy_can_only_tighten_from_original_issue_time() {
        let mut g = issued(3);
        let mut grant = live(1);
        grant.policy.family_seconds = 30;
        grant.policy.max_rotations = 1;
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 25), Ok(40));
        for policy in [
            Policy {
                family_seconds: 31,
                ..grant.policy
            },
            Policy {
                max_rotations: 2,
                ..grant.policy
            },
        ] {
            let looser = LiveFamily { policy, ..grant };
            assert_eq!(g.rotate(&looser, &USER, "b", "c", 55), Err(InvalidPolicy));
        }
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 26), Err(RotationLimit));
        assert_eq!(g.rotate(&grant, &USER, "b", "c", 40), Err(Expired));
    }

    #[test]
    fn cache_seals_only_one_family_and_expires_with_its_history() {
        let mut g = issued(1);
        let first = live(1);
        let second = live(2);
        assert_eq!(g.rotate(&first, &USER, "a", "b", 11), Ok(70));
        assert_eq!(g.families[0].sealed_until, Some(70));
        assert_eq!(g.rotate(&first, &USER, "b", "c", 12), Err(Capacity));
        assert_eq!(g.issue(&second.binding, &USER, POLICY, "c", 15), Ok(75));
        assert_eq!(g.rotate(&second, &USER, "a", "d", 16), Err(InvalidToken));
        assert_eq!(g.rotate(&first, &USER, "a", "d", 17), Err(Compromised));
        assert_eq!(g.rotate(&second, &USER, "c", "d", 18), Ok(75));
        assert_eq!(g.issue(&live(3).binding, &USER, POLICY, "e", 70), Ok(130));
        assert_eq!(g.families.len(), 2);
        assert_eq!(
            g.observe(&first.binding, State::Active),
            Err(InvalidBinding)
        );
        assert_eq!(g.rotate(&second, &USER, "d", "f", 69), Err(InvalidTime));
        assert_eq!(g.rotate(&second, &USER, "c", "f", 70), Err(Compromised));
        assert_eq!(g.rotate(&live(3), &USER, "e", "f", 70), Ok(130));
    }

    #[test]
    fn fresh_grants_and_successors_cannot_collide_across_families() {
        let mut g = issued(4);
        let second = live(2);
        assert_eq!(g.rotate(&live(1), &USER, "a", "b", 11), Ok(70));
        assert_eq!(
            g.issue(&live(1).binding, &USER, POLICY, "c", 12),
            Err(InvalidBinding)
        );
        for duplicate in ["a", "b"] {
            assert_eq!(
                g.issue(&second.binding, &USER, POLICY, duplicate, 12),
                Err(InvalidToken)
            );
        }
        assert_eq!(g.issue(&second.binding, &USER, POLICY, "c", 12), Ok(72));
        for duplicate in ["a", "b"] {
            assert_eq!(
                g.rotate(&second, &USER, "c", duplicate, 13),
                Err(InvalidToken)
            );
        }
        assert_eq!(g.rotate(&second, &USER, "c", "d", 13), Ok(72));
        assert_eq!(g.rotate(&live(1), &USER, "b", "e", 14), Ok(70));
    }

    #[test]
    fn reissuing_a_spent_token_upgrades_only_the_matching_latch() {
        let mut g = issued(4);
        let grant = live(1);
        assert_eq!(g.rotate(&grant, &USER, "a", "b", 11), Ok(70));
        assert_eq!(g.observe(&grant.binding, State::Revoked), Err(Revoked));
        let wrong = Binding {
            client_id: "different",
            ..grant.binding
        };
        assert_eq!(g.issue(&wrong, &USER, POLICY, "a", -1), Err(InvalidBinding));
        assert_eq!(
            g.issue(&grant.binding, &USER, POLICY, "c", -1),
            Err(Revoked)
        );
        assert_eq!(
            g.issue(&grant.binding, &USER, POLICY, "a", -1),
            Err(Compromised)
        );
        assert_eq!(g.observe(&grant.binding, State::Active), Err(Compromised));
    }

    #[test]
    fn client_and_tenant_quotas_are_independent_and_reusable() {
        let mut g = Guard::new(7, 1, Checks).unwrap();
        let issue = |g: &mut Guard, i: usize, client: usize, now| {
            let client_id = format!("client-{client}");
            let owner = i64::try_from(i).unwrap();
            let b = Binding {
                client_id: &client_id,
                owner: ActorId::new(owner).unwrap(),
                ..live(u8::try_from(i).unwrap()).binding
            };
            let user = (Some(7), owner, Generation(2), true);
            g.issue(&b, &user, POLICY, &i.to_string(), now)
        };
        for i in 1..=MAX_FAMILIES_PER_TENANT {
            if i == MAX_FAMILIES_PER_CLIENT + 1 {
                assert_eq!(issue(&mut g, i, 0, 0), Err(Capacity));
            }
            assert_eq!(
                issue(&mut g, i, (i - 1) / MAX_FAMILIES_PER_CLIENT, 0),
                Ok(60)
            );
        }
        let next = MAX_FAMILIES_PER_TENANT + 1;
        assert_eq!(issue(&mut g, next, next, 59), Err(Capacity));
        assert_eq!(issue(&mut g, next, 0, 60), Ok(120));
        assert_eq!(g.families.len(), 1);
    }

    #[test]
    fn quotas_are_bounded_and_reclaim_terminal_families() {
        for capacity in [0, MAX_ROTATIONS + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(7, capacity, Checks),
                Err(InvalidPolicy)
            ));
        }
        let mut g = Guard::new(7, MAX_ROTATIONS, Checks).unwrap();
        let policy = Policy {
            max_rotations: MAX_ROTATIONS,
            family_seconds: MAX_FAMILY_SECONDS,
        };
        for i in 1..=MAX_FAMILIES_PER_USER {
            let b = live(u8::try_from(i).unwrap()).binding;
            assert_eq!(
                g.issue(&b, &USER, policy, &i.to_string(), 0),
                Ok(MAX_FAMILY_SECONDS)
            );
            assert_eq!(g.observe(&b, State::Revoked), Err(Revoked));
        }
        let fresh = live(100).binding;
        assert_eq!(g.issue(&fresh, &USER, POLICY, "fresh", 1), Err(Capacity));
        let other = Binding {
            owner: ActorId::new(2).unwrap(),
            ..fresh
        };
        let user = (Some(7), 2, Generation(2), true);
        assert_eq!(g.issue(&other, &user, POLICY, "other", 1), Ok(61));
        assert_eq!(
            g.issue(
                &live(101).binding,
                &USER,
                POLICY,
                "fresh",
                MAX_FAMILY_SECONDS
            ),
            Ok(MAX_FAMILY_SECONDS + 60)
        );
        assert_eq!(g.families.len(), 1);
    }
}
