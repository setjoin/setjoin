//! OAuth 2.1 rotating refresh tokens (RFC 9700 section 4.14).
//!
//! Serialize one guard per tenant. Resolve even spent tokens to their original
//! grant, verify sender proof and client authentication, and enforce authorized
//! scope and resource subsets upstream. Only the issuer may allocate fresh
//! family IDs and credentials. Never recycle them or issue on a lookup miss.
//!
//! Sample trusted Unix seconds under the lock. Commit history, clock and
//! terminal evidence across replicas and restarts before releasing tokens,
//! including changes on denial. Revoke derived access tokens on compromise
//! or revocation. Never log inputs or return internal denials to a peer.
#![forbid(unsafe_code)]

pub use super::oauth_refresh_rot_cap_guard::{
    Binding as Grant, Policy, RefreshProvider, State, MAX_FAMILIES_PER_CLIENT,
    MAX_FAMILIES_PER_TENANT, MAX_FAMILIES_PER_USER, MAX_FAMILY_SECONDS, MAX_ROTATIONS,
};
use setjoin_contracts::ids::{ActorId, Generation};

const MAX_CLIENT_BYTES: usize = 256;
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidToken,
    Ineligible,
    Quarantined,
    Revoked,
    Compromised,
    Expired,
    RotationLimit,
    Capacity,
}

/// The grant pins tenant, client, family, owner and sealed user generation.
/// Supply the SHA-256 thumbprint of the verified sender key.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub grant: Grant<'a>,
    pub key_sha256: [u8; 32],
}

/// Authoritative facts independent of the request.
#[derive(Clone, Copy)]
pub struct LiveFamily<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
}

pub struct Rotation<'a> {
    pub binding: Binding<'a>,
    pub presented: &'a str,
    /// Fresh issuer-generated credential, held back until commit.
    pub successor: &'a str,
}

/// Use the host adapter below for constant-time equality on all digests.
pub trait ReuseProvider: RefreshProvider {
    fn thumbprint(&self, sha256: [u8; 32]) -> Self::Output;
}

/// Expand in the host with setjoin-authz and sha2 0.10 (digest/mac via hmac).
#[macro_export]
macro_rules! oauth_refresh_reuse_ban_provider {
    ($name:ident) => {
        $crate::oauth_refresh_rot_cap_provider!($name);

        impl $crate::oauth_refresh_reuse_ban_guard::ReuseProvider for $name {
            fn thumbprint(&self, sha256: [u8; 32]) -> Self::Output {
                ::sha2::digest::CtOutput::<::sha2::Sha256>::new(sha256.into())
            }
        }
    };
}

struct Pins<D> {
    id: [u8; 16],
    owner: ActorId,
    generation: Generation,
    client: D,
    key: D,
}

impl<D: Eq> Pins<D> {
    fn matches(&self, other: &Self) -> bool {
        self.id == other.id
            && self.owner == other.owner
            && self.generation == other.generation
            && ((self.client == other.client) & (self.key == other.key))
    }
}

struct Family<D> {
    pins: Pins<D>,
    issued_at: i64,
    // Keep the entire chain until the original deadline even after tightening.
    retain_until: i64,
    held_floor: Policy,
    terminal: Option<Denial>,
    current: D,
    spent: Vec<D>,
}

impl<D: Eq> Family<D> {
    fn spent(&self, digest: &D) -> bool {
        let mut found = false;
        for prior in &self.spent {
            found |= prior == digest;
        }
        found
    }

    fn known(&self, digest: &D) -> bool {
        (&self.current == digest) | self.spent(digest)
    }

    // Terminal evidence always wins, even over earlier expiry or revocation.
    fn observe(&mut self, state: State, reuse: bool) -> Result<(), Denial> {
        if reuse || matches!(state, State::Compromised) {
            self.terminal = Some(Denial::Compromised);
        } else if matches!(state, State::Revoked) && self.terminal != Some(Denial::Compromised) {
            self.terminal = Some(Denial::Revoked);
        }
        self.terminal.map_or(Ok(()), Err)
    }
}

pub struct OAuthRefreshReuseBanGuard<P: ReuseProvider> {
    tenant_id: i64,
    history_per_family: usize,
    provider: P,
    last_now: i64,
    families: Vec<Family<P::Output>>,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn deadline(start: i64, policy: Policy, ceiling: Policy) -> Result<i64, Denial> {
    if !(1..=ceiling.max_rotations).contains(&policy.max_rotations)
        || !(1..=ceiling.family_seconds).contains(&policy.family_seconds)
    {
        return Err(Denial::InvalidPolicy);
    }
    start
        .checked_add(policy.family_seconds)
        .filter(|end| *end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

impl<P: ReuseProvider> OAuthRefreshReuseBanGuard<P> {
    pub fn new(tenant_id: i64, history_per_family: usize, provider: P) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_ROTATIONS).contains(&history_per_family) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            history_per_family,
            provider,
            last_now: 0,
            families: Vec::new(),
        })
    }

    fn pins(&self, binding: &Binding<'_>) -> Result<Pins<P::Output>, Denial> {
        let grant = binding.grant;
        if grant.tenant_id != self.tenant_id
            || grant.family_id == [0; 16]
            || grant.generation == Generation(0)
            || !visible(grant.client_id, MAX_CLIENT_BYTES)
        {
            return Err(Denial::InvalidBinding);
        }
        let client = self.provider.sha256(grant.client_id);
        let key = self.provider.thumbprint(binding.key_sha256);
        let zero = self.provider.zero();
        if (client == zero) | (key == zero) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Pins {
            id: grant.family_id,
            owner: grant.owner,
            generation: grant.generation,
            client,
            key,
        })
    }

    fn lookup(&self, pins: &Pins<P::Output>) -> Result<Option<usize>, Denial> {
        for (index, family) in self.families.iter().enumerate() {
            if family.pins.id == pins.id {
                if !family.pins.matches(pins) {
                    return Err(Denial::InvalidBinding);
                }
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    fn family(&mut self, index: usize) -> Result<&mut Family<P::Output>, Denial> {
        self.families.get_mut(index).ok_or(Denial::InvalidBinding)
    }

    fn token(&self, value: &str) -> Option<P::Output> {
        if !visible(value, MAX_TOKEN_BYTES) {
            return None;
        }
        let digest = self.provider.sha256(value);
        (digest != self.provider.zero()).then_some(digest)
    }

    fn known(&self, digest: &P::Output) -> bool {
        let mut found = false;
        for family in &self.families {
            found |= family.known(digest);
        }
        found
    }

    fn authorize(&self, live: &LiveFamily<'_>, user: &P::User) -> Result<(), Denial> {
        if !self.provider.require_direct_user(user, &live.binding.grant) {
            return Err(Denial::Ineligible);
        }
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    fn check_time(&self, now: i64) -> Result<(), Denial> {
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    /// Import trusted terminal evidence without a clock or principal.
    /// Active and quarantined observations only query the terminal latch.
    pub fn observe(&mut self, binding: &Binding<'_>, state: State) -> Result<(), Denial> {
        let pins = self.pins(binding)?;
        let index = self.lookup(&pins)?.ok_or(Denial::InvalidBinding)?;
        self.family(index)?.observe(state, false)
    }

    /// Register a fresh family once. Returns the exclusive absolute expiry.
    pub fn issue(
        &mut self,
        live: &LiveFamily<'_>,
        user: &P::User,
        initial: &str,
        now: i64,
    ) -> Result<i64, Denial> {
        let pins = self.pins(&live.binding)?;
        if let Some(index) = self.lookup(&pins)? {
            let token = self.token(initial);
            let family = self.family(index)?;
            let reuse = token.as_ref().is_some_and(|d| family.known(d));
            family.observe(live.state, reuse)?;
            self.authorize(live, user)?;
            return Err(Denial::InvalidBinding);
        }
        match live.state {
            State::Compromised => return Err(Denial::Compromised),
            State::Revoked => return Err(Denial::Revoked),
            State::Active | State::Quarantined => {}
        }
        self.authorize(live, user)?;
        let ceiling = Policy {
            max_rotations: MAX_ROTATIONS,
            family_seconds: MAX_FAMILY_SECONDS,
        };
        let retain_until = deadline(now, live.policy, ceiling)?;
        self.check_time(now)?;
        let current = self.token(initial).ok_or(Denial::InvalidToken)?;
        if self.known(&current) {
            return Err(Denial::InvalidToken);
        }

        // Fence rollback before reclaiming expired histories and their slots.
        self.last_now = now;
        self.families.retain(|family| now < family.retain_until);
        if self.families.len() >= MAX_FAMILIES_PER_TENANT
            || self
                .families
                .iter()
                .filter(|f| f.pins.client == pins.client)
                .count()
                >= MAX_FAMILIES_PER_CLIENT
            || self
                .families
                .iter()
                .filter(|f| f.pins.owner == pins.owner)
                .count()
                >= MAX_FAMILIES_PER_USER
        {
            return Err(Denial::Capacity);
        }
        self.families.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.families.push(Family {
            pins,
            issued_at: now,
            retain_until,
            held_floor: live.policy,
            terminal: None,
            current,
            spent: Vec::new(),
        });
        Ok(retain_until)
    }

    /// Consume the current credential exactly once. Even a malformed companion
    /// credential, revocation or clock failure cannot mask a matching replay.
    pub fn rotate(
        &mut self,
        live: &LiveFamily<'_>,
        user: &P::User,
        request: &Rotation<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        let pins = self.pins(&request.binding)?;
        if !pins.matches(&self.pins(&live.binding)?) {
            return Err(Denial::InvalidBinding);
        }
        let index = self.lookup(&pins)?.ok_or(Denial::InvalidBinding)?;
        let presented = self.token(request.presented);
        let successor = self.token(request.successor);
        let family = self.family(index)?;
        let reuse = presented.as_ref().is_some_and(|d| family.spent(d))
            | successor.as_ref().is_some_and(|d| family.known(d));
        family.observe(live.state, reuse)?;
        let expires = deadline(family.issued_at, live.policy, family.held_floor);
        if let Err(reason) = self.authorize(live, user) {
            if reason == Denial::Quarantined && expires.is_ok() && self.check_time(now).is_ok() {
                self.family(index)?.held_floor = live.policy;
                self.last_now = now;
            }
            return Err(reason);
        }
        self.check_time(now)?;
        let expires = expires?;
        let family = self.family(index)?;
        // A valid authority snapshot tightens the original lease even when
        // the credential exchange fails. Invalid inputs never spend a token.
        family.held_floor = live.policy;
        let current = presented.is_some_and(|d| d == family.current);
        let successor = successor.ok_or(Denial::InvalidToken)?;
        if !current || self.known(&successor) {
            return Err(Denial::InvalidToken);
        }

        self.last_now = now;
        let capacity = self.history_per_family;
        let family = self.family(index)?;
        if now >= expires {
            family.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if family.spent.len() >= live.policy.max_rotations {
            return Err(Denial::RotationLimit);
        }
        if family.spent.len() >= capacity {
            return Err(Denial::Capacity);
        }
        family.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        family
            .spent
            .push(std::mem::replace(&mut family.current, successor));
        Ok(expires)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    struct Checks;
    type Guard = OAuthRefreshReuseBanGuard<Checks>;
    type User = (Option<i64>, i64, Generation, bool);
    const USER: User = (Some(7), 1, Generation(3), true);
    const POLICY: Policy = Policy {
        family_seconds: 60,
        max_rotations: 3,
    };

    impl RefreshProvider for Checks {
        type User = User;
        type Output = [u8; 32];

        fn require_direct_user(&self, user: &User, grant: &Grant<'_>) -> bool {
            *user
                == (
                    Some(grant.tenant_id),
                    grant.owner.get(),
                    grant.generation,
                    true,
                )
        }

        fn sha256(&self, value: &str) -> Self::Output {
            if value == "zero" {
                return self.zero();
            }
            // The ASCII fixtures contain no characters escaped by this helper.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn zero(&self) -> Self::Output {
            [0; 32]
        }
    }

    impl ReuseProvider for Checks {
        fn thumbprint(&self, sha256: [u8; 32]) -> Self::Output {
            sha256
        }
    }

    fn live(id: u8) -> LiveFamily<'static> {
        LiveFamily {
            binding: Binding {
                grant: Grant {
                    tenant_id: 7,
                    owner: ActorId::new(1).unwrap(),
                    generation: Generation(3),
                    client_id: "client",
                    family_id: [id; 16],
                },
                key_sha256: [9; 32],
            },
            state: State::Active,
            policy: POLICY,
        }
    }

    fn request<'a>(id: u8, presented: &'a str, successor: &'a str) -> Rotation<'a> {
        Rotation {
            binding: live(id).binding,
            presented,
            successor,
        }
    }

    fn issued(capacity: usize) -> Guard {
        let mut guard = Guard::new(7, capacity, Checks).unwrap();
        assert_eq!(guard.issue(&live(1), &USER, "a", 10), Ok(70));
        guard
    }

    #[test]
    fn every_spent_token_bans_the_active_descendant_even_at_the_limit() {
        for spent in ["a", "b", "c"] {
            let mut g = issued(3);
            let family = live(1);
            for (from, to) in [("a", "b"), ("b", "c"), ("c", "d")] {
                assert_eq!(g.rotate(&family, &USER, &request(1, from, to), 11), Ok(70));
            }
            let current = request(1, "d", "e");
            assert_eq!(g.rotate(&family, &USER, &current, 12), Err(RotationLimit));
            assert_eq!(
                g.rotate(&family, &USER, &request(1, spent, ""), 12),
                Err(Compromised)
            );
            assert_eq!(g.rotate(&family, &USER, &current, 12), Err(Compromised));
            assert_eq!(g.observe(&family.binding, State::Active), Err(Compromised));
        }
    }

    #[test]
    fn replay_upgrades_revocation_despite_invalid_actor_policy_clock_or_companion() {
        for state in [State::Active, State::Revoked, State::Quarantined] {
            for replay in [
                request(1, "a", "zero"),
                request(1, "", "a"),
                request(1, "b", "b"),
            ] {
                let mut g = issued(2);
                let mut f = live(1);
                assert_eq!(g.rotate(&f, &USER, &request(1, "a", "b"), 11), Ok(70));
                assert_eq!(g.observe(&f.binding, State::Revoked), Err(Revoked));
                f.state = state;
                f.policy.family_seconds = 0;
                let foreign = (None, 1, Generation(3), false);
                assert_eq!(g.rotate(&f, &foreign, &replay, i64::MAX), Err(Compromised));
                assert_eq!(g.observe(&f.binding, State::Revoked), Err(Compromised));
                assert_eq!(
                    g.rotate(&live(1), &USER, &request(1, "b", "c"), 12),
                    Err(Compromised)
                );
                assert_eq!(g.last_now, 11);
            }
        }
    }

    #[test]
    fn request_live_and_stored_pins_must_agree_before_any_state_or_replay() {
        let mut g = issued(2);
        let mut f = live(1);
        let b = f.binding;
        let grant = b.grant;
        assert_eq!(g.rotate(&f, &USER, &request(1, "a", "b"), 11), Ok(70));
        let wrong = [
            Grant {
                tenant_id: 8,
                ..grant
            },
            Grant {
                owner: ActorId::new(2).unwrap(),
                ..grant
            },
            Grant {
                generation: Generation(0),
                ..grant
            },
            Grant {
                generation: Generation(4),
                ..grant
            },
            Grant {
                client_id: "Client",
                ..grant
            },
            Grant {
                client_id: "zero",
                ..grant
            },
            Grant {
                family_id: [0; 16],
                ..grant
            },
            Grant {
                family_id: [2; 16],
                ..grant
            },
        ];
        for state in [State::Quarantined, State::Compromised, State::Active] {
            f.state = state;
            for binding in wrong
                .map(|grant| Binding { grant, ..b })
                .into_iter()
                .chain([
                    Binding {
                        key_sha256: [0; 32],
                        ..b
                    },
                    Binding {
                        key_sha256: [8; 32],
                        ..b
                    },
                ])
            {
                let other = LiveFamily { binding, ..f };
                let replay = request(1, "a", "c");
                let forged = Rotation { binding, ..replay };
                assert_eq!(g.rotate(&f, &USER, &forged, -1), Err(InvalidBinding));
                assert_eq!(g.rotate(&other, &USER, &replay, -1), Err(InvalidBinding));
                assert_eq!(g.rotate(&other, &USER, &forged, -1), Err(InvalidBinding));
                assert_eq!(g.observe(&binding, State::Compromised), Err(InvalidBinding));
            }
            if matches!(state, State::Compromised) {
                assert_eq!(g.observe(&b, State::Active), Ok(()));
                assert_eq!(g.observe(&b, State::Revoked), Err(Revoked));
            }
        }
        assert_eq!(g.observe(&b, State::Active), Err(Revoked));
        assert_eq!(g.observe(&b, State::Compromised), Err(Compromised));
        assert_eq!(g.observe(&b, State::Revoked), Err(Compromised));
    }

    #[test]
    fn terminal_evidence_precedes_authorization_which_precedes_quarantine_and_validation() {
        let mut g = issued(2);
        let mut f = live(1);
        let malformed = request(1, "", "zero");
        f.policy.max_rotations = 0;
        for state in [State::Active, State::Quarantined] {
            f.state = state;
            let fresh = LiveFamily {
                binding: live(2).binding,
                ..f
            };
            for user in [
                (None, 1, Generation(3), true),
                (Some(8), 1, Generation(3), true),
                (Some(7), 2, Generation(3), true),
                (Some(7), 1, Generation(4), true),
                (Some(7), 1, Generation(3), false),
            ] {
                assert_eq!(g.issue(&fresh, &user, "", -1), Err(Ineligible));
                assert_eq!(g.rotate(&f, &user, &malformed, -1), Err(Ineligible));
            }
        }
        assert_eq!(g.rotate(&f, &USER, &malformed, -1), Err(Quarantined));
        assert_eq!(g.rotate(&live(1), &USER, &request(1, "a", "b"), 11), Ok(70));
        f.state = State::Revoked;
        let denied = (None, 0, Generation(0), false);
        assert_eq!(g.rotate(&f, &denied, &malformed, -1), Err(Revoked));
        assert_eq!(
            g.rotate(&live(1), &USER, &request(1, "b", "c"), 12),
            Err(Revoked)
        );
        assert_eq!(g.issue(&live(1), &denied, "a", -1), Err(Compromised));
        assert_eq!(g.last_now, 11);
    }

    #[test]
    fn invalid_limits_and_clocks_cannot_tighten_or_advance_a_family() {
        assert!(matches!(Guard::new(0, 1, Checks), Err(InvalidBinding)));
        for limit in [0, MAX_ROTATIONS + 1, usize::MAX] {
            assert!(matches!(Guard::new(7, limit, Checks), Err(InvalidPolicy)));
        }
        let mut g = issued(2);
        let first = request(1, "a", "b");
        for policy in [
            Policy {
                max_rotations: 0,
                family_seconds: 1,
            },
            Policy {
                max_rotations: MAX_ROTATIONS + 1,
                family_seconds: 1,
            },
            Policy {
                max_rotations: 1,
                family_seconds: 0,
            },
            Policy {
                max_rotations: 1,
                family_seconds: MAX_FAMILY_SECONDS + 1,
            },
            Policy {
                max_rotations: 1,
                family_seconds: i64::MAX,
            },
        ] {
            let f = LiveFamily { policy, ..live(1) };
            let fresh = LiveFamily { policy, ..live(2) };
            assert_eq!(g.issue(&fresh, &USER, "c", 100), Err(InvalidPolicy));
            assert_eq!(g.rotate(&f, &USER, &first, 100), Err(InvalidPolicy));
        }
        let strict = Policy {
            max_rotations: 1,
            family_seconds: 1,
        };
        for now in [-1, 9, i64::MAX] {
            let f = LiveFamily {
                policy: strict,
                ..live(1)
            };
            assert_eq!(g.issue(&live(2), &USER, "c", now), Err(InvalidTime));
            assert_eq!(g.rotate(&f, &USER, &first, now), Err(InvalidTime));
        }
        assert_eq!(
            g.issue(&live(2), &USER, "c", MAX_UNIX_SECONDS),
            Err(InvalidTime)
        );
        assert_eq!(g.last_now, 10);
        assert_eq!(g.rotate(&live(1), &USER, &first, 10), Ok(70));
    }

    #[test]
    fn quarantine_preserves_shorter_family_lifetime_without_rotating() {
        let mut g = issued(2);
        let mut strict = live(1);
        strict.policy.family_seconds = 20;
        let paused = LiveFamily {
            state: State::Quarantined,
            ..strict
        };
        let first = request(1, "a", "b");
        assert_eq!(g.rotate(&paused, &USER, &first, 11), Err(Quarantined));
        assert_eq!(g.rotate(&strict, &USER, &first, 10), Err(InvalidTime));
        assert_eq!(g.rotate(&live(1), &USER, &first, 12), Err(InvalidPolicy));
        assert_eq!(g.rotate(&strict, &USER, &first, 12), Ok(30));
    }

    #[test]
    fn valid_tightening_survives_a_failed_exchange_without_consuming_a_rotation() {
        let mut g = issued(2);
        let mut strict = live(1);
        strict.policy.family_seconds = 20;
        strict.policy.max_rotations = 1;
        assert_eq!(
            g.rotate(&strict, &USER, &request(1, "a", ""), 11),
            Err(InvalidToken)
        );
        let first = request(1, "a", "b");
        assert_eq!(g.rotate(&live(1), &USER, &first, 11), Err(InvalidPolicy));
        assert_eq!(g.rotate(&strict, &USER, &first, 11), Ok(30));
    }

    #[test]
    fn tightening_is_absolute_and_never_shortens_replay_retention() {
        let mut g = issued(3);
        let mut f = live(1);
        f.policy = Policy {
            max_rotations: 1,
            family_seconds: 20,
        };
        assert_eq!(g.rotate(&f, &USER, &request(1, "a", "b"), 25), Ok(30));
        let next = request(1, "b", "c");
        for policy in [
            Policy {
                max_rotations: 2,
                ..f.policy
            },
            Policy {
                family_seconds: 21,
                ..f.policy
            },
        ] {
            let loose = LiveFamily { policy, ..f };
            assert_eq!(g.rotate(&loose, &USER, &next, 50), Err(InvalidPolicy));
        }
        assert_eq!(g.rotate(&f, &USER, &next, 24), Err(InvalidTime));
        assert_eq!(g.rotate(&f, &USER, &next, 29), Err(RotationLimit));
        assert_eq!(g.rotate(&f, &USER, &next, 30), Err(Expired));
        assert_eq!(g.issue(&live(2), &USER, "c", 69), Ok(129));
        assert_eq!(g.rotate(&live(1), &USER, &next, 29), Err(Expired));
        assert_eq!(
            g.rotate(&f, &USER, &request(1, "a", "d"), 69),
            Err(Compromised)
        );
        assert_eq!(g.issue(&live(3), &USER, "d", 70), Ok(130));
        assert_eq!(g.observe(&f.binding, State::Active), Err(InvalidBinding));
        assert_eq!(g.rotate(&f, &USER, &next, 29), Err(InvalidBinding));
        assert_eq!(
            g.rotate(&live(2), &USER, &request(2, "c", "e"), 69),
            Err(InvalidTime)
        );
    }

    #[test]
    fn replay_invalidates_a_usable_successor_only_for_the_bound_client_and_key() {
        let mut g = issued(3);
        let first = live(1);
        let mut other = live(2);
        other.binding.grant.client_id = "other";
        other.binding.key_sha256 = [8; 32];
        assert_eq!(g.issue(&other, &USER, "x", 10), Ok(70));
        let initial = request(1, "a", "b");
        assert_eq!(g.rotate(&first, &USER, &initial, 11), Ok(70));
        let revoked = LiveFamily {
            state: State::Revoked,
            ..other
        };
        let replay = request(1, "a", "c");
        assert_eq!(g.rotate(&revoked, &USER, &replay, 12), Err(InvalidBinding));
        assert_eq!(g.observe(&first.binding, State::Active), Ok(()));
        assert_eq!(g.rotate(&first, &USER, &replay, 12), Err(Compromised));
        let next = request(1, "b", "c");
        assert_eq!(g.rotate(&first, &USER, &next, 13), Err(Compromised));
        let independent = Rotation {
            binding: other.binding,
            presented: "x",
            successor: "y",
        };
        assert_eq!(g.rotate(&other, &USER, &independent, 13), Ok(70));
    }

    #[test]
    fn capacity_replay_and_digest_collisions_are_isolated() {
        let mut g = issued(1);
        let first = live(1);
        let second = live(2);
        assert_eq!(g.rotate(&first, &USER, &request(1, "a", "b"), 11), Ok(70));
        assert_eq!(
            g.rotate(&first, &USER, &request(1, "b", "c"), 12),
            Err(Capacity)
        );
        assert_eq!(g.issue(&first, &USER, "c", 12), Err(InvalidBinding));
        for token in ["a", "b"] {
            assert_eq!(g.issue(&second, &USER, token, 12), Err(InvalidToken));
        }
        assert_eq!(g.issue(&second, &USER, "c", 12), Ok(72));
        for token in ["a", "b"] {
            assert_eq!(
                g.rotate(&second, &USER, &request(2, "c", token), 13),
                Err(InvalidToken)
            );
            assert_eq!(
                g.rotate(&second, &USER, &request(2, token, "d"), 13),
                Err(InvalidToken)
            );
        }
        assert_eq!(g.observe(&first.binding, State::Active), Ok(()));
        assert_eq!(
            g.rotate(&first, &USER, &request(1, "a", "e"), 13),
            Err(Compromised)
        );
        assert_eq!(g.rotate(&second, &USER, &request(2, "c", "d"), 13), Ok(72));
        assert_eq!(
            g.rotate(&first, &USER, &request(1, "b", "e"), 13),
            Err(Compromised)
        );
    }

    #[test]
    fn full_quota_reclaims_only_at_original_expiry_and_rejects_rollback() {
        let mut g = Guard::new(7, 1, Checks).unwrap();
        for i in 1..=MAX_FAMILIES_PER_USER {
            let f = live(u8::try_from(i).unwrap());
            assert_eq!(g.issue(&f, &USER, &i.to_string(), 0), Ok(60));
            assert_eq!(g.observe(&f.binding, State::Compromised), Err(Compromised));
        }
        let fresh = live(100);
        assert_eq!(g.issue(&fresh, &USER, "new", 59), Err(Capacity));
        assert_eq!(g.observe(&live(1).binding, State::Active), Err(Compromised));
        assert_eq!(g.issue(&fresh, &USER, "new", 60), Ok(120));
        assert_eq!(g.families.len(), 1);
        assert_eq!(g.issue(&live(101), &USER, "more", 59), Err(InvalidTime));
    }

    #[test]
    fn reject_zero_pins_and_malformed_credentials_without_burning_current() {
        let mut g = issued(2);
        let mut fresh = live(2);
        fresh.binding.key_sha256 = [0; 32];
        assert_eq!(g.issue(&fresh, &USER, "c", 20), Err(InvalidBinding));
        fresh = live(2);
        fresh.binding.grant.generation = Generation(0);
        assert_eq!(g.issue(&fresh, &USER, "c", 20), Err(InvalidBinding));
        for raw in [
            "",
            "zero",
            "a b",
            "a\u{c}",
            "a\u{a0}",
            "a\u{2007}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
            &"x".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            let mut other = live(2);
            other.binding.grant.client_id = raw;
            assert_eq!(g.issue(&other, &USER, "c", 20), Err(InvalidBinding));
            assert_eq!(g.issue(&live(2), &USER, raw, 20), Err(InvalidToken));
            assert_eq!(
                g.rotate(&live(1), &USER, &request(1, raw, "b"), 20),
                Err(InvalidToken)
            );
            assert_eq!(
                g.rotate(&live(1), &USER, &request(1, "a", raw), 20),
                Err(InvalidToken)
            );
        }
        assert_eq!(g.rotate(&live(1), &USER, &request(1, "a", "b"), 11), Ok(70));
    }
}
