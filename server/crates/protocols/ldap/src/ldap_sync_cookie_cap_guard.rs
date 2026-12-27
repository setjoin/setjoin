//! RFC 4533 checkpoints for one tenant. Serialize batches and trusted events
//! through one guard. Only provision authorized subscriptions. After state loss
//! rotate the key, restore durable CSN floors and exclude withdrawn generations.
//! Never reconstruct a checkpoint from a peer cookie.
//!
//! Recheck directory visibility and enforce limits while reading. Advance only
//! complete batches, abort on failed publication and return uniform wire errors.
//! No search text, cookie or identity belongs in diagnostics.
#![forbid(unsafe_code)]

pub use crate::ldap_paged_size_floor_guard::State;
pub use crate::paged_results_cookie_guard::MAX_ACTIVE_PER_TENANT;
pub use crate::search_page_cap_guard::PageKey;
pub use crate::sync_repl_cookie_guard::{MAX_COOKIE_BYTES, MAX_SYNC_ENTRIES, MAX_TTL_SECONDS};
use setjoin_authz::principals::UserPrincipal;
use std::collections::HashMap;
use Denial::*;

const DOMAIN: &[u8] = b"setjoin/ldap/sync-cookie-cap/v1\0";
const TAG_BYTES: usize = 32;
pub const MAX_SUBSCRIPTIONS: usize = crate::paged_session_cap::MAX_SESSIONS;

/// Server-assigned consumer ID, unique within this tenant. Hash the validated
/// base with its invariant scope, filter, projection and visibility context.
#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub consumer_id: u64,
    pub search_base_hash: [u8; 32],
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub struct Subscription {
    pub binding: Binding,
    pub user_id: i64,
    /// Last committed change, or zero for a new subscription.
    pub initial_floor: u64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_cookie_bytes: usize,
    pub max_sync_entries: usize,
    pub max_active_consumers: usize,
    pub ttl_seconds: i64,
}

impl Policy {
    pub const CEILING: Self = Self {
        max_cookie_bytes: MAX_COOKIE_BYTES,
        max_sync_entries: MAX_SYNC_ENTRIES,
        max_active_consumers: MAX_ACTIVE_PER_TENANT,
        ttl_seconds: MAX_TTL_SECONDS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(TAG_BYTES..=ceiling.max_cookie_bytes).contains(&self.max_cookie_bytes)
            || !(1..=ceiling.max_sync_entries).contains(&self.max_sync_entries)
            || !(1..=ceiling.max_active_consumers).contains(&self.max_active_consumers)
            || !(1..=ceiling.ttl_seconds).contains(&self.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

/// Independently resolved server evidence. Only authenticated lifecycle events
/// can supply terminal states, including confirmed replay.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// The directory supplies a total order and SHA-256 of the canonical upper CSN.
/// Gaps and empty change windows are permitted. Never compare opaque cookies
/// or CSN hashes to infer ordering.
pub struct Batch<'a> {
    /// Absent for a full refresh only. An empty value never resets a search.
    pub previous: Option<&'a [u8]>,
    pub entry_csns: &'a [u64],
    pub through_csn: u64,
    pub csn_digest: [u8; 32],
    /// Optional random server bytes, visible to the client.
    pub nonce: &'a [u8],
}

pub struct Cookie(Vec<u8>);

impl Cookie {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    AccessDenied,
    InvalidPolicy,
    InvalidClock,
    InvalidCookie,
    CsnRegression,
    TooManyEntries,
    Capacity,
    Unavailable,
    Expired,
    Revoked,
    Aborted,
    Replay,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<i64, Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user_id <= 0
            || self.generation != binding.generation
        {
            return Err(AccessDenied);
        }
        Ok(self.user_id)
    }
}

struct Checkpoint<D> {
    pin: D,
    bytes: usize,
    issued_at: i64,
    expires_at: i64,
}

struct Consumer {
    binding: Binding,
    owner: i64,
    held_floor: u64,
    csn_digest: Option<[u8; 32]>,
    terminal: Option<Denial>,
}

/// Use a dedicated key from `ldap_search_page_key!` for HMAC-SHA256 verify_slice
/// and SHA-256 CtOutput equality. Only the small active table holds cookie pins.
/// Its TTL never evicts a subscription's CSN floor or terminal decision.
pub struct LdapSyncCookieCapGuard<K: PageKey> {
    tenant_id: i64,
    ceiling: Policy,
    key: K,
    consumers: HashMap<u64, Consumer>,
    active: HashMap<u64, Checkpoint<K::Digest>>,
    last_now: i64,
}

impl<K: PageKey> LdapSyncCookieCapGuard<K> {
    pub fn new(
        tenant_id: i64,
        subscriptions: &[Subscription],
        ceiling: Policy,
        key: K,
    ) -> Result<Self, Denial> {
        ceiling.validate(Policy::CEILING)?;
        if tenant_id <= 0 || !(1..=MAX_SUBSCRIPTIONS).contains(&subscriptions.len()) {
            return Err(InvalidBinding);
        }
        let mut consumers = HashMap::new();
        consumers
            .try_reserve(subscriptions.len())
            .map_err(|_| Unavailable)?;
        for subscription in subscriptions {
            let binding = subscription.binding;
            if binding.tenant_id != tenant_id
                || binding.consumer_id == 0
                || binding.generation == 0
                || subscription.user_id <= 0
                || K::ct_output(binding.search_base_hash) == K::ct_output([0; 32])
            {
                return Err(InvalidBinding);
            }
            let consumer = Consumer {
                binding,
                owner: subscription.user_id,
                held_floor: subscription.initial_floor,
                csn_digest: None,
                terminal: None,
            };
            if consumers.insert(binding.consumer_id, consumer).is_some() {
                return Err(InvalidBinding);
            }
        }
        Ok(Self {
            tenant_id,
            ceiling,
            key,
            consumers,
            active: HashMap::new(),
            last_now: 0,
        })
    }

    /// Observe even if the clock, live limits or principal are unavailable.
    /// Foreign evidence cannot discover or change an existing terminal cause.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.consumer_id == 0
            || binding.generation == 0
            || K::ct_output(binding.search_base_hash) == K::ct_output([0; 32])
        {
            return Err(InvalidBinding);
        }
        let consumer = self
            .consumers
            .get_mut(&binding.consumer_id)
            .ok_or(InvalidBinding)?;
        if binding.generation != consumer.binding.generation
            || K::ct_output(binding.search_base_hash)
                != K::ct_output(consumer.binding.search_base_hash)
        {
            return Err(InvalidBinding);
        }
        if let Some(reason) = consumer.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Revoked,
            State::Aborted => Aborted,
            State::Replay => Replay,
        };
        consumer.terminal = Some(reason);
        self.active.remove(&binding.consumer_id);
        Err(reason)
    }

    /// Sample monotonic seconds under the tenant lock. An expired continuation
    /// requires a fresh full refresh strictly above the retained floor.
    pub fn advance(
        &mut self,
        user: Option<&UserPrincipal>,
        live: Live,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Cookie, Denial> {
        self.advance_as(|| user.map(Actor::from), live, batch, now)
    }

    fn advance_as(
        &mut self,
        actor: impl FnOnce() -> Option<Actor>,
        live: Live,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Cookie, Denial> {
        self.observe(live.binding, live.state)?;
        let owner = actor()
            .ok_or(AccessDenied)?
            .require_direct_user(live.binding)?;
        let id = live.binding.consumer_id;
        let consumer = self.consumers.get_mut(&id).ok_or(InvalidBinding)?;
        if owner != consumer.owner {
            return Err(AccessDenied);
        }
        let policy = live.policy;
        policy.validate(self.ceiling)?;
        if now < 0 || now < self.last_now {
            return Err(InvalidClock);
        }
        let expires_at = now.checked_add(policy.ttl_seconds).ok_or(InvalidClock)?;

        // Reclaim only after validating trusted evidence. A reduced tenant
        // TTL can retire a pin early. A later increase cannot resurrect it.
        self.last_now = now;
        self.active.retain(|_, slot| {
            now < slot.expires_at
                && now
                    .checked_sub(slot.issued_at)
                    .is_some_and(|age| age < policy.ttl_seconds)
        });

        let bytes = TAG_BYTES
            .checked_add(batch.nonce.len())
            .filter(|&n| n <= policy.max_cookie_bytes)
            .ok_or(InvalidCookie)?;
        if batch.entry_csns.len() > policy.max_sync_entries {
            return Err(TooManyEntries);
        }
        let current = self.active.get(&id);
        match (current, batch.previous) {
            (Some(slot), Some(cookie))
                if cookie.len() == slot.bytes && cookie.len() <= policy.max_cookie_bytes =>
            {
                consumer.verify(&self.key, slot, cookie)?;
            }
            (None, None) => {}
            (None, Some(_)) if consumer.csn_digest.is_some() => return Err(Expired),
            _ => return Err(InvalidCookie),
        }
        if self.active.len() > policy.max_active_consumers
            || (current.is_none() && self.active.len() == policy.max_active_consumers)
        {
            return Err(Capacity);
        }
        consumer.check_csns::<K>(&batch)?;
        let message =
            consumer.message(batch.through_csn, batch.csn_digest, expires_at, batch.nonce)?;
        let tag = self.key.sign(&message).ok_or(Unavailable)?;
        let pin = Self::pin(&tag).ok_or(Unavailable)?;
        if current.is_some_and(|slot| slot.pin == pin) {
            return Err(Unavailable);
        }

        let mut wire = Vec::new();
        wire.try_reserve_exact(bytes).map_err(|_| Unavailable)?;
        wire.extend_from_slice(&tag);
        wire.extend_from_slice(batch.nonce);
        if current.is_none() {
            self.active.try_reserve(1).map_err(|_| Unavailable)?;
        }
        self.active.insert(
            id,
            Checkpoint {
                pin,
                bytes,
                issued_at: now,
                expires_at,
            },
        );
        consumer.held_floor = batch.through_csn;
        consumer.csn_digest = Some(batch.csn_digest);
        Ok(Cookie(wire))
    }

    fn pin(tag: &[u8; TAG_BYTES]) -> Option<K::Digest> {
        let zero = K::ct_output([0; 32]);
        let digest = K::cookie_digest(tag);
        ((K::ct_output(*tag) != zero) & (digest != zero)).then_some(digest)
    }
}

impl Consumer {
    fn check_csns<K: PageKey>(&self, batch: &Batch<'_>) -> Result<(), Denial> {
        let digest = K::ct_output(batch.csn_digest);
        if batch.through_csn <= self.held_floor
            || digest == K::ct_output([0; 32])
            || self
                .csn_digest
                .is_some_and(|old| K::ct_output(old) == digest)
        {
            return Err(CsnRegression);
        }
        let mut previous = self.held_floor;
        for &csn in batch.entry_csns {
            if csn <= previous || csn > batch.through_csn {
                return Err(CsnRegression);
            }
            previous = csn;
        }
        Ok(())
    }

    fn verify<K: PageKey>(
        &self,
        key: &K,
        slot: &Checkpoint<K::Digest>,
        cookie: &[u8],
    ) -> Result<(), Denial> {
        let (tag, nonce) = cookie
            .split_first_chunk::<TAG_BYTES>()
            .ok_or(InvalidCookie)?;
        let pin = LdapSyncCookieCapGuard::<K>::pin(tag).ok_or(InvalidCookie)?;
        let message = self.message(
            self.held_floor,
            self.csn_digest.ok_or(InvalidCookie)?,
            slot.expires_at,
            nonce,
        )?;
        if (pin == slot.pin) & key.verify(&message, tag) {
            Ok(())
        } else {
            Err(InvalidCookie)
        }
    }

    // All fields preceding the optional nonce have fixed widths.
    fn message(
        &self,
        through: u64,
        digest: [u8; 32],
        expires_at: i64,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Denial> {
        let bytes = (DOMAIN.len() + 6 * 8 + 2 * 32)
            .checked_add(nonce.len())
            .ok_or(InvalidCookie)?;
        let mut message = Vec::new();
        message.try_reserve_exact(bytes).map_err(|_| Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&self.binding.consumer_id.to_be_bytes());
        message.extend_from_slice(&self.binding.search_base_hash);
        message.extend_from_slice(&self.binding.generation.to_be_bytes());
        message.extend_from_slice(&self.owner.to_be_bytes());
        message.extend_from_slice(&through.to_be_bytes());
        message.extend_from_slice(&digest);
        message.extend_from_slice(&expires_at.to_be_bytes());
        message.extend_from_slice(nonce);
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paged_cookie_guard::CookieSigner;
    use std::hash::{DefaultHasher, Hasher};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        consumer_id: 11,
        search_base_hash: [3; 32],
        generation: 2,
    };
    const OTHER: Binding = Binding {
        consumer_id: 12,
        ..BINDING
    };
    const MEMBER: Actor = Actor {
        domain: Some(7),
        user_id: 19,
        generation: 2,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_cookie_bytes: TAG_BYTES + 1,
        max_sync_entries: 2,
        max_active_consumers: 2,
        ttl_seconds: 10,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };

    // Deterministic test provider. Verification accepts every authentic old
    // signature so the guard must enforce the single-use pin independently.
    #[derive(Default)]
    struct TestKey {
        force: Option<[u8; 32]>,
        reject: bool,
    }

    impl CookieSigner for TestKey {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            let mut hash = DefaultHasher::new();
            hash.write(message);
            let mut tag = [1; 32];
            *tag.first_chunk_mut()? = hash.finish().to_be_bytes();
            Some(self.force.unwrap_or(tag))
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            !self.reject && TestKey::default().sign(message).as_ref() == Some(tag)
        }
    }

    impl PageKey for TestKey {
        type Digest = [u8; 32];

        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }

        fn cookie_digest(tag: &[u8; 32]) -> Self::Digest {
            tag.map(|byte| !byte)
        }
    }

    type Guard = LdapSyncCookieCapGuard<TestKey>;

    fn subscription(binding: Binding) -> Subscription {
        Subscription {
            binding,
            user_id: MEMBER.user_id,
            initial_floor: 0,
        }
    }

    fn guard() -> Result<Guard, Denial> {
        Guard::new(
            7,
            &[subscription(BINDING), subscription(OTHER)],
            POLICY,
            TestKey::default(),
        )
    }

    fn batch(previous: Option<&Cookie>, through_csn: u64) -> Batch<'_> {
        let mut csn_digest = [1; 32];
        csn_digest[..8].copy_from_slice(&through_csn.to_be_bytes());
        Batch {
            previous: previous.map(Cookie::as_bytes),
            entry_csns: &[],
            through_csn,
            csn_digest,
            nonce: &[42],
        }
    }

    fn advance(
        guard: &mut Guard,
        live: Live,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Cookie, Denial> {
        guard.advance_as(|| Some(MEMBER), live, batch, now)
    }

    #[test]
    fn rejects_unbound_duplicate_and_unbounded_configuration() {
        let new = |list: &[Subscription]| Guard::new(7, list, POLICY, TestKey::default()).err();
        let valid = subscription(BINDING);
        assert_eq!(new(&[]), Some(InvalidBinding));
        assert_eq!(new(&[valid, valid]), Some(InvalidBinding));
        assert_eq!(
            new(&vec![valid; MAX_SUBSCRIPTIONS + 1]),
            Some(InvalidBinding)
        );
        assert_eq!(
            new(&[Subscription {
                user_id: 0,
                ..valid
            }]),
            Some(InvalidBinding)
        );
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                consumer_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                search_base_hash: [0; 32],
                ..BINDING
            },
        ] {
            assert_eq!(new(&[subscription(binding)]), Some(InvalidBinding));
        }
    }

    #[test]
    fn rechecks_direct_owner_before_reclamation() -> Result<(), Denial> {
        let mut guard = guard()?;
        let cookie = advance(&mut guard, LIVE, batch(None, 1), 0)?;
        for actor in [
            None,
            Some(Actor {
                domain: None,
                ..MEMBER
            }),
            Some(Actor {
                domain: Some(8),
                ..MEMBER
            }),
            Some(Actor {
                user_id: 20,
                ..MEMBER
            }),
            Some(Actor {
                direct: false,
                ..MEMBER
            }),
            Some(Actor {
                generation: 0,
                ..MEMBER
            }),
            Some(Actor {
                generation: 3,
                ..MEMBER
            }),
        ] {
            assert_eq!(
                guard
                    .advance_as(|| actor, LIVE, batch(Some(&cookie), 2), 100)
                    .err(),
                Some(AccessDenied)
            );
        }
        let wrong_owner = Some(Actor {
            user_id: 20,
            ..MEMBER
        });
        let over_ceiling = Live {
            policy: Policy {
                max_sync_entries: POLICY.max_sync_entries + 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            guard
                .advance_as(|| wrong_owner, over_ceiling, batch(Some(&cookie), 2), 100)
                .err(),
            Some(AccessDenied)
        );
        let advanced = advance(&mut guard, LIVE, batch(Some(&cookie), 2), 50)?;
        assert_eq!(
            guard
                .advance_as(|| wrong_owner, LIVE, batch(Some(&advanced), 3), 10)
                .err(),
            Some(AccessDenied)
        );
        advance(&mut guard, LIVE, batch(Some(&advanced), 3), 50)?;
        Ok(())
    }

    #[test]
    fn clockless_terminal_events_are_scoped_sticky_and_release_capacity() -> Result<(), Denial> {
        for (state, reason) in [
            (State::Aborted, Aborted),
            (State::Revoked, Revoked),
            (State::Replay, Replay),
        ] {
            let mut guard = guard()?;
            advance(&mut guard, LIVE, batch(None, 1), 0)?;
            let foreign = Binding {
                search_base_hash: [5; 32],
                ..BINDING
            };
            assert_eq!(guard.observe(foreign, State::Revoked), Err(InvalidBinding));
            let bad = Live {
                state,
                policy: Policy {
                    ttl_seconds: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                guard.advance(None, bad, batch(None, 0), i64::MAX).err(),
                Some(reason)
            );
            assert!(guard.active.is_empty());
            assert_eq!(guard.observe(foreign, State::Active), Err(InvalidBinding));
            assert_eq!(guard.observe(BINDING, State::Aborted), Err(reason));
            assert_eq!(
                guard.advance(None, LIVE, batch(None, 2), -1).err(),
                Some(reason)
            );
            advance(
                &mut guard,
                Live {
                    binding: OTHER,
                    ..LIVE
                },
                batch(None, 1),
                0,
            )?;
            assert_eq!(guard.observe(OTHER, State::Revoked), Err(Revoked));
            assert_eq!(guard.observe(OTHER, State::Active), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn mac_binds_each_identity_and_the_search_even_under_a_shared_key() -> Result<(), Denial> {
        let mut original = guard()?;
        let first = advance(&mut original, LIVE, batch(None, 1), 0)?;
        for binding in [
            OTHER,
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 3,
                ..BINDING
            },
            Binding {
                search_base_hash: [4; 32],
                ..BINDING
            },
        ] {
            let mut other = Guard::new(
                binding.tenant_id,
                &[subscription(binding)],
                POLICY,
                TestKey::default(),
            )?;
            let live = Live { binding, ..LIVE };
            let actor = || {
                Some(Actor {
                    domain: Some(binding.tenant_id),
                    generation: binding.generation,
                    ..MEMBER
                })
            };
            let own = other.advance_as(actor, live, batch(None, 1), 0)?;
            assert_eq!(
                other
                    .advance_as(actor, live, batch(Some(&first), 2), 0)
                    .err(),
                Some(InvalidCookie)
            );
            other.advance_as(actor, live, batch(Some(&own), 2), 0)?;
        }
        Ok(())
    }

    #[test]
    fn pins_full_cookie_and_spends_only_on_success() -> Result<(), Denial> {
        let mut guard = guard()?;
        let first = advance(&mut guard, LIVE, batch(None, 1), 0)?;
        assert_eq!(first.as_bytes().len(), POLICY.max_cookie_bytes);
        let mut wrong_nonce = first.0.clone();
        wrong_nonce[TAG_BYTES] ^= 1;
        let mut wrong_tag = first.0.clone();
        wrong_tag[0] ^= 1;
        for previous in [
            None,
            Some(&[][..]),
            Some(&[0; TAG_BYTES + 1]),
            Some(&[1; TAG_BYTES + 2]),
            Some(&wrong_nonce),
            Some(&wrong_tag),
        ] {
            let attempt = Batch {
                previous,
                ..batch(None, 2)
            };
            assert_eq!(
                advance(&mut guard, LIVE, attempt, 1).err(),
                Some(InvalidCookie)
            );
        }
        let old_tag = *first
            .as_bytes()
            .first_chunk::<TAG_BYTES>()
            .ok_or(InvalidCookie)?;
        for tag in [[0; 32], [255; 32], old_tag] {
            guard.key.force = Some(tag);
            assert_eq!(
                advance(&mut guard, LIVE, batch(Some(&first), 2), 1).err(),
                Some(Unavailable)
            );
        }
        guard.key.force = None;
        guard.key.reject = true;
        assert_eq!(
            advance(&mut guard, LIVE, batch(Some(&first), 2), 1).err(),
            Some(InvalidCookie)
        );
        guard.key.reject = false;
        let second = advance(&mut guard, LIVE, batch(Some(&first), 2), 1)?;
        assert_eq!(
            advance(&mut guard, LIVE, batch(Some(&first), 3), 1).err(),
            Some(InvalidCookie)
        );
        advance(&mut guard, LIVE, batch(Some(&second), 3), 1)?;
        Ok(())
    }

    #[test]
    fn restored_floor_strict_order_and_digest_cover_every_entry() -> Result<(), Denial> {
        let restored = Subscription {
            initial_floor: 4,
            ..subscription(BINDING)
        };
        let mut guard = Guard::new(7, &[restored], POLICY, TestKey::default())?;
        assert_eq!(
            advance(&mut guard, LIVE, batch(None, 4), 0).err(),
            Some(CsnRegression)
        );
        let first = advance(&mut guard, LIVE, batch(None, 5), 0)?;
        for (through, entry_csns) in [
            (4, &[][..]),
            (5, &[]),
            (8, &[5]),
            (8, &[6, 6]),
            (8, &[7, 6]),
            (8, &[9]),
        ] {
            let attempt = Batch {
                entry_csns,
                ..batch(Some(&first), through)
            };
            assert_eq!(
                advance(&mut guard, LIVE, attempt, 1).err(),
                Some(CsnRegression)
            );
        }
        for csn_digest in [[0; 32], batch(None, 5).csn_digest] {
            let attempt = Batch {
                csn_digest,
                ..batch(Some(&first), 8)
            };
            assert_eq!(
                advance(&mut guard, LIVE, attempt, 1).err(),
                Some(CsnRegression)
            );
        }
        let too_many = Batch {
            entry_csns: &[6, 7, 8],
            ..batch(Some(&first), 8)
        };
        assert_eq!(
            advance(&mut guard, LIVE, too_many, 1).err(),
            Some(TooManyEntries)
        );
        let full = Batch {
            entry_csns: &[6, 8],
            ..batch(Some(&first), u64::MAX)
        };
        let last = advance(&mut guard, LIVE, full, 1)?;
        assert_eq!(
            advance(&mut guard, LIVE, batch(Some(&last), 0), 1).err(),
            Some(CsnRegression)
        );
        Ok(())
    }

    #[test]
    fn cookie_cap_checks_both_directions_without_truncation() -> Result<(), Denial> {
        let mut guard = guard()?;
        let first = advance(&mut guard, LIVE, batch(None, 1), 0)?;
        let tight = Live {
            policy: Policy {
                max_cookie_bytes: TAG_BYTES,
                ..POLICY
            },
            ..LIVE
        };
        let short = || Batch {
            nonce: &[],
            ..batch(Some(&first), 2)
        };
        assert_eq!(
            advance(&mut guard, tight, short(), 0).err(),
            Some(InvalidCookie)
        );
        let oversized = Batch {
            nonce: &[1, 2],
            ..batch(Some(&first), 2)
        };
        assert_eq!(
            advance(&mut guard, LIVE, oversized, 0).err(),
            Some(InvalidCookie)
        );
        let next = advance(&mut guard, LIVE, short(), 0)?;
        let last = Batch {
            nonce: &[],
            ..batch(Some(&next), 3)
        };
        assert_eq!(
            advance(&mut guard, tight, last, 0)?.as_bytes().len(),
            TAG_BYTES
        );
        Ok(())
    }

    #[test]
    fn invalid_limits_and_bad_clock_preserve_time_floor_and_pin() -> Result<(), Denial> {
        let mut guard = guard()?;
        let first = advance(&mut guard, LIVE, batch(None, 5), 1)?;
        for policy in [
            Policy {
                max_cookie_bytes: TAG_BYTES - 1,
                ..POLICY
            },
            Policy {
                max_cookie_bytes: POLICY.max_cookie_bytes + 1,
                ..POLICY
            },
            Policy {
                max_sync_entries: 0,
                ..POLICY
            },
            Policy {
                max_sync_entries: POLICY.max_sync_entries + 1,
                ..POLICY
            },
            Policy {
                max_active_consumers: 0,
                ..POLICY
            },
            Policy {
                max_active_consumers: POLICY.max_active_consumers + 1,
                ..POLICY
            },
            Policy {
                ttl_seconds: -1,
                ..POLICY
            },
            Policy {
                ttl_seconds: POLICY.ttl_seconds + 1,
                ..POLICY
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                advance(&mut guard, live, batch(Some(&first), 100), 100).err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                advance(&mut guard, LIVE, batch(Some(&first), 100), now).err(),
                Some(InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 1);
        assert_eq!(guard.consumers[&BINDING.consumer_id].held_floor, 5);
        advance(&mut guard, LIVE, batch(Some(&first), 6), 1)?;
        Ok(())
    }

    #[test]
    fn fanout_reclaims_at_deadline_without_rewinding_the_evicted_consumer() -> Result<(), Denial> {
        let mut guard = guard()?;
        let one = Live {
            policy: Policy {
                max_active_consumers: 1,
                ..POLICY
            },
            ..LIVE
        };
        let other = Live {
            binding: OTHER,
            ..one
        };
        let first = advance(&mut guard, one, batch(None, 4), 0)?;
        let second = advance(&mut guard, one, batch(Some(&first), 5), 2)?;
        assert_eq!(
            advance(&mut guard, other, batch(None, 1), 11).err(),
            Some(Capacity)
        );
        advance(&mut guard, other, batch(None, 1), 12)?;
        assert_eq!(
            advance(&mut guard, one, batch(Some(&second), 6), 12).err(),
            Some(Expired)
        );
        assert_eq!(
            advance(&mut guard, one, batch(None, 5), 22).err(),
            Some(CsnRegression)
        );
        advance(&mut guard, one, batch(None, 6), 22)?;
        Ok(())
    }

    #[test]
    fn hard_ceilings_are_inclusive_and_never_clamped() -> Result<(), Denial> {
        let new = |policy| Guard::new(7, &[subscription(BINDING)], policy, TestKey::default());
        let ceiling = Policy::CEILING;
        for policy in [
            Policy {
                max_cookie_bytes: MAX_COOKIE_BYTES + 1,
                ..ceiling
            },
            Policy {
                max_sync_entries: MAX_SYNC_ENTRIES + 1,
                ..ceiling
            },
            Policy {
                max_active_consumers: MAX_ACTIVE_PER_TENANT + 1,
                ..ceiling
            },
            Policy {
                ttl_seconds: MAX_TTL_SECONDS + 1,
                ..ceiling
            },
        ] {
            assert_eq!(new(policy).err(), Some(InvalidPolicy));
        }
        let mut guard = new(ceiling)?;
        let entries: Vec<_> = (1_u64..).take(MAX_SYNC_ENTRIES).collect();
        let full = Batch {
            nonce: &[1; MAX_COOKIE_BYTES - TAG_BYTES],
            entry_csns: &entries,
            ..batch(None, u64::MAX)
        };
        let cookie = advance(
            &mut guard,
            Live {
                policy: ceiling,
                ..LIVE
            },
            full,
            0,
        )?;
        assert_eq!(cookie.as_bytes().len(), MAX_COOKIE_BYTES);
        Ok(())
    }

    #[test]
    fn reduced_fanout_refuses_excess_without_spending_a_healthy_pin() -> Result<(), Denial> {
        let mut guard = guard()?;
        let first = advance(&mut guard, LIVE, batch(None, 1), 0)?;
        advance(
            &mut guard,
            Live {
                binding: OTHER,
                ..LIVE
            },
            batch(None, 1),
            0,
        )?;
        let tight = Live {
            policy: Policy {
                max_active_consumers: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            advance(&mut guard, tight, batch(Some(&first), 2), 1).err(),
            Some(Capacity)
        );
        assert_eq!(guard.observe(OTHER, State::Replay), Err(Replay));
        advance(&mut guard, tight, batch(Some(&first), 2), 1)?;
        assert_eq!(guard.observe(OTHER, State::Active), Err(Replay));
        Ok(())
    }

    #[test]
    fn shorter_live_ttl_expires_pins_permanently() -> Result<(), Denial> {
        let mut guard = guard()?;
        let first = advance(&mut guard, LIVE, batch(None, 1), 0)?;
        let tight = Live {
            policy: Policy {
                ttl_seconds: 2,
                ..POLICY
            },
            ..LIVE
        };
        for live in [tight, LIVE] {
            assert_eq!(
                advance(&mut guard, live, batch(Some(&first), 2), 2).err(),
                Some(Expired)
            );
        }
        Ok(())
    }
}
