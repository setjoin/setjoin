//! RFC 4533 server-side checkpoints for one authorized search. Serialize
//! batches and terminal events on the same guard. Start a fresh full refresh
//! with a new key after state loss, rebind or a change of search scope. Never
//! recover a guard from a request cookie. The directory owns row visibility.
//!
//! Only advance complete, authorized batches. If publication fails after
//! advancement, abort the search. No DN, entry data or CSN goes on the wire
//! in the cookie, and only the current checkpoint is retained.
#![forbid(unsafe_code)]

use crate::paged_cookie_guard::CookieSigner;
use setjoin_authz::principals::UserPrincipal;

pub const MAX_COOKIE_BYTES: usize = crate::control_allowlist::MAX_VALUE_BYTES;
pub const MAX_SYNC_ENTRIES: usize = crate::dirsync_cookie_plan::MAX_BATCH_SIZE;
pub const MAX_TTL_SECONDS: i64 = 86_400;
const DOMAIN: &[u8] = b"setjoin/ldap/sync-repl/v1\0";
const TAG_BYTES: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Revoked,
    Aborted,
}

/// Limits are inclusive. The full cookie must accommodate the 32-byte MAC.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_cookie_bytes: usize,
    pub max_sync_entries: usize,
    pub ttl_seconds: i64,
}

/// Resolve independently of the request, including when principal refresh fails.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// The directory supplies positive, totally ordered change sequence numbers
/// for one source. The upper watermark can cover gaps or an empty window.
pub struct Batch<'a> {
    /// Absent only for the first batch. An empty cookie is never a reset.
    pub previous: Option<&'a [u8]>,
    pub entry_csns: &'a [u64],
    pub through_csn: u64,
    /// Optional server-generated random bytes, visible to the peer.
    pub nonce: &'a [u8],
}

pub struct Cookie(Vec<u8>);

impl Cookie {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Internal reasons only. Do not distinguish authentication failures on wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    BindingMismatch,
    AccessDenied,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidTime,
    Expired,
    InvalidCookie,
    TooManyEntries,
    CsnRegression,
    Unavailable,
}

#[derive(Clone, Copy)]
struct Actor {
    domain_id: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Binding {
    fn require_direct_user(self, actor: Actor) -> Result<(), Denied> {
        if self.tenant_id <= 0 || self.user_id <= 0 || self.generation == 0 {
            return Err(Denied::BindingMismatch);
        }
        if actor.domain_id != Some(self.tenant_id)
            || actor.user_id != self.user_id
            || actor.generation != self.generation
            || !actor.direct
        {
            return Err(Denied::AccessDenied);
        }
        Ok(())
    }
}

/// Construct in the host with hmac 0.12 and sha2 0.10. Pass a fresh random
/// `&[u8; 32]` key per search. The shared signer verifies with verify_slice.
/// Retain only the SHA-256 digest of the complete opaque cookie.
#[macro_export]
macro_rules! ldap_sync_repl_cookie_guard {
    ($binding:expr, $user:expr, $key:expr) => {{
        use $crate::sync_repl_cookie_guard::{Denied, SyncReplCookieGuard};
        $crate::ldap_paged_results_hmac!(SyncKey);
        SyncKey::new($key)
            .map_err(|_| Denied::Unavailable)
            .and_then(|key| {
                SyncReplCookieGuard::new($binding, $user, key, |tag, nonce| {
                    use ::sha2::{digest::CtOutput, Digest, Sha256};
                    let zero = CtOutput::<Sha256>::new([0; 32].into());
                    let digest = CtOutput::<Sha256>::new(
                        Sha256::new()
                            .chain_update(tag)
                            .chain_update(nonce)
                            .finalize(),
                    );
                    let mac = CtOutput::<Sha256>::new((*tag).into());
                    ((mac != zero) & (digest != zero)).then_some(digest)
                })
            })
    }};
}

struct Checkpoint<D> {
    digest: D,
    bytes: usize,
    csn: u64,
    expires_at: i64,
}

type CookieDigest<D> = fn(&[u8; TAG_BYTES], &[u8]) -> Option<D>;

pub struct SyncReplCookieGuard<S, D> {
    binding: Binding,
    signer: S,
    digest: CookieDigest<D>,
    current: Option<Checkpoint<D>>,
    last_now: i64,
    terminal: Option<Denied>,
}

impl<S: CookieSigner, D: Eq> SyncReplCookieGuard<S, D> {
    /// For trusted providers only. Use ldap_sync_repl_cookie_guard! for
    /// RustCrypto. Hash the entire tag and nonce, reject zero tags and
    /// digests, and provide constant-time equality. Use a fresh signing key.
    pub fn new(
        binding: Binding,
        user: &UserPrincipal,
        signer: S,
        digest: CookieDigest<D>,
    ) -> Result<Self, Denied> {
        Self::bind(binding, user.into(), signer, digest)
    }

    fn bind(
        binding: Binding,
        actor: Actor,
        signer: S,
        digest: CookieDigest<D>,
    ) -> Result<Self, Denied> {
        binding.require_direct_user(actor)?;
        if digest(&[0; TAG_BYTES], &[]).is_some() {
            return Err(Denied::Unavailable);
        }
        Ok(Self {
            binding,
            signer,
            digest,
            current: None,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record authoritative events even without a principal, clock or policy.
    /// A foreign binding can neither discover nor change the terminal cause.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denied> {
        if binding != self.binding {
            return Err(Denied::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match state {
            State::Active => Ok(()),
            State::Revoked => Err(self.close(Denied::Revoked)),
            State::Aborted => Err(self.close(Denied::Aborted)),
        }
    }

    fn close(&mut self, reason: Denied) -> Denied {
        self.current = None;
        self.terminal = Some(reason);
        reason
    }

    /// Supply trusted monotonic seconds. Consume the previous cookie and
    /// publish its successor as one transition, never a partial batch.
    pub fn advance(
        &mut self,
        live: Live,
        user: Option<&UserPrincipal>,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Cookie, Denied> {
        self.advance_as(live, || user.map(Actor::from), batch, now)
    }

    fn advance_as(
        &mut self,
        live: Live,
        actor: impl FnOnce() -> Option<Actor>,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Cookie, Denied> {
        use Denied::*;

        self.observe(live.binding, live.state)?;
        self.binding
            .require_direct_user(actor().ok_or(AccessDenied)?)?;
        let policy = live.policy;
        if !(TAG_BYTES..=MAX_COOKIE_BYTES).contains(&policy.max_cookie_bytes)
            || !(1..=MAX_SYNC_ENTRIES).contains(&policy.max_sync_entries)
            || !(1..=MAX_TTL_SECONDS).contains(&policy.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        if now < 0 || now < self.last_now {
            return Err(InvalidTime);
        }
        let expires_at = now.checked_add(policy.ttl_seconds).ok_or(InvalidTime)?;
        if let Some(current) = &self.current {
            // A shorter live TTL can expire the cookie. Never extend its deadline.
            let age = now.checked_sub(self.last_now).ok_or(InvalidTime)?;
            if now >= current.expires_at || age >= policy.ttl_seconds {
                return Err(self.close(Expired));
            }
        }
        let bytes = TAG_BYTES
            .checked_add(batch.nonce.len())
            .filter(|&n| n <= policy.max_cookie_bytes)
            .ok_or(InvalidCookie)?;
        if batch.entry_csns.len() > policy.max_sync_entries {
            return Err(TooManyEntries);
        }
        let mut previous = match (&self.current, batch.previous) {
            (None, None) => 0,
            (Some(current), Some(cookie))
                if cookie.len() == current.bytes && cookie.len() <= policy.max_cookie_bytes =>
            {
                self.verify(current, cookie)?;
                current.csn
            }
            _ => return Err(InvalidCookie),
        };
        if batch.through_csn <= previous {
            return Err(CsnRegression);
        }
        for &csn in batch.entry_csns {
            if csn <= previous || csn > batch.through_csn {
                return Err(CsnRegression);
            }
            previous = csn;
        }

        let message = self.message(batch.through_csn, expires_at, batch.nonce)?;
        let tag = self.signer.sign(&message).ok_or(Unavailable)?;
        let digest = (self.digest)(&tag, batch.nonce).ok_or(InvalidCookie)?;
        if self.current.as_ref().is_some_and(|c| digest == c.digest) {
            return Err(InvalidCookie);
        }
        let mut wire = Vec::new();
        wire.try_reserve_exact(bytes).map_err(|_| Unavailable)?;
        wire.extend_from_slice(&tag);
        wire.extend_from_slice(batch.nonce);
        self.current = Some(Checkpoint {
            digest,
            bytes,
            csn: batch.through_csn,
            expires_at,
        });
        self.last_now = now;
        Ok(Cookie(wire))
    }

    fn verify(&self, current: &Checkpoint<D>, cookie: &[u8]) -> Result<(), Denied> {
        let (tag, nonce) = cookie
            .split_first_chunk::<TAG_BYTES>()
            .ok_or(Denied::InvalidCookie)?;
        let digest = (self.digest)(tag, nonce).ok_or(Denied::InvalidCookie)?;
        let message = self.message(current.csn, current.expires_at, nonce)?;
        let valid = (digest == current.digest) & self.signer.verify(&message, tag);
        if !valid {
            return Err(Denied::InvalidCookie);
        }
        Ok(())
    }

    // Fixed-width fields, followed by the only variable field.
    fn message(&self, csn: u64, expires_at: i64, nonce: &[u8]) -> Result<Vec<u8>, Denied> {
        let mut message = Vec::new();
        let bytes = (DOMAIN.len() + 5 * 8)
            .checked_add(nonce.len())
            .ok_or(Denied::InvalidCookie)?;
        message
            .try_reserve_exact(bytes)
            .map_err(|_| Denied::Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&self.binding.user_id.to_be_bytes());
        message.extend_from_slice(&self.binding.generation.to_be_bytes());
        message.extend_from_slice(&csn.to_be_bytes());
        message.extend_from_slice(&expires_at.to_be_bytes());
        message.extend_from_slice(nonce);
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use Denied::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        user_id: 19,
        generation: 3,
    };
    const USER: Actor = Actor {
        domain_id: Some(BINDING.tenant_id),
        user_id: BINDING.user_id,
        generation: BINDING.generation,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_cookie_bytes: TAG_BYTES + 2,
        max_sync_entries: 2,
        ttl_seconds: 10,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };

    // Distinct messages get distinct tags. Old signatures remain verifiable,
    // so single use and binding have to be enforced by the guard itself.
    #[derive(Default)]
    struct Recorder {
        messages: RefCell<Vec<Vec<u8>>>,
        unavailable: Cell<bool>,
        zero: Cell<bool>,
        key: u8,
    }

    impl CookieSigner for &Recorder {
        fn sign(&self, message: &[u8]) -> Option<[u8; TAG_BYTES]> {
            if self.unavailable.get() {
                return None;
            }
            if self.zero.get() {
                return Some([0; TAG_BYTES]);
            }
            let mut messages = self.messages.borrow_mut();
            let id = match messages.iter().position(|m| m == message) {
                Some(id) => id,
                None => {
                    messages.push(message.to_vec());
                    messages.len() - 1
                }
            };
            let mut tag = [u8::try_from(id + 1).ok()?; TAG_BYTES];
            tag[0] = self.key;
            Some(tag)
        }

        fn verify(&self, message: &[u8], tag: &[u8; TAG_BYTES]) -> bool {
            tag[0] == self.key
                && tag[1..].iter().all(|b| *b == tag[1])
                && tag[1].checked_sub(1).is_some_and(|id| {
                    self.messages
                        .borrow()
                        .get(usize::from(id))
                        .is_some_and(|m| m == message)
                })
        }
    }

    type Guard<'a> = SyncReplCookieGuard<&'a Recorder, [u8; TAG_BYTES]>;

    // Deliberately leave nonce validation to the signer in these tests.
    fn test_digest(tag: &[u8; TAG_BYTES], _: &[u8]) -> Option<[u8; TAG_BYTES]> {
        (*tag != [0; TAG_BYTES]).then_some(*tag)
    }

    fn guard(signer: &Recorder) -> Result<Guard<'_>, Denied> {
        Guard::bind(BINDING, USER, signer, test_digest)
    }

    fn batch(previous: Option<&Cookie>, through_csn: u64) -> Batch<'_> {
        Batch {
            previous: previous.map(Cookie::as_bytes),
            entry_csns: &[],
            through_csn,
            nonce: &[0, 255],
        }
    }

    fn advance(guard: &mut Guard<'_>, batch: Batch<'_>, now: i64) -> Result<Cookie, Denied> {
        guard.advance_as(LIVE, || Some(USER), batch, now)
    }

    #[test]
    fn requires_matching_direct_principal_at_bind_and_on_every_advance() -> Result<(), Denied> {
        let signer = Recorder::default();
        assert_eq!(
            Guard::bind(BINDING, USER, &signer, |tag, _| Some(*tag)).err(),
            Some(Unavailable)
        );
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::bind(binding, USER, &signer, test_digest).err(),
                Some(BindingMismatch)
            );
        }
        let mut guard = guard(&signer)?;
        for actor in [
            Actor {
                domain_id: None,
                ..USER
            },
            Actor {
                domain_id: Some(8),
                ..USER
            },
            Actor {
                user_id: 20,
                ..USER
            },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                generation: 4,
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            assert_eq!(
                Guard::bind(BINDING, actor, &signer, test_digest).err(),
                Some(AccessDenied)
            );
            assert_eq!(
                guard
                    .advance_as(LIVE, || Some(actor), batch(None, 1), -1)
                    .err(),
                Some(AccessDenied)
            );
        }
        assert_eq!(
            guard.advance(LIVE, None, batch(None, 1), 0).err(),
            Some(AccessDenied)
        );
        assert!(signer.messages.borrow().is_empty());
        advance(&mut guard, batch(None, 1), 0)?;
        Ok(())
    }

    #[test]
    fn terminal_observation_precedes_auth_clock_policy_and_is_binding_local() -> Result<(), Denied>
    {
        let signer = Recorder::default();
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                user_id: 20,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ];
        for (state, reason) in [(State::Revoked, Revoked), (State::Aborted, Aborted)] {
            let mut guard = guard(&signer)?;
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(BindingMismatch));
            }
            let cookie = advance(&mut guard, batch(None, 1), 1)?;
            let live = Live {
                state,
                policy: Policy {
                    ttl_seconds: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                guard.advance(live, None, batch(None, 1), -1).err(),
                Some(reason)
            );
            for binding in foreign {
                assert_eq!(guard.observe(binding, State::Active), Err(BindingMismatch));
            }
            for later in [State::Active, State::Aborted, State::Revoked] {
                assert_eq!(guard.observe(BINDING, later), Err(reason));
            }
            assert_eq!(
                advance(&mut guard, batch(Some(&cookie), 2), i64::MAX).err(),
                Some(reason)
            );
            assert_eq!(advance(&mut guard, batch(None, 1), 1).err(), Some(reason));
        }
        let mut idle = guard(&signer)?;
        assert_eq!(idle.observe(BINDING, State::Aborted), Err(Aborted));
        assert_eq!(idle.observe(BINDING, State::Active), Err(Aborted));
        Ok(())
    }

    #[test]
    fn rejects_foreign_cookies_even_with_equal_nonce_time_and_csn() -> Result<(), Denied> {
        let signer = Recorder::default();
        let mut owner = guard(&signer)?;
        let cookie = advance(&mut owner, batch(None, 1), 0)?;
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                user_id: 20,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
        ] {
            let actor = Actor {
                domain_id: Some(binding.tenant_id),
                user_id: binding.user_id,
                generation: binding.generation,
                direct: true,
            };
            let mut other = Guard::bind(binding, actor, &signer, test_digest)?;
            let live = Live { binding, ..LIVE };
            let own = other.advance_as(live, || Some(actor), batch(None, 1), 0)?;
            assert_eq!(
                other
                    .advance_as(live, || Some(actor), batch(Some(&cookie), 2), 0)
                    .err(),
                Some(InvalidCookie)
            );
            other.advance_as(live, || Some(actor), batch(Some(&own), 2), 0)?;
        }
        let fresh = Recorder {
            key: 1,
            ..Recorder::default()
        };
        let mut restarted = guard(&fresh)?;
        assert_eq!(
            advance(&mut restarted, batch(Some(&cookie), 2), 0).err(),
            Some(InvalidCookie)
        );
        advance(&mut restarted, batch(None, 1), 0)?;
        assert_eq!(
            advance(&mut restarted, batch(Some(&cookie), 2), 0).err(),
            Some(InvalidCookie)
        );
        Ok(())
    }

    #[test]
    fn rejects_tampering_zero_missing_and_spent_cookies_without_spending_current(
    ) -> Result<(), Denied> {
        let signer = Recorder::default();
        let mut guard = guard(&signer)?;
        let first = advance(&mut guard, batch(None, 1), 0)?;
        assert_eq!(first.as_bytes().len(), POLICY.max_cookie_bytes);
        let mut bad_tag = first.0.clone();
        bad_tag[TAG_BYTES - 1] ^= 1;
        let mut bad_nonce = first.0.clone();
        bad_nonce[TAG_BYTES] ^= 1;
        for previous in [
            None,
            Some(&[][..]),
            Some(&[0; TAG_BYTES + 2]),
            Some(&bad_tag),
            Some(&bad_nonce),
            Some(&first.as_bytes()[..TAG_BYTES]),
            Some(&[1; TAG_BYTES + 3]),
        ] {
            let attempt = Batch {
                previous,
                ..batch(None, 2)
            };
            assert_eq!(advance(&mut guard, attempt, 1).err(), Some(InvalidCookie));
        }
        let second = advance(&mut guard, batch(Some(&first), 2), 0)?;
        assert_eq!(
            advance(&mut guard, batch(Some(&first), 3), 0).err(),
            Some(InvalidCookie)
        );
        advance(&mut guard, batch(Some(&second), 3), 0)?;
        Ok(())
    }

    #[test]
    fn a_tighter_live_limit_also_bounds_the_presented_cookie() -> Result<(), Denied> {
        let signer = Recorder::default();
        let mut guard = guard(&signer)?;
        let first = advance(&mut guard, batch(None, 1), 0)?;
        let tight = Live {
            policy: Policy {
                max_cookie_bytes: TAG_BYTES,
                ..POLICY
            },
            ..LIVE
        };
        let next = || Batch {
            nonce: &[],
            ..batch(Some(&first), 2)
        };
        assert_eq!(
            guard.advance_as(tight, || Some(USER), next(), 1).err(),
            Some(InvalidCookie)
        );
        let second = advance(&mut guard, next(), 1)?;
        let final_batch = Batch {
            nonce: &[],
            ..batch(Some(&second), 3)
        };
        let third = guard.advance_as(tight, || Some(USER), final_batch, 2)?;
        assert_eq!(third.as_bytes().len(), TAG_BYTES);
        Ok(())
    }

    #[test]
    fn strict_entry_order_and_watermark_cover_empty_batches_and_gaps() -> Result<(), Denied> {
        let signer = Recorder::default();
        let mut guard = guard(&signer)?;
        assert_eq!(
            advance(&mut guard, batch(None, 0), 0).err(),
            Some(CsnRegression)
        );
        let first = advance(
            &mut guard,
            Batch {
                entry_csns: &[1, 3],
                ..batch(None, 5)
            },
            0,
        )?;
        for (through, entries) in [
            (4, &[][..]),
            (5, &[]),
            (9, &[4, 8]),
            (9, &[5]),
            (9, &[6, 6]),
            (9, &[7, 6]),
            (9, &[6, 10]),
        ] {
            let attempt = Batch {
                entry_csns: entries,
                ..batch(Some(&first), through)
            };
            assert_eq!(advance(&mut guard, attempt, 1).err(), Some(CsnRegression));
        }
        let too_many = Batch {
            entry_csns: &[6, 7, 8],
            ..batch(Some(&first), 8)
        };
        assert_eq!(advance(&mut guard, too_many, 1).err(), Some(TooManyEntries));
        let last = advance(&mut guard, batch(Some(&first), u64::MAX), 1)?;
        assert_eq!(
            advance(&mut guard, batch(Some(&last), 0), 1).err(),
            Some(CsnRegression)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_time_or_expire_current() -> Result<(), Denied> {
        let signer = Recorder::default();
        let mut guard = guard(&signer)?;
        let first = advance(&mut guard, batch(None, 1), 1)?;
        for policy in [
            Policy {
                max_cookie_bytes: 0,
                ..POLICY
            },
            Policy {
                max_cookie_bytes: TAG_BYTES - 1,
                ..POLICY
            },
            Policy {
                max_cookie_bytes: MAX_COOKIE_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_sync_entries: 0,
                ..POLICY
            },
            Policy {
                max_sync_entries: MAX_SYNC_ENTRIES + 1,
                ..POLICY
            },
            Policy {
                ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                ttl_seconds: MAX_TTL_SECONDS + 1,
                ..POLICY
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                guard
                    .advance_as(live, || Some(USER), batch(Some(&first), 2), 100)
                    .err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                advance(&mut guard, batch(Some(&first), 2), now).err(),
                Some(InvalidTime)
            );
        }
        advance(&mut guard, batch(Some(&first), 2), 1)?;
        Ok(())
    }

    #[test]
    fn expiry_is_exclusive_and_cannot_be_undone() -> Result<(), Denied> {
        let signer = Recorder::default();
        for (ttl_seconds, now) in [(10, 11), (20, 11), (5, 6)] {
            let mut guard = guard(&signer)?;
            let first = advance(&mut guard, batch(None, 1), 1)?;
            let live = Live {
                policy: Policy {
                    ttl_seconds,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                guard
                    .advance_as(live, || Some(USER), batch(Some(&first), 2), now)
                    .err(),
                Some(Expired)
            );
            assert_eq!(
                advance(&mut guard, batch(Some(&first), 2), 2).err(),
                Some(Expired)
            );
        }
        Ok(())
    }

    #[test]
    fn issuance_failures_are_atomic_and_inclusive_limits_work() -> Result<(), Denied> {
        let signer = Recorder::default();
        let mut guard = guard(&signer)?;
        let oversized = Batch {
            nonce: &[1; 3],
            ..batch(None, 1)
        };
        assert_eq!(advance(&mut guard, oversized, 0).err(), Some(InvalidCookie));
        let first = advance(&mut guard, batch(None, 1), 0)?;
        signer.unavailable.set(true);
        assert_eq!(
            advance(&mut guard, batch(Some(&first), 2), 9).err(),
            Some(Unavailable)
        );
        signer.unavailable.set(false);
        signer.zero.set(true);
        assert_eq!(
            advance(&mut guard, batch(Some(&first), 2), 9).err(),
            Some(InvalidCookie)
        );
        signer.zero.set(false);
        let policy = Policy {
            max_cookie_bytes: MAX_COOKIE_BYTES,
            max_sync_entries: MAX_SYNC_ENTRIES,
            ttl_seconds: MAX_TTL_SECONDS,
        };
        let entries: Vec<_> = (2_u64..).take(MAX_SYNC_ENTRIES).collect();
        let next = Batch {
            nonce: &[1; MAX_COOKIE_BYTES - TAG_BYTES],
            entry_csns: &entries,
            ..batch(Some(&first), u64::MAX)
        };
        let cookie = guard.advance_as(Live { policy, ..LIVE }, || Some(USER), next, 0)?;
        assert_eq!(cookie.as_bytes().len(), MAX_COOKIE_BYTES);
        Ok(())
    }
}
