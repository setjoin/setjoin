//! RFC 2696 admission for one tenant. Serialize calls and sample trusted
//! monotonic seconds under the same lock. Keep each Search private to its
//! originating bind. Never recreate a lost search from the wire. Observe
//! disconnects, rebinds and failed delivery as aborts.
//!
//! Reauthorize directory visibility and enforce aggregate GAL limits on every
//! read. Discard buffered rows on refusal. Only send the cookie to the caller,
//! with uniform wire errors and no search data in logs.
#![forbid(unsafe_code)]

pub use crate::ldap_paged_size_floor_guard::{Request, State, COOKIE_BYTES};
pub use crate::paged_results_cookie_guard::MAX_ACTIVE_PER_TENANT;
pub use crate::search_page_cap_guard::{
    Denial, PageKey, Response, MAX_PAGES, MAX_PAGE_SIZE, MAX_TTL_SECONDS,
};
use setjoin_authz::principals::UserPrincipal;
use Denial::*;

pub const MAX_COOKIE_BYTES: usize = crate::control_allowlist::MAX_VALUE_BYTES;
pub const MAX_ACTIVE_PER_USER: usize = 16;
const DOMAIN: &[u8] = b"setjoin/ldap/paged-cookie-cap/v1\0";

/// Server-derived SHA-256 hashes only. Include scope, projection, ABP and
/// all other invariant search parameters in the filter hash. Exclude message
/// ID, cookie and requested page size.
#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
    pub bind_dn_hash: [u8; 32],
    pub search_base_hash: [u8; 32],
    pub filter_hash: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_page_size: i64,
    pub max_pages: usize,
    pub max_cookie_bytes: usize,
    pub max_active_cursors: usize,
    pub max_per_user: usize,
    pub ttl_seconds: u64,
}

impl Policy {
    pub const CEILING: Self = Self {
        max_page_size: MAX_PAGE_SIZE,
        max_pages: MAX_PAGES,
        max_cookie_bytes: MAX_COOKIE_BYTES,
        max_active_cursors: MAX_ACTIVE_PER_TENANT,
        max_per_user: MAX_ACTIVE_PER_USER,
        ttl_seconds: MAX_TTL_SECONDS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_page_size).contains(&self.max_page_size)
            || !(1..=ceiling.max_pages).contains(&self.max_pages)
            || !(COOKIE_BYTES..=ceiling.max_cookie_bytes).contains(&self.max_cookie_bytes)
            || !(1..=ceiling.max_active_cursors).contains(&self.max_active_cursors)
            || !(1..=ceiling.max_per_user).contains(&self.max_per_user)
            || self.max_per_user > self.max_active_cursors
            || !(1..=ceiling.ttl_seconds).contains(&self.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

/// Independently resolved lifecycle evidence. Never derive state from the
/// client's size-zero request, which must authenticate like any continuation.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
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
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

/// Non-cloneable server handle. A closed handle keeps its own fence without
/// occupying a tenant slot or requiring an unbounded tombstone table.
#[must_use]
pub struct Search {
    instance: [u8; 32],
    binding: Binding,
    serial: Option<u64>,
    terminal: Option<Denial>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub offset: u64,
    pub page_size: usize,
}

struct Cursor<D> {
    serial: u64,
    user_id: i64,
    started: i64,
    expires_at: i64,
    max_pages: usize,
    offset: u64,
    // One pin per non-final page, bounded by max_pages. Only the latest
    // authorizes a read and it is spent as soon as a page is pending.
    issued: Vec<D>,
    pending_size: Option<usize>,
}

/// Use the host's ldap_search_page_key! with a dedicated random HMAC-SHA256
/// key. It provides full verify_slice verification and SHA-256 CtOutput pins.
pub struct LdapPagedCookieCapGuard<K: PageKey> {
    tenant_id: i64,
    instance: [u8; 32],
    ceiling: Policy,
    key: K,
    last_now: i64,
    serial: u64,
    active: Vec<Cursor<K::Digest>>,
}

impl<K: PageKey> LdapPagedCookieCapGuard<K> {
    /// Generate a fresh random instance for every ledger, including restarts.
    pub fn new(
        tenant_id: i64,
        instance: [u8; 32],
        ceiling: Policy,
        key: K,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || K::ct_output(instance) == K::ct_output([0; 32]) {
            return Err(InvalidBinding);
        }
        ceiling.validate(Policy::CEILING)?;
        Ok(Self {
            tenant_id,
            instance,
            ceiling,
            key,
            last_now: 0,
            serial: 0,
            active: Vec::new(),
        })
    }

    /// Prepare a handle for a new search. No slot is allocated until admission.
    pub fn search(&self, binding: Binding) -> Result<Search, Denial> {
        let zero = K::ct_output([0; 32]);
        if binding.tenant_id != self.tenant_id
            || binding.user_id <= 0
            || binding.generation == 0
            || K::ct_output(binding.bind_dn_hash) == zero
            || K::ct_output(binding.search_base_hash) == zero
            || K::ct_output(binding.filter_hash) == zero
        {
            return Err(InvalidBinding);
        }
        Ok(Search {
            instance: self.instance,
            binding,
            serial: None,
            terminal: None,
        })
    }

    /// Apply trusted evidence even when the clock, policy or user is missing.
    pub fn observe(
        &mut self,
        search: &mut Search,
        binding: Binding,
        state: State,
    ) -> Result<(), Denial> {
        let original = search.binding;
        let same = |a, b| K::ct_output(a) == K::ct_output(b);
        if binding.tenant_id != self.tenant_id
            || binding.tenant_id != original.tenant_id
            || binding.user_id != original.user_id
            || binding.generation != original.generation
            || !(same(search.instance, self.instance)
                & same(binding.bind_dn_hash, original.bind_dn_hash)
                & same(binding.search_base_hash, original.search_base_hash)
                & same(binding.filter_hash, original.filter_hash))
        {
            return Err(InvalidBinding);
        }
        if let Some(reason) = search.terminal {
            return Err(reason);
        }
        match state {
            State::Active => Ok(()),
            State::Aborted => Err(self.close(search, Aborted)),
            State::Revoked => Err(self.close(search, Revoked)),
            State::Replay => Err(self.close(search, Replay)),
        }
    }

    fn close(&mut self, search: &mut Search, reason: Denial) -> Denial {
        if let Some(id) = search.serial.take() {
            self.active.retain(|c| c.serial != id);
        }
        search.terminal = Some(reason);
        reason
    }

    fn check(
        &mut self,
        search: &mut Search,
        live: Live,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<i64, Denial> {
        self.observe(search, live.binding, live.state)?;
        actor()
            .ok_or(AccessDenied)?
            .require_direct_user(live.binding)?;
        live.policy.validate(self.ceiling)?;
        if now < 0 || now < self.last_now {
            return Err(InvalidClock);
        }
        let ttl = i64::try_from(live.policy.ttl_seconds).map_err(|_| InvalidPolicy)?;
        let deadline = now.checked_add(ttl).ok_or(InvalidClock)?;
        if search.serial.is_none() && self.serial == u64::MAX {
            return Err(Unavailable);
        }
        self.last_now = now;
        self.active.retain(|c| now < c.expires_at);
        if let Some(id) = search.serial {
            let Some(cursor) = self.active.iter_mut().find(|c| c.serial == id) else {
                return Err(self.close(search, Expired));
            };
            // Search-wide limits can tighten but never reset between pages.
            let end = cursor.started.checked_add(ttl).ok_or(InvalidClock)?;
            cursor.expires_at = cursor.expires_at.min(end);
            cursor.max_pages = cursor.max_pages.min(live.policy.max_pages);
            if now >= cursor.expires_at {
                return Err(self.close(search, Expired));
            }
        }
        Ok(deadline)
    }

    /// Fetch at most page_size entries from the returned server offset.
    /// None denotes a successful RFC 2696 abandon with no read.
    pub fn admit(
        &mut self,
        search: &mut Search,
        user: Option<&UserPrincipal>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Option<Page>, Denial> {
        self.begin(search, live, request, now, || user.map(Actor::from))
    }

    fn begin(
        &mut self,
        search: &mut Search,
        live: Live,
        request: Request<'_>,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<Option<Page>, Denial> {
        let deadline = self.check(search, live, now, actor)?;
        let policy = live.policy;
        if !(0..=policy.max_page_size).contains(&request.page_size) {
            return Err(InvalidSize);
        }
        let page_size = usize::try_from(request.page_size).map_err(|_| InvalidSize)?;
        if request.cookie.len() > policy.max_cookie_bytes {
            return Err(InvalidCookie);
        }
        let Some(id) = search.serial else {
            if !request.cookie.is_empty() || page_size == 0 {
                return Err(InvalidCookie);
            }
            let user_id = search.binding.user_id;
            if self.active.len() >= policy.max_active_cursors
                || self.active.iter().filter(|c| c.user_id == user_id).count()
                    >= policy.max_per_user
            {
                return Err(LimitExceeded);
            }
            let serial = self.serial.checked_add(1).ok_or(Unavailable)?;
            self.active.try_reserve(1).map_err(|_| Unavailable)?;
            self.active.push(Cursor {
                serial,
                user_id,
                started: now,
                expires_at: deadline,
                max_pages: policy.max_pages,
                offset: 0,
                issued: Vec::new(),
                pending_size: Some(page_size),
            });
            self.serial = serial;
            search.serial = Some(serial);
            return Ok(Some(Page {
                offset: 0,
                page_size,
            }));
        };

        let cursor = self
            .active
            .iter_mut()
            .find(|c| c.serial == id)
            .ok_or(Expired)?;
        match Self::verify(&self.key, search, cursor, request.cookie) {
            Err(Replay) => return Err(self.close(search, Replay)),
            result => result?,
        }
        if page_size == 0 {
            self.close(search, Aborted);
            return Ok(None);
        }
        if cursor.issued.len() >= cursor.max_pages {
            return Err(LimitExceeded);
        }
        cursor.pending_size = Some(page_size);
        Ok(Some(Page {
            offset: cursor.offset,
            page_size,
        }))
    }

    /// Recheck before releasing buffered rows. Only actual returned rows
    /// advance the cursor. Encode a missing response cookie as an empty string.
    pub fn finish(
        &mut self,
        search: &mut Search,
        user: Option<&UserPrincipal>,
        live: Live,
        returned: usize,
        more: bool,
        now: i64,
    ) -> Result<Response, Denial> {
        self.commit(search, live, returned, more, now, || user.map(Actor::from))
    }

    fn commit(
        &mut self,
        search: &mut Search,
        live: Live,
        returned: usize,
        more: bool,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<Response, Denial> {
        self.check(search, live, now, actor)?;
        let id = search.serial.ok_or(InvalidPage)?;
        let cursor = self
            .active
            .iter_mut()
            .find(|c| c.serial == id)
            .ok_or(Expired)?;
        let size = cursor.pending_size.ok_or(InvalidPage)?;
        if returned > size || (more && returned == 0) {
            return Err(InvalidPage);
        }
        if size > usize::try_from(live.policy.max_page_size).map_err(|_| InvalidPolicy)? {
            return Err(InvalidSize);
        }
        let page = cursor.issued.len().checked_add(1).ok_or(LimitExceeded)?;
        if page > cursor.max_pages || (more && page == cursor.max_pages) {
            return Err(LimitExceeded);
        }
        if !more {
            self.close(search, Complete);
            return Ok(Response { cookie: None });
        }
        let rows = u64::try_from(returned).map_err(|_| LimitExceeded)?;
        let offset = cursor.offset.checked_add(rows).ok_or(LimitExceeded)?;
        let message = Self::message(search, id, page, offset)?;
        let tag = self.key.sign(&message).ok_or(Unavailable)?;
        let pin = Self::pin(&tag).ok_or(Unavailable)?;
        if cursor.issued.contains(&pin) {
            return Err(Unavailable);
        }
        cursor.issued.try_reserve(1).map_err(|_| Unavailable)?;
        cursor.issued.push(pin);
        cursor.offset = offset;
        cursor.pending_size = None;
        Ok(Response { cookie: Some(tag) })
    }

    fn message(search: &Search, id: u64, page: usize, offset: u64) -> Result<Vec<u8>, Denial> {
        let b = search.binding;
        let page = u64::try_from(page).map_err(|_| LimitExceeded)?;
        let mut message = Vec::new();
        message
            .try_reserve_exact(DOMAIN.len() + 4 * 32 + 6 * 8)
            .map_err(|_| Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&search.instance);
        message.extend_from_slice(&b.tenant_id.to_be_bytes());
        message.extend_from_slice(&b.user_id.to_be_bytes());
        message.extend_from_slice(&b.generation.to_be_bytes());
        message.extend_from_slice(&b.bind_dn_hash);
        message.extend_from_slice(&b.search_base_hash);
        message.extend_from_slice(&b.filter_hash);
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&page.to_be_bytes());
        message.extend_from_slice(&offset.to_be_bytes());
        Ok(message)
    }

    fn pin(tag: &[u8; COOKIE_BYTES]) -> Option<K::Digest> {
        let zero = K::ct_output([0; 32]);
        let pin = K::cookie_digest(tag);
        ((K::ct_output(*tag) != zero) & (pin != zero)).then_some(pin)
    }

    fn verify(
        key: &K,
        search: &Search,
        cursor: &Cursor<K::Digest>,
        bytes: &[u8],
    ) -> Result<(), Denial> {
        let tag = bytes.try_into().map_err(|_| InvalidCookie)?;
        let pin = Self::pin(tag).ok_or(InvalidCookie)?;
        let (current, spent) = cursor.issued.split_last().ok_or(InvalidCookie)?;
        let replay = spent.iter().fold(false, |found, old| found | (*old == pin));
        let matches = *current == pin;
        if replay || (matches && cursor.pending_size.is_some()) {
            return Err(Replay);
        }
        if !matches
            || !key.verify(
                &Self::message(search, cursor.serial, cursor.issued.len(), cursor.offset)?,
                tag,
            )
        {
            return Err(InvalidCookie);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paged_cookie_guard::CookieSigner;
    use std::hash::{DefaultHasher, Hasher};

    const BINDING: Binding = Binding {
        tenant_id: 11,
        user_id: 12,
        generation: 13,
        bind_dn_hash: [1; 32],
        search_base_hash: [2; 32],
        filter_hash: [3; 32],
    };
    const USER: Actor = Actor {
        domain: Some(11),
        user_id: 12,
        generation: 13,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_page_size: 4,
        max_pages: 3,
        max_cookie_bytes: COOKIE_BYTES,
        max_active_cursors: 3,
        max_per_user: 2,
        ttl_seconds: 10,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };

    // Test double with independently controllable signing and verification.
    #[derive(Default)]
    struct TestKey {
        forced: Option<[u8; 32]>,
        reject: bool,
    }

    impl CookieSigner for TestKey {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            let mut hash = DefaultHasher::new();
            hash.write(message);
            let mut tag = [0; 32];
            *tag.first_chunk_mut()? = hash.finish().to_be_bytes();
            Some(self.forced.unwrap_or(tag))
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            !self.reject && self.sign(message).as_ref() == Some(tag)
        }
    }

    impl PageKey for TestKey {
        type Digest = [u8; 32];

        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }

        fn cookie_digest(tag: &[u8; 32]) -> Self::Digest {
            tag.map(|b| !b)
        }
    }

    type Guard = LdapPagedCookieCapGuard<TestKey>;

    fn guard() -> Guard {
        Guard::new(11, [4; 32], POLICY, TestKey::default()).unwrap()
    }

    fn req(page_size: i64, cookie: &[u8]) -> Request<'_> {
        Request { page_size, cookie }
    }

    fn start(g: &mut Guard) -> (Search, [u8; COOKIE_BYTES]) {
        let mut s = g.search(BINDING).unwrap();
        assert_eq!(
            g.begin(&mut s, LIVE, req(4, &[]), 1, || Some(USER)),
            Ok(Some(Page {
                offset: 0,
                page_size: 4
            }))
        );
        let response = g.commit(&mut s, LIVE, 2, true, 1, || Some(USER)).unwrap();
        (s, response.cookie.unwrap())
    }

    #[test]
    fn actual_rows_advance_and_last_page_cannot_issue_another_cookie() {
        let mut g = guard();
        let (mut s, first) = start(&mut g);
        assert_eq!(
            g.begin(&mut s, LIVE, req(1, &first), 2, || Some(USER)),
            Ok(Some(Page {
                offset: 2,
                page_size: 1
            }))
        );
        for count in [0, 2, usize::MAX] {
            assert_eq!(
                g.commit(&mut s, LIVE, count, true, 2, || Some(USER)).err(),
                Some(InvalidPage)
            );
        }
        let second = g
            .commit(&mut s, LIVE, 1, true, 2, || Some(USER))
            .unwrap()
            .cookie
            .unwrap();
        assert_eq!(
            g.commit(&mut s, LIVE, 1, true, 2, || Some(USER)).err(),
            Some(InvalidPage)
        );
        assert_eq!(
            g.begin(&mut s, LIVE, req(3, &second), 3, || Some(USER)),
            Ok(Some(Page {
                offset: 3,
                page_size: 3
            }))
        );
        assert_eq!(
            g.commit(&mut s, LIVE, 1, true, 3, || Some(USER)).err(),
            Some(LimitExceeded)
        );
        assert!(g
            .commit(&mut s, LIVE, 1, false, 3, || Some(USER))
            .unwrap()
            .cookie
            .is_none());
        assert!(g.active.is_empty());
        assert_eq!(g.observe(&mut s, BINDING, State::Active), Err(Complete));
    }

    #[test]
    fn replay_during_or_after_read_only_closes_its_own_search() {
        for finish in [false, true] {
            let mut g = guard();
            let (mut a, old) = start(&mut g);
            let (mut b, other) = start(&mut g);
            assert_eq!(
                g.begin(&mut b, LIVE, req(0, &old), 1, || Some(USER)),
                Err(InvalidCookie)
            );
            g.begin(&mut a, LIVE, req(1, &old), 2, || Some(USER))
                .unwrap();
            if finish {
                let _response = g.commit(&mut a, LIVE, 1, true, 2, || Some(USER)).unwrap();
            }
            assert_eq!(
                g.begin(&mut a, LIVE, req(1, &old), 3, || Some(USER)),
                Err(Replay)
            );
            assert_eq!(g.admit(&mut a, None, LIVE, req(1, &[]), -1), Err(Replay));
            assert_eq!(g.active.len(), 1);
            assert_eq!(
                g.begin(&mut b, LIVE, req(0, &other), 3, || Some(USER)),
                Ok(None)
            );
            assert_eq!(g.observe(&mut b, BINDING, State::Active), Err(Aborted));
            assert!(g.active.is_empty());
        }
    }

    #[test]
    fn binding_is_checked_before_terminal_evidence_and_before_disclosure() {
        for (state, denial) in [
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Replay, Replay),
        ] {
            let mut g = guard();
            let (mut s, _) = start(&mut g);
            let foreign = [
                Binding {
                    tenant_id: 99,
                    ..BINDING
                },
                Binding {
                    user_id: 99,
                    ..BINDING
                },
                Binding {
                    generation: 99,
                    ..BINDING
                },
                Binding {
                    bind_dn_hash: [9; 32],
                    ..BINDING
                },
                Binding {
                    search_base_hash: [9; 32],
                    ..BINDING
                },
                Binding {
                    filter_hash: [9; 32],
                    ..BINDING
                },
            ];
            for binding in foreign {
                assert_eq!(g.observe(&mut s, binding, state), Err(InvalidBinding));
                let other = Search { binding, ..s };
                assert!(
                    Guard::message(&s, 1, 1, 2).unwrap()
                        != Guard::message(&other, 1, 1, 2).unwrap()
                );
            }
            assert_eq!(g.active.len(), 1);
            let invalid = Live {
                state,
                policy: Policy {
                    max_pages: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.admit(&mut s, None, invalid, req(-1, &[]), i64::MAX),
                Err(denial)
            );
            assert!(g.active.is_empty());
            for binding in foreign {
                assert_eq!(
                    g.observe(&mut s, binding, State::Active),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(
                g.finish(&mut s, None, LIVE, 0, false, -1).err(),
                Some(denial)
            );
            assert_eq!(g.last_now, 1);
        }
    }

    #[test]
    fn sealed_owner_and_nonzero_pins_required_before_admission() {
        let mut g = guard();
        assert_eq!(
            Guard::new(11, [0; 32], POLICY, TestKey::default()).err(),
            Some(InvalidBinding)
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
            Binding {
                bind_dn_hash: [0; 32],
                ..BINDING
            },
            Binding {
                search_base_hash: [0; 32],
                ..BINDING
            },
            Binding {
                filter_hash: [0; 32],
                ..BINDING
            },
        ] {
            assert_eq!(g.search(binding).err(), Some(InvalidBinding));
        }
        let (mut s, cookie) = start(&mut g);
        for actor in [
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(10),
                ..USER
            },
            Actor {
                user_id: 15,
                ..USER
            },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                generation: 14,
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            assert_eq!(
                g.begin(&mut s, LIVE, req(1, &cookie), 100, || Some(actor)),
                Err(AccessDenied)
            );
            assert_eq!(
                g.commit(&mut s, LIVE, 0, false, 100, || Some(actor)).err(),
                Some(AccessDenied)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.active.len(), 1);
    }

    #[test]
    fn invalid_clock_or_policy_cannot_poison_or_reap_the_table() {
        let mut g = guard();
        let (mut s, cookie) = start(&mut g);
        for policy in [
            Policy {
                max_page_size: 0,
                ..POLICY
            },
            Policy {
                max_page_size: 5,
                ..POLICY
            },
            Policy {
                max_pages: 0,
                ..POLICY
            },
            Policy {
                max_pages: 4,
                ..POLICY
            },
            Policy {
                max_active_cursors: 4,
                ..POLICY
            },
            Policy {
                max_active_cursors: 1,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 3,
                ..POLICY
            },
            Policy {
                ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                ttl_seconds: 11,
                ..POLICY
            },
            Policy {
                max_cookie_bytes: COOKIE_BYTES - 1,
                ..POLICY
            },
            Policy {
                max_cookie_bytes: COOKIE_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.begin(
                    &mut s,
                    Live { policy, ..LIVE },
                    req(1, &cookie),
                    100,
                    || Some(USER)
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX - 9, i64::MAX] {
            assert_eq!(
                g.begin(&mut s, LIVE, req(1, &cookie), now, || Some(USER)),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(
            g.begin(&mut s, LIVE, req(0, &cookie), 2, || Some(USER)),
            Ok(None)
        );
    }

    #[test]
    fn full_table_reclaims_at_absolute_deadline_including_pending_reads() {
        let mut g = guard();
        let (mut a, cookie) = start(&mut g);
        let (mut b, _) = start(&mut g);
        let mut waiting = g.search(BINDING).unwrap();
        assert_eq!(
            g.begin(&mut waiting, LIVE, req(1, &[]), 2, || Some(USER)),
            Err(LimitExceeded)
        );
        let peer = Live {
            binding: Binding {
                user_id: 17,
                ..BINDING
            },
            ..LIVE
        };
        let actor = || {
            Some(Actor {
                user_id: 17,
                ..USER
            })
        };
        let mut c = g.search(peer.binding).unwrap();
        g.begin(&mut c, peer, req(1, &[]), 2, actor).unwrap();
        let mut d = g.search(peer.binding).unwrap();
        assert_eq!(
            g.begin(&mut d, peer, req(1, &[]), 2, actor),
            Err(LimitExceeded)
        );
        g.begin(&mut a, LIVE, req(1, &cookie), 10, || Some(USER))
            .unwrap();
        g.begin(&mut waiting, LIVE, req(2, &[]), 11, || Some(USER))
            .unwrap();
        assert_eq!(g.active.len(), 2);
        assert_eq!(
            g.commit(&mut a, LIVE, 1, true, 11, || Some(USER)).err(),
            Some(Expired)
        );
        assert_eq!(
            g.begin(&mut b, LIVE, req(1, &[]), 11, || Some(USER)),
            Err(Expired)
        );
        assert_eq!(g.observe(&mut b, BINDING, State::Active), Err(Expired));
        assert_eq!(
            g.commit(&mut c, peer, 1, true, 12, actor).err(),
            Some(Expired)
        );
        assert_eq!(g.active.len(), 1);
    }

    #[test]
    fn tighter_live_policy_rechecked_at_finish_and_ttl_never_slides() {
        let mut g = guard();
        let (mut s, cookie) = start(&mut g);
        let short = Live {
            policy: Policy {
                ttl_seconds: 4,
                ..POLICY
            },
            ..LIVE
        };
        g.begin(&mut s, short, req(4, &cookie), 3, || Some(USER))
            .unwrap();
        let small = Live {
            policy: Policy {
                max_page_size: 3,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.commit(&mut s, small, 1, true, 4, || Some(USER)).err(),
            Some(InvalidSize)
        );
        let last = Live {
            policy: Policy {
                max_pages: 2,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.commit(&mut s, last, 1, true, 4, || Some(USER)).err(),
            Some(LimitExceeded)
        );
        assert_eq!(
            g.commit(&mut s, LIVE, 1, true, 4, || Some(USER)).err(),
            Some(LimitExceeded)
        );
        assert_eq!(
            g.commit(&mut s, LIVE, 1, true, 5, || Some(USER)).err(),
            Some(Expired)
        );
    }

    #[test]
    fn strict_sizes_and_authenticated_abandon_never_reset_an_offset() {
        let mut g = guard();
        let mut fresh = g.search(BINDING).unwrap();
        for size in [i64::MIN, -1, 5, i64::MAX] {
            assert_eq!(
                g.begin(&mut fresh, LIVE, req(size, &[]), 0, || Some(USER)),
                Err(InvalidSize)
            );
        }
        assert_eq!(
            g.begin(&mut fresh, LIVE, req(0, &[]), 0, || Some(USER)),
            Err(InvalidCookie)
        );
        assert!(g.active.is_empty());
        let (mut s, cookie) = start(&mut g);
        assert_eq!(
            g.begin(&mut fresh, LIVE, req(1, &cookie), 1, || Some(USER)),
            Err(InvalidCookie)
        );
        for bytes in [&[][..], &[1; 31], &[0; 32], &[255; 32], &[1; 32], &[1; 33]] {
            for size in [0, 1] {
                assert_eq!(
                    g.begin(&mut s, LIVE, req(size, bytes), 1, || Some(USER)),
                    Err(InvalidCookie)
                );
            }
        }
        g.key.reject = true;
        assert_eq!(
            g.begin(&mut s, LIVE, req(0, &cookie), 1, || Some(USER)),
            Err(InvalidCookie)
        );
        g.key.reject = false;
        assert_eq!(
            g.begin(&mut s, LIVE, req(4, &cookie), 1, || Some(USER)),
            Ok(Some(Page {
                offset: 2,
                page_size: 4
            }))
        );
        assert_eq!(
            g.finish(
                &mut s,
                None,
                Live {
                    state: State::Revoked,
                    ..LIVE
                },
                0,
                false,
                -1
            )
            .err(),
            Some(Revoked)
        );
    }

    #[test]
    fn cookies_cannot_cross_users_filters_or_ledger_instances() {
        let (mut original, cookie) = start(&mut guard());
        for (binding, actor, instance) in [
            (
                Binding {
                    user_id: 20,
                    ..BINDING
                },
                Actor {
                    user_id: 20,
                    ..USER
                },
                [4; 32],
            ),
            (
                Binding {
                    filter_hash: [5; 32],
                    ..BINDING
                },
                USER,
                [4; 32],
            ),
            (BINDING, USER, [6; 32]),
        ] {
            // Deliberately collide on serial, page and offset.
            let mut g = Guard::new(11, instance, POLICY, TestKey::default()).unwrap();
            let mut s = g.search(binding).unwrap();
            let live = Live { binding, ..LIVE };
            g.begin(&mut s, live, req(4, &[]), 1, || Some(actor))
                .unwrap();
            let own = g
                .commit(&mut s, live, 2, true, 1, || Some(actor))
                .unwrap()
                .cookie
                .unwrap();
            assert_eq!(
                g.observe(&mut original, binding, State::Revoked),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.begin(&mut s, live, req(1, &cookie), 2, || Some(actor)),
                Err(InvalidCookie)
            );
            assert_eq!(
                g.begin(&mut s, live, req(0, &own), 2, || Some(actor)),
                Ok(None)
            );
        }
    }

    #[test]
    fn exhausted_serial_and_offset_never_wrap() {
        let mut g = guard();
        g.serial = u64::MAX - 1;
        let (mut s, cookie) = start(&mut g);
        let mut fresh = g.search(BINDING).unwrap();
        assert_eq!(
            g.begin(&mut fresh, LIVE, req(1, &[]), 100, || Some(USER)),
            Err(Unavailable)
        );
        assert_eq!(g.last_now, 1);
        g.begin(&mut s, LIVE, req(1, &cookie), 2, || Some(USER))
            .unwrap();
        let cursor = g.active.first_mut().unwrap();
        cursor.offset = u64::MAX;
        assert_eq!(
            g.commit(&mut s, LIVE, 1, true, 3, || Some(USER)).err(),
            Some(LimitExceeded)
        );
        assert_eq!(g.active.first().unwrap().offset, u64::MAX);
    }

    #[test]
    fn failed_issuance_never_advances_or_reuses_a_cookie() {
        let mut g = guard();
        let (mut s, cookie) = start(&mut g);
        g.begin(&mut s, LIVE, req(1, &cookie), 1, || Some(USER))
            .unwrap();
        for tag in [[0; 32], [255; 32], cookie] {
            g.key.forced = Some(tag);
            assert_eq!(
                g.commit(&mut s, LIVE, 1, true, 2, || Some(USER)).err(),
                Some(Unavailable)
            );
        }
        g.key.forced = None;
        let next = g
            .commit(&mut s, LIVE, 1, true, 2, || Some(USER))
            .unwrap()
            .cookie
            .unwrap();
        assert_eq!(
            g.begin(&mut s, LIVE, req(1, &next), 2, || Some(USER)),
            Ok(Some(Page {
                offset: 3,
                page_size: 1
            }))
        );
    }
}
