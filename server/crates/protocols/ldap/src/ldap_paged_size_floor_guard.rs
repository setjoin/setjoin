//! Strict RFC 2696 admission for one GAL search. Keep guards in a bounded
//! per-tenant and per-user registry, private to the bind. Serialize observation,
//! admission and delivery. Drop terminal or expired searches, and never rebuild
//! a missing search from a cookie. Abort on rebind or failed I/O.
//!
//! The listener remains unwired. Recheck directory visibility for each page.
//! Use generic wire refusals and keep all identity and cookie data out of logs.
#![forbid(unsafe_code)]

pub use crate::search_page_cap_guard::{
    Binding, Denial, PageKey, Response, MAX_ENTRIES, MAX_PAGES, MAX_PAGE_SIZE, MAX_TTL_SECONDS,
};
use setjoin_authz::principals::UserPrincipal;
use Denial::*;

const DOMAIN: &[u8] = b"setjoin/ldap/paged-size-floor/v1\0";
pub const COOKIE_BYTES: usize = 32;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_page_size: i64,
    pub max_entries: usize,
    pub max_pages: usize,
}

impl Policy {
    pub const CEILING: Self = Self {
        max_page_size: MAX_PAGE_SIZE,
        max_entries: MAX_ENTRIES,
        max_pages: MAX_PAGES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_page_size).contains(&self.max_page_size)
            || !(1..=ceiling.max_entries).contains(&self.max_entries)
            || !(1..=ceiling.max_pages).contains(&self.max_pages)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Revoked,
    Aborted,
    Replay,
}

/// Independently resolved evidence for this search. Only trusted lifecycle
/// events may supply terminal states. Route wire cancellations through abandon.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    /// Server digest of the validated base, scope, filter, projection, ABP
    /// and other invariant search inputs, excluding size, cookie and message ID.
    pub query_digest: [u8; 32],
}

pub struct Request<'a> {
    /// Preserve the signed BER value until after the range check.
    pub page_size: i64,
    pub cookie: &'a [u8],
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
        if binding.tenant_id <= 0 || binding.user_id <= 0 || binding.generation == 0 {
            return Err(InvalidBinding);
        }
        if self.domain != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || !self.direct
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

struct Pending {
    size: usize,
    policy: Policy,
}

/// Use the host's `ldap_search_page_key!` adapter for HMAC-SHA256 verify_slice
/// and SHA-256 CtOutput equality. The only retained cookie material is a
/// bounded history of digests specific to this search.
pub struct LdapPagedSizeFloorGuard<K: PageKey> {
    binding: Binding,
    ceiling: Policy,
    search_id: [u8; 32],
    query_digest: [u8; 32],
    key: K,
    last_now: i64,
    expires_at: Option<i64>,
    entries: usize,
    issued: Vec<K::Digest>,
    pending: Option<Pending>,
    terminal: Option<Denial>,
}

impl<K: PageKey> LdapPagedSizeFloorGuard<K> {
    /// Use a fresh server-generated random search ID even for identical
    /// queries. Only create a guard for a new search with an empty cookie.
    pub fn new(
        binding: Binding,
        user: &UserPrincipal,
        ceiling: Policy,
        search_id: [u8; 32],
        query_digest: [u8; 32],
        key: K,
    ) -> Result<Self, Denial> {
        Self::bind(binding, user.into(), ceiling, search_id, query_digest, key)
    }

    fn bind(
        binding: Binding,
        actor: Actor,
        ceiling: Policy,
        search_id: [u8; 32],
        query_digest: [u8; 32],
        key: K,
    ) -> Result<Self, Denial> {
        actor.require_direct_user(binding)?;
        ceiling.validate(Policy::CEILING)?;
        let zero = K::ct_output([0; 32]);
        if K::ct_output(search_id) == zero || K::ct_output(query_digest) == zero {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            ceiling,
            search_id,
            query_digest,
            key,
            last_now: 0,
            expires_at: None,
            entries: 0,
            issued: Vec::new(),
            pending: None,
            terminal: None,
        })
    }

    /// Call even when no principal, policy or clock is available. Foreign
    /// evidence cannot discover or change the first terminal decision.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match state {
            State::Active => Ok(()),
            State::Revoked => Err(self.close(Revoked)),
            State::Aborted => Err(self.close(Aborted)),
            State::Replay => Err(self.close(Replay)),
        }
    }

    fn close(&mut self, reason: Denial) -> Denial {
        self.issued = Vec::new();
        self.pending = None;
        self.terminal = Some(reason);
        reason
    }

    /// Exclusive deadline for bind-local eviction, set on first admission.
    /// Subsequent pages cannot extend the search lifetime.
    pub fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<i64, Denial> {
        self.observe(live.binding, live.state)?;
        actor()
            .ok_or(AccessDenied)?
            .require_direct_user(self.binding)?;
        live.policy.validate(self.ceiling)?;
        if now < 0 || now < self.last_now {
            return Err(InvalidClock);
        }
        let ttl = i64::try_from(MAX_TTL_SECONDS).map_err(|_| InvalidPolicy)?;
        let deadline = now.checked_add(ttl).ok_or(InvalidClock)?;
        if K::ct_output(live.query_digest) != K::ct_output(self.query_digest) {
            return Err(InvalidCookie);
        }
        if self.expires_at.is_some_and(|end| now >= end) {
            return Err(self.close(Expired));
        }
        self.last_now = now;
        Ok(deadline)
    }

    /// Admit before reading. The caller must enforce the returned row limit.
    /// A request larger than the remaining budget is refused in full.
    pub fn admit(
        &mut self,
        user: Option<&UserPrincipal>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<usize, Denial> {
        self.begin(live, request, now, || user.map(Actor::from))
    }

    fn begin(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<usize, Denial> {
        let deadline = self.check(live, now, actor)?;
        let policy = live.policy;
        if !(1..=policy.max_page_size).contains(&request.page_size) {
            return Err(InvalidSize);
        }
        let size = usize::try_from(request.page_size).map_err(|_| InvalidSize)?;
        let pages = self.issued.len().checked_add(1).ok_or(LimitExceeded)?;
        let total = self.entries.checked_add(size).ok_or(LimitExceeded)?;
        if self.issued.is_empty() {
            if !request.cookie.is_empty() || self.pending.is_some() {
                return Err(InvalidCookie);
            }
        } else {
            self.verify(request.cookie)?;
        }
        if pages > policy.max_pages || total > policy.max_entries {
            return Err(LimitExceeded);
        }
        // All completed non-final pages issued exactly one continuation.
        // While pending, that last continuation is already spent.
        self.pending = Some(Pending { size, policy });
        self.expires_at.get_or_insert(deadline);
        Ok(size)
    }

    /// A zero-size RFC 2696 abandon must authenticate the outstanding cookie.
    /// It can never start a search, fetch a page or cancel another search.
    pub fn abandon(
        &mut self,
        user: Option<&UserPrincipal>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, now, || user.map(Actor::from))?;
        self.cancel(request)
    }

    fn cancel(&mut self, request: Request<'_>) -> Result<(), Denial> {
        if request.page_size != 0 {
            return Err(InvalidSize);
        }
        self.verify(request.cookie)?;
        self.close(Aborted);
        Ok(())
    }

    /// Recheck the sealed user and policy before releasing any buffered rows.
    /// Charge actual visible entries. Never advertise an unusable successor.
    pub fn finish(
        &mut self,
        user: Option<&UserPrincipal>,
        live: Live,
        returned: usize,
        more: bool,
        now: i64,
    ) -> Result<Response, Denial> {
        self.commit(live, returned, more, now, || user.map(Actor::from))
    }

    fn commit(
        &mut self,
        live: Live,
        returned: usize,
        more: bool,
        now: i64,
        actor: impl FnOnce() -> Option<Actor>,
    ) -> Result<Response, Denial> {
        self.check(live, now, actor)?;
        let policy = live.policy;
        let pending = self.pending.as_ref().ok_or(InvalidPage)?;
        if returned > pending.size || (more && returned == 0) {
            return Err(InvalidPage);
        }
        if pending.size > usize::try_from(policy.max_page_size).map_err(|_| InvalidPolicy)? {
            return Err(InvalidSize);
        }
        let pages = self.issued.len().checked_add(1).ok_or(LimitExceeded)?;
        let total = self.entries.checked_add(returned).ok_or(LimitExceeded)?;
        for limit in [pending.policy, policy] {
            if pages > limit.max_pages
                || total > limit.max_entries
                || (more && (pages == limit.max_pages || total == limit.max_entries))
            {
                return Err(LimitExceeded);
            }
        }
        let cookie = if more {
            Some(self.issue(pages)?)
        } else {
            self.close(Complete);
            None
        };
        self.entries = total;
        self.pending = None;
        Ok(Response { cookie })
    }

    fn message(&self, page: usize) -> Result<Vec<u8>, Denial> {
        let ordinal = u64::try_from(page).map_err(|_| LimitExceeded)?;
        let mut message = Vec::new();
        // Fixed-width fields. No client-controlled lengths or DN material.
        message
            .try_reserve_exact(DOMAIN.len() + 4 * 8 + 2 * 32)
            .map_err(|_| Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&self.binding.user_id.to_be_bytes());
        message.extend_from_slice(&self.binding.generation.to_be_bytes());
        message.extend_from_slice(&self.search_id);
        message.extend_from_slice(&self.query_digest);
        message.extend_from_slice(&ordinal.to_be_bytes());
        Ok(message)
    }

    fn pin(tag: &[u8; COOKIE_BYTES]) -> Option<K::Digest> {
        let zero = K::ct_output([0; 32]);
        let digest = K::cookie_digest(tag);
        ((K::ct_output(*tag) != zero) & (digest != zero)).then_some(digest)
    }

    fn issue(&mut self, page: usize) -> Result<[u8; COOKIE_BYTES], Denial> {
        let tag = self.key.sign(&self.message(page)?).ok_or(Unavailable)?;
        let digest = Self::pin(&tag).ok_or(Unavailable)?;
        if self.issued.contains(&digest) {
            return Err(Unavailable);
        }
        self.issued.try_reserve(1).map_err(|_| Unavailable)?;
        self.issued.push(digest);
        Ok(tag)
    }

    fn verify(&mut self, cookie: &[u8]) -> Result<(), Denial> {
        let tag = cookie.try_into().map_err(|_| InvalidCookie)?;
        let digest = Self::pin(tag).ok_or(InvalidCookie)?;
        let (current, spent) = self.issued.split_last().ok_or(InvalidCookie)?;
        let replay = spent
            .iter()
            .fold(false, |seen, old| seen | (*old == digest));
        let matches = *current == digest;
        if replay || (matches && self.pending.is_some()) {
            return Err(self.close(Replay));
        }
        if !matches || !self.key.verify(&self.message(self.issued.len())?, tag) {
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

    const OWNER: Binding = Binding {
        tenant_id: 7,
        user_id: 11,
        generation: 3,
    };
    const USER: Actor = Actor {
        domain: Some(7),
        user_id: 11,
        generation: 3,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_page_size: 3,
        max_entries: 5,
        max_pages: 3,
    };
    const SEARCH: [u8; 32] = [7; 32];
    const LIVE: Live = Live {
        binding: OWNER,
        state: State::Active,
        policy: POLICY,
        query_digest: [8; 32],
    };

    // Deterministic test double. Changes to any signed field change the tag.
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
            tag.first_chunk_mut::<8>()?
                .copy_from_slice(&hash.finish().to_be_bytes());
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

        fn cookie_digest(cookie: &[u8; 32]) -> Self::Digest {
            cookie.map(|b| !b)
        }
    }

    type Guard = LdapPagedSizeFloorGuard<TestKey>;

    fn guard() -> Guard {
        Guard::bind(
            OWNER,
            USER,
            POLICY,
            SEARCH,
            LIVE.query_digest,
            TestKey::default(),
        )
        .unwrap()
    }

    fn request(page_size: i64, cookie: &[u8]) -> Request<'_> {
        Request { page_size, cookie }
    }

    fn first(g: &mut Guard) -> [u8; 32] {
        assert_eq!(g.begin(LIVE, request(3, &[]), 1, || Some(USER)), Ok(3));
        g.commit(LIVE, 2, true, 2, || Some(USER))
            .unwrap()
            .cookie
            .unwrap()
    }

    #[test]
    fn owner_must_be_positive_direct_and_current_on_both_sides_of_the_read() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..OWNER
            },
            Binding {
                user_id: -1,
                ..OWNER
            },
            Binding {
                generation: 0,
                ..OWNER
            },
        ] {
            assert_eq!(USER.require_direct_user(binding), Err(InvalidBinding));
        }
        let mut g = guard();
        for actor in [
            None,
            Some(Actor {
                domain: None,
                ..USER
            }),
            Some(Actor {
                domain: Some(8),
                ..USER
            }),
            Some(Actor {
                user_id: 12,
                ..USER
            }),
            Some(Actor {
                generation: 0,
                ..USER
            }),
            Some(Actor {
                generation: 4,
                ..USER
            }),
            Some(Actor {
                direct: false,
                ..USER
            }),
        ] {
            assert_eq!(
                g.begin(LIVE, request(1, &[]), 100, || actor),
                Err(AccessDenied)
            );
            assert_eq!(
                g.commit(LIVE, 0, false, 100, || actor).err(),
                Some(AccessDenied)
            );
        }
        assert_eq!(g.last_now, 0);
        first(&mut g);
        for (search, query) in [([0; 32], LIVE.query_digest), (SEARCH, [0; 32])] {
            assert_eq!(
                Guard::bind(OWNER, USER, POLICY, search, query, TestKey::default()).err(),
                Some(InvalidBinding)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_even_missing_auth_and_invalid_inputs() {
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Replay, Replay),
        ] {
            let bad = Live {
                state,
                policy: Policy {
                    max_pages: 0,
                    ..POLICY
                },
                query_digest: [0; 32],
                ..LIVE
            };
            for foreign in [
                Binding {
                    tenant_id: 8,
                    ..OWNER
                },
                Binding {
                    user_id: 12,
                    ..OWNER
                },
                Binding {
                    generation: 0,
                    ..OWNER
                },
                Binding {
                    generation: 4,
                    ..OWNER
                },
            ] {
                let mut g = guard();
                assert_eq!(g.observe(foreign, state), Err(AccessDenied));
                let cookie = first(&mut g);
                assert_eq!(g.admit(None, bad, request(-1, &[]), -1), Err(reason));
                assert_eq!(g.observe(foreign, State::Active), Err(AccessDenied));
                assert_eq!(
                    g.begin(LIVE, request(1, &cookie), i64::MAX, || panic!()),
                    Err(reason)
                );
                assert_eq!(g.observe(OWNER, State::Active), Err(reason));
                assert!(g.issued.is_empty());
            }
            let mut g = guard();
            g.begin(LIVE, request(1, &[]), 0, || Some(USER)).unwrap();
            assert_eq!(g.finish(None, bad, 1, true, i64::MAX).err(), Some(reason));
            assert_eq!(g.observe(OWNER, State::Active), Err(reason));
            assert!(g.pending.is_none());
            let mut g = guard();
            assert_eq!(g.abandon(None, bad, request(0, &[]), -1), Err(reason));
            assert_eq!(g.observe(OWNER, State::Active), Err(reason));
        }
    }

    #[test]
    fn policy_and_clock_failures_leave_the_pending_page_and_cookie_intact() {
        let hard = Policy::CEILING;
        for policy in [
            Policy {
                max_page_size: MAX_PAGE_SIZE + 1,
                ..hard
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..hard
            },
            Policy {
                max_pages: MAX_PAGES + 1,
                ..hard
            },
        ] {
            assert_eq!(
                Guard::bind(
                    OWNER,
                    USER,
                    policy,
                    SEARCH,
                    LIVE.query_digest,
                    TestKey::default()
                )
                .err(),
                Some(InvalidPolicy)
            );
        }
        let mut g = guard();
        let cookie = first(&mut g);
        for policy in [
            Policy {
                max_page_size: -1,
                ..POLICY
            },
            Policy {
                max_page_size: 0,
                ..POLICY
            },
            Policy {
                max_page_size: 4,
                ..POLICY
            },
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: 6,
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
        ] {
            let bad = Live { policy, ..LIVE };
            assert_eq!(
                g.begin(bad, request(2, &cookie), 900, || Some(USER)),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                g.begin(LIVE, request(2, &cookie), now, || Some(USER)),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 2);
        g.begin(LIVE, request(2, &cookie), 3, || Some(USER))
            .unwrap();
        let bad = Live {
            policy: Policy {
                max_pages: 4,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.commit(bad, 2, false, 900, || Some(USER)).err(),
            Some(InvalidPolicy)
        );
        assert_eq!(
            g.commit(LIVE, 2, false, i64::MAX, || Some(USER)).err(),
            Some(InvalidClock)
        );
        assert_eq!(g.last_now, 3);
        assert!(g.commit(LIVE, 2, false, 4, || Some(USER)).is_ok());
    }

    #[test]
    fn signed_size_is_never_narrowed_clamped_or_treated_as_abandon() {
        let mut g = guard();
        let invalid = [
            i64::MIN,
            1 - (1_i64 << 32),
            -1,
            0,
            4,
            (1_i64 << 32) + 1,
            i64::MAX,
        ];
        for size in invalid {
            assert_eq!(
                g.begin(LIVE, request(size, &[]), 0, || Some(USER)),
                Err(InvalidSize)
            );
        }
        assert_eq!(
            g.begin(LIVE, request(1, &[5; 32]), 0, || Some(USER)),
            Err(InvalidCookie)
        );
        let cookie = first(&mut g);
        for size in invalid {
            assert_eq!(
                g.begin(LIVE, request(size, &cookie), 2, || Some(USER)),
                Err(InvalidSize)
            );
        }
        assert_eq!(g.cancel(request(1, &cookie)), Err(InvalidSize));
        assert_eq!(g.cancel(request(0, &[])), Err(InvalidCookie));
        assert_eq!(g.cancel(request(0, &[9; 32])), Err(InvalidCookie));
        assert_eq!(g.cancel(request(0, &cookie)), Ok(()));
        assert_eq!(g.observe(OWNER, State::Active), Err(Aborted));
    }

    #[test]
    fn pin_and_signature_are_both_required_and_refusals_do_not_consume() {
        let mut g = guard();
        let cookie = first(&mut g);
        for bad in [
            &[][..],
            &[0; 32],
            &[255; 32],
            &[1; 31],
            &[1; 33],
            &[1; 4096],
        ] {
            assert_eq!(
                g.begin(LIVE, request(1, bad), 2, || Some(USER)),
                Err(InvalidCookie)
            );
        }
        for query_digest in [[0; 32], [9; 32]] {
            let changed = Live {
                query_digest,
                ..LIVE
            };
            assert_eq!(
                g.begin(changed, request(1, &cookie), 2, || Some(USER)),
                Err(InvalidCookie)
            );
        }
        g.key.reject = true;
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 2, || Some(USER)),
            Err(InvalidCookie)
        );
        g.key.reject = false;
        g.key.forced = Some([9; 32]);
        assert_eq!(
            g.begin(LIVE, request(1, &[9; 32]), 2, || Some(USER)),
            Err(InvalidCookie)
        );
        g.key.forced = None;
        g.begin(LIVE, request(1, &cookie), 3, || Some(USER))
            .unwrap();
        for tag in [[0; 32], [255; 32], cookie] {
            g.key.forced = Some(tag);
            assert_eq!(
                g.commit(LIVE, 1, true, 4, || Some(USER)).err(),
                Some(Unavailable)
            );
        }
        assert_eq!((g.entries, g.issued.len()), (2, 1));
    }

    #[test]
    fn cookies_are_specific_to_owner_generation_query_and_search_instance() {
        let mut g = guard();
        let cookie = first(&mut g);
        for (binding, search, query_digest) in [
            (
                Binding {
                    tenant_id: 8,
                    ..OWNER
                },
                SEARCH,
                LIVE.query_digest,
            ),
            (
                Binding {
                    user_id: 12,
                    ..OWNER
                },
                SEARCH,
                LIVE.query_digest,
            ),
            (
                Binding {
                    generation: 4,
                    ..OWNER
                },
                SEARCH,
                LIVE.query_digest,
            ),
            (OWNER, [9; 32], LIVE.query_digest),
            (OWNER, SEARCH, [9; 32]),
        ] {
            let actor = Actor {
                domain: Some(binding.tenant_id),
                user_id: binding.user_id,
                generation: binding.generation,
                direct: true,
            };
            let live = Live {
                binding,
                query_digest,
                ..LIVE
            };
            let mut peer = Guard::bind(
                binding,
                actor,
                POLICY,
                search,
                query_digest,
                TestKey::default(),
            )
            .unwrap();
            peer.begin(live, request(3, &[]), 1, || Some(actor))
                .unwrap();
            let own = peer
                .commit(live, 2, true, 2, || Some(actor))
                .unwrap()
                .cookie
                .unwrap();
            assert_eq!(
                peer.begin(live, request(1, &cookie), 3, || Some(actor)),
                Err(InvalidCookie)
            );
            assert_eq!(
                g.begin(LIVE, request(1, &own), 3, || Some(USER)),
                Err(InvalidCookie)
            );
            assert_eq!(peer.begin(live, request(1, &own), 3, || Some(actor)), Ok(1));
        }
        assert_eq!(g.begin(LIVE, request(2, &cookie), 3, || Some(USER)), Ok(2));
    }

    #[test]
    fn replay_during_or_after_delivery_closes_only_that_search() {
        for delivered in [false, true] {
            let mut g = guard();
            let cookie = first(&mut g);
            g.begin(LIVE, request(1, &cookie), 3, || Some(USER))
                .unwrap();
            if delivered {
                let _response = g.commit(LIVE, 1, true, 3, || Some(USER)).unwrap();
            }
            assert_eq!(
                g.begin(LIVE, request(1, &cookie), 3, || Some(USER)),
                Err(Replay)
            );
            assert_eq!(g.observe(OWNER, State::Active), Err(Replay));
            assert_eq!(g.issued.capacity(), 0);
            assert_eq!(guard().observe(OWNER, State::Active), Ok(()));
        }
    }

    #[test]
    fn aggregate_limits_apply_to_requests_and_to_actual_results_before_delivery() {
        let mut g = guard();
        assert_eq!(
            g.commit(LIVE, 0, false, 0, || Some(USER)).err(),
            Some(InvalidPage)
        );
        let cookie = first(&mut g);
        for policy in [
            Policy {
                max_pages: 1,
                ..POLICY
            },
            Policy {
                max_entries: 4,
                ..POLICY
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                g.begin(live, request(3, &cookie), 3, || Some(USER)),
                Err(LimitExceeded)
            );
        }
        // The first request was for three but returned two. Exactly three remain.
        assert_eq!(g.begin(LIVE, request(3, &cookie), 3, || Some(USER)), Ok(3));
        for (returned, more, reason) in [
            (0, true, InvalidPage),
            (4, false, InvalidPage),
            (usize::MAX, false, InvalidPage),
            (3, true, LimitExceeded),
        ] {
            assert_eq!(
                g.commit(LIVE, returned, more, 3, || Some(USER)).err(),
                Some(reason)
            );
        }
        for (policy, reason) in [
            (
                Policy {
                    max_page_size: 2,
                    ..POLICY
                },
                InvalidSize,
            ),
            (
                Policy {
                    max_entries: 4,
                    ..POLICY
                },
                LimitExceeded,
            ),
            (
                Policy {
                    max_pages: 1,
                    ..POLICY
                },
                LimitExceeded,
            ),
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                g.commit(live, 3, false, 3, || Some(USER)).err(),
                Some(reason)
            );
        }
        assert_eq!((g.entries, g.issued.len()), (2, 1));
        assert!(g
            .commit(LIVE, 3, false, 4, || Some(USER))
            .unwrap()
            .cookie
            .is_none());
        assert_eq!(g.entries, 5);
        assert_eq!(g.observe(OWNER, State::Active), Err(Complete));
    }

    #[test]
    fn last_permitted_page_cannot_issue_a_successor_even_if_policy_relaxes() {
        let mut g = guard();
        let cookie = first(&mut g);
        let tight = Live {
            policy: Policy {
                max_pages: 2,
                ..POLICY
            },
            ..LIVE
        };
        g.begin(tight, request(1, &cookie), 3, || Some(USER))
            .unwrap();
        assert_eq!(
            g.commit(LIVE, 1, true, 3, || Some(USER)).err(),
            Some(LimitExceeded)
        );
        assert!(g
            .commit(LIVE, 0, false, 4, || Some(USER))
            .unwrap()
            .cookie
            .is_none());
    }

    #[test]
    fn hard_page_limit_counts_the_first_page_and_releases_all_pins() {
        let live = Live {
            policy: Policy::CEILING,
            ..LIVE
        };
        let mut g = Guard::bind(
            OWNER,
            USER,
            live.policy,
            SEARCH,
            live.query_digest,
            TestKey::default(),
        )
        .unwrap();
        let mut cookie: Option<[u8; COOKIE_BYTES]> = None;
        for page in 1..=MAX_PAGES {
            let wire = cookie.as_ref().map_or(&[][..], |tag| tag.as_slice());
            assert_eq!(g.begin(live, request(1, wire), 0, || Some(USER)), Ok(1));
            let more = page < MAX_PAGES;
            if !more {
                assert_eq!(
                    g.commit(live, 1, true, 0, || Some(USER)).err(),
                    Some(LimitExceeded)
                );
            }
            cookie = g.commit(live, 1, more, 0, || Some(USER)).unwrap().cookie;
            assert_eq!(cookie.is_some(), more);
            assert_eq!(g.issued.len(), if more { page } else { 0 });
        }
        assert_eq!(g.entries, MAX_PAGES);
        assert_eq!(g.observe(OWNER, State::Active), Err(Complete));
    }

    #[test]
    fn expiry_is_absolute_and_reclaims_history_even_during_a_read() {
        let mut g = guard();
        let cookie = first(&mut g);
        let end = g.expires_at().unwrap();
        g.begin(LIVE, request(1, &cookie), end - 1, || Some(USER))
            .unwrap();
        assert_eq!(g.expires_at(), Some(end));
        assert_eq!(
            g.commit(LIVE, 1, true, end, || Some(USER)).err(),
            Some(Expired)
        );
        assert_eq!(g.issued.capacity(), 0);
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 0, || Some(USER)),
            Err(Expired)
        );
    }
}
