//! RFC 2696 admission for one GAL search. Keep the guard in a bounded,
//! per-tenant, bind-local registry. Serialize lifecycle observations, admission
//! and delivery. Never recreate a missing continuation from a wire cookie.
//! Recheck directory visibility on every page and abort on failed reads,
//! writes, rebind or disconnect. This module does not enable listener paging.
#![forbid(unsafe_code)]

use crate::paged_cookie_guard::CookieSigner;
pub use crate::paged_cookie_guard::{MAX_PAGE_SIZE, MAX_TTL_SECONDS};
use setjoin_authz::principals::UserPrincipal;

pub const MAX_PAGES: usize = 256;
pub const MAX_ENTRIES: usize = 1_000;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
const DOMAIN: &[u8] = b"setjoin/ldap/search-page/v1\0";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl Actor {
    fn from_user(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || !self.direct
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_page_size: i64,
    pub max_pages: usize,
    pub max_entries: usize,
    pub max_bytes: usize,
    pub idle_seconds: u64,
}

const CEILING: Policy = Policy {
    max_page_size: MAX_PAGE_SIZE,
    max_pages: MAX_PAGES,
    max_entries: MAX_ENTRIES,
    max_bytes: MAX_BYTES,
    idle_seconds: MAX_TTL_SECONDS,
};

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_page_size).contains(&self.max_page_size)
            || !(1..=ceiling.max_pages).contains(&self.max_pages)
            || !(1..=ceiling.max_entries).contains(&self.max_entries)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
            || !(1..=ceiling.idle_seconds).contains(&self.idle_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted evidence for this search. Never set aborted from a wire request.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub policy: Policy,
}

/// Compute query_digest server-side over the validated base, filter, scope,
/// projection, visibility and all other invariant parameters. Exclude the
/// message ID, page size and cookie. Preserve an empty request cookie.
pub struct Request<'a> {
    pub query_digest: [u8; 32],
    pub size: i64,
    pub cookie: &'a [u8],
}

/// Apply both the requested size and remaining aggregate budgets while reading.
#[derive(Debug, Eq, PartialEq)]
pub struct PageBudget {
    pub page_size: usize,
    pub remaining_entries: usize,
    pub remaining_bytes: usize,
}

/// Internal reasons only. Send a generic refusal without diagnostic data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    InvalidSize,
    InvalidCookie,
    InvalidPage,
    LimitExceeded,
    Unavailable,
    Revoked,
    Aborted,
    Replay,
    Expired,
    Complete,
}

/// Host adapter for full HMAC-SHA256 tags and constant-time digest equality.
/// Use ldap_search_page_key! in a host with hmac 0.12 and sha2 0.10.
pub trait PageKey: CookieSigner {
    type Digest: Eq;
    fn ct_output(bytes: [u8; 32]) -> Self::Digest;
    fn cookie_digest(cookie: &[u8; 32]) -> Self::Digest;
}

/// Define a dedicated paging key in the host. The LDAP crate has no direct
/// RustCrypto dependencies. Construct the key with KeyName::new(&key_bytes).
#[macro_export]
macro_rules! ldap_search_page_key {
    ($name:ident) => {
        $crate::ldap_paged_results_hmac!($name);
        impl $crate::search_page_cap_guard::PageKey for $name {
            type Digest = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn ct_output(bytes: [u8; 32]) -> Self::Digest {
                Self::Digest::new(bytes.into())
            }

            fn cookie_digest(cookie: &[u8; 32]) -> Self::Digest {
                use ::sha2::Digest;
                Self::Digest::new(::sha2::Sha256::digest(cookie))
            }
        }
    };
}

/// Return only to the requesting client. Absence denotes the final page.
#[must_use]
pub struct Response {
    pub cookie: Option<[u8; 32]>,
}

pub struct SearchPageCapGuard<K: PageKey> {
    binding: Binding,
    ceiling: Policy,
    key: K,
    search_id: [u8; 32],
    query_digest: [u8; 32],
    terminal: Option<Denial>,
    last_now: i64,
    last_activity: i64,
    idle_until: i64,
    pages: usize,
    entries: usize,
    bytes: usize,
    in_flight: Option<(usize, Policy)>,
    // Only the newest digest can authorize a page, and only while idle.
    issued: Vec<K::Digest>,
}

impl<K: PageKey> SearchPageCapGuard<K> {
    /// Allocate only for a new search. Use a fresh server-generated random
    /// search ID even for identical queries. Admission checks the sealed user.
    pub fn new(
        binding: Binding,
        ceiling: Policy,
        key: K,
        search_id: [u8; 32],
        query_digest: [u8; 32],
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.user_id <= 0
            || binding.generation == 0
            || K::ct_output(search_id) == K::ct_output([0; 32])
            || K::ct_output(query_digest) == K::ct_output([0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(CEILING)?;
        Ok(Self {
            binding,
            ceiling,
            key,
            search_id,
            query_digest,
            terminal: None,
            last_now: 0,
            last_activity: 0,
            idle_until: 0,
            pages: 0,
            entries: 0,
            bytes: 0,
            in_flight: None,
            issued: Vec::new(),
        })
    }

    /// Observe even when the principal, clock or policy is unavailable.
    /// Foreign evidence can neither inspect nor change a terminal decision.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.revoked {
            return self.stop(Denial::Revoked);
        }
        if live.aborted {
            return self.stop(Denial::Aborted);
        }
        Ok(())
    }

    fn stop<T>(&mut self, reason: Denial) -> Result<T, Denial> {
        Err(*self.terminal.get_or_insert(reason))
    }

    fn check(
        &mut self,
        live: Snapshot,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<i64, Denial> {
        self.observe(live)?;
        actor().require_direct_user(self.binding)?;
        live.policy.validate(self.ceiling)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let idle = i64::try_from(live.policy.idle_seconds).map_err(|_| Denial::InvalidPolicy)?;
        let deadline = now.checked_add(idle).ok_or(Denial::InvalidClock)?;
        self.last_now = now;
        // A refused operation may advance the clock, but never renews a lease.
        if self.pages != 0
            && (now >= self.idle_until
                || now
                    .checked_sub(self.last_activity)
                    .is_none_or(|age| age >= idle))
        {
            return self.stop(Denial::Expired);
        }
        Ok(deadline)
    }

    /// Consume the continuation before fetching. None means authenticated
    /// RFC 2696 abandon. A refusal never starts a fresh search.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        live: Snapshot,
        request: Request<'_>,
        now: i64,
    ) -> Result<Option<PageBudget>, Denial> {
        self.begin(live, request, now, || Actor::from_user(user))
    }

    fn begin(
        &mut self,
        live: Snapshot,
        request: Request<'_>,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<Option<PageBudget>, Denial> {
        let deadline = self.check(live, now, actor)?;
        let policy = live.policy;
        if K::ct_output(request.query_digest) != K::ct_output(self.query_digest) {
            return Err(Denial::InvalidCookie);
        }
        if !(0..=policy.max_page_size).contains(&request.size) {
            return Err(Denial::InvalidSize);
        }
        if self.pages == 0 {
            if !request.cookie.is_empty() || request.size == 0 {
                return Err(Denial::InvalidCookie);
            }
        } else {
            self.verify(request.cookie)?;
            if request.size == 0 {
                self.terminal = Some(Denial::Aborted);
                return Ok(None);
            }
        }
        let size = usize::try_from(request.size).map_err(|_| Denial::InvalidSize)?;
        let pages = self.pages.checked_add(1).ok_or(Denial::LimitExceeded)?;
        let budget = PageBudget {
            page_size: size,
            remaining_entries: policy
                .max_entries
                .checked_sub(self.entries)
                .ok_or(Denial::LimitExceeded)?,
            remaining_bytes: policy
                .max_bytes
                .checked_sub(self.bytes)
                .ok_or(Denial::LimitExceeded)?,
        };
        if pages > policy.max_pages || budget.remaining_entries == 0 || budget.remaining_bytes == 0
        {
            return Err(Denial::LimitExceeded);
        }
        self.pages = pages;
        self.in_flight = Some((size, policy));
        self.last_activity = now;
        self.idle_until = deadline;
        Ok(Some(budget))
    }

    fn fingerprint(cookie: &[u8; 32]) -> Option<K::Digest> {
        let digest = K::cookie_digest(cookie);
        if K::ct_output(*cookie) == K::ct_output([0; 32]) || digest == K::ct_output([0; 32]) {
            return None;
        }
        Some(digest)
    }

    fn verify(&mut self, cookie: &[u8]) -> Result<(), Denial> {
        let cookie = cookie.try_into().map_err(|_| Denial::InvalidCookie)?;
        let digest = Self::fingerprint(cookie).ok_or(Denial::InvalidCookie)?;
        let (current, spent) = self.issued.split_last().ok_or(Denial::InvalidCookie)?;
        // Check every spent digest without revealing a matching position.
        let replay = spent
            .iter()
            .fold(false, |found, old| found | (*old == digest));
        let matches = *current == digest;
        if replay || (self.in_flight.is_some() && matches) {
            return self.stop(Denial::Replay);
        }
        if !matches {
            return Err(Denial::InvalidCookie);
        }
        Ok(())
    }

    /// Before emission supply one measured BER length per visible entry.
    /// Buffer within the same limits and discard the whole page on failure.
    pub fn finish(
        &mut self,
        user: &UserPrincipal,
        live: Snapshot,
        entry_bytes: &[usize],
        more: bool,
        now: i64,
    ) -> Result<Response, Denial> {
        self.commit_page(live, entry_bytes, more, now, || Actor::from_user(user))
    }

    fn commit_page(
        &mut self,
        live: Snapshot,
        entry_bytes: &[usize],
        more: bool,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<Response, Denial> {
        let deadline = self.check(live, now, actor)?;
        let (size, admitted) = self.in_flight.ok_or(Denial::InvalidPage)?;
        if size > usize::try_from(live.policy.max_page_size).map_err(|_| Denial::InvalidPolicy)?
            || entry_bytes.len() > size
            || (more && entry_bytes.is_empty())
            || entry_bytes.contains(&0)
        {
            return Err(Denial::InvalidPage);
        }
        let entries = self
            .entries
            .checked_add(entry_bytes.len())
            .ok_or(Denial::LimitExceeded)?;
        let bytes = entry_bytes
            .iter()
            .try_fold(self.bytes, |total, &n| total.checked_add(n))
            .ok_or(Denial::LimitExceeded)?;
        // A policy change during the read cannot widen the approved budget.
        // Leave room for progress before advertising another page.
        for policy in [admitted, live.policy] {
            for (used, limit) in [
                (self.pages, policy.max_pages),
                (entries, policy.max_entries),
                (bytes, policy.max_bytes),
            ] {
                if used > limit || (more && used == limit) {
                    return Err(Denial::LimitExceeded);
                }
            }
        }
        let cookie = if more {
            Some(self.issue()?)
        } else {
            self.terminal = Some(Denial::Complete);
            None
        };
        self.entries = entries;
        self.bytes = bytes;
        self.in_flight = None;
        self.last_activity = now;
        self.idle_until = deadline;
        Ok(Response { cookie })
    }

    fn issue(&mut self) -> Result<[u8; 32], Denial> {
        // Fixed-width fields bind the opaque tag to a single search and page.
        let page = u64::try_from(self.pages).map_err(|_| Denial::LimitExceeded)?;
        let mut message = Vec::new();
        message
            .try_reserve_exact(DOMAIN.len() + 4 * 8 + 2 * 32)
            .map_err(|_| Denial::Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&self.binding.user_id.to_be_bytes());
        message.extend_from_slice(&self.binding.generation.to_be_bytes());
        message.extend_from_slice(&self.search_id);
        message.extend_from_slice(&self.query_digest);
        message.extend_from_slice(&page.to_be_bytes());
        let cookie = self.key.sign(&message).ok_or(Denial::Unavailable)?;
        let digest = Self::fingerprint(&cookie).ok_or(Denial::Unavailable)?;
        if self.issued.contains(&digest) {
            return Err(Denial::Unavailable);
        }
        self.issued
            .try_reserve(1)
            .map_err(|_| Denial::Unavailable)?;
        self.issued.push(digest);
        Ok(cookie)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        user_id: 23,
        generation: 4,
    };
    const ACTOR: Actor = Actor {
        domain: Some(7),
        user_id: 23,
        generation: 4,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_page_size: 3,
        max_pages: 3,
        max_entries: 5,
        max_bytes: 50,
        idle_seconds: 10,
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        revoked: false,
        aborted: false,
        policy: POLICY,
    };
    const QUERY: [u8; 32] = [5; 32];
    const SEARCH: [u8; 32] = [6; 32];

    // Deterministic stand-in for the host signer. Include every transcript
    // byte so independent searches can exercise cross-binding refusals.
    #[derive(Default)]
    struct TestKey {
        fixed: Option<[u8; 32]>,
    }

    impl CookieSigner for TestKey {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            use std::hash::{DefaultHasher, Hasher};
            let mut hash = DefaultHasher::new();
            hash.write(message);
            let mut tag = [0; 32];
            tag.first_chunk_mut::<8>()?
                .copy_from_slice(&hash.finish().to_be_bytes());
            Some(self.fixed.unwrap_or(tag))
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            self.sign(message).as_ref() == Some(tag)
        }
    }

    impl PageKey for TestKey {
        type Digest = [u8; 32];

        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }

        fn cookie_digest(cookie: &[u8; 32]) -> Self::Digest {
            cookie.map(|byte| !byte)
        }
    }

    type Guard = SearchPageCapGuard<TestKey>;

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, TestKey::default(), SEARCH, QUERY).unwrap()
    }

    fn request(size: i64, cookie: &[u8]) -> Request<'_> {
        Request {
            query_digest: QUERY,
            size,
            cookie,
        }
    }

    fn first(g: &mut Guard) -> [u8; 32] {
        let budget = g
            .begin(LIVE, request(2, &[]), 1, || ACTOR)
            .unwrap()
            .unwrap();
        assert_eq!(
            budget,
            PageBudget {
                page_size: 2,
                remaining_entries: 5,
                remaining_bytes: 50
            }
        );
        g.commit_page(LIVE, &[8, 12], true, 2, || ACTOR)
            .unwrap()
            .cookie
            .unwrap()
    }

    #[test]
    fn rejects_missing_identity_and_non_direct_or_stale_users() {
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
                Guard::new(binding, POLICY, TestKey::default(), SEARCH, QUERY).err(),
                Some(InvalidBinding)
            );
        }
        for (id, query) in [([0; 32], QUERY), (SEARCH, [0; 32])] {
            assert_eq!(
                Guard::new(BINDING, POLICY, TestKey::default(), id, query).err(),
                Some(InvalidBinding)
            );
        }
        let mut g = guard();
        for actor in [
            Actor {
                domain: None,
                ..ACTOR
            },
            Actor {
                domain: Some(8),
                ..ACTOR
            },
            Actor {
                user_id: 24,
                ..ACTOR
            },
            Actor {
                generation: 0,
                ..ACTOR
            },
            Actor {
                generation: 5,
                ..ACTOR
            },
            Actor {
                direct: false,
                ..ACTOR
            },
        ] {
            assert_eq!(
                g.begin(LIVE, request(1, &[]), 99, || actor),
                Err(AccessDenied)
            );
        }
        assert_eq!((g.last_now, g.pages), (0, 0));
    }

    #[test]
    fn invalid_policy_cannot_raise_clock_floor_or_consume_cookie() {
        let mut g = guard();
        let cookie = first(&mut g);
        for policy in [
            Policy {
                max_page_size: 0,
                ..POLICY
            },
            Policy {
                max_page_size: 4,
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
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: 6,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: 51,
                ..POLICY
            },
            Policy {
                idle_seconds: 0,
                ..POLICY
            },
            Policy {
                idle_seconds: 11,
                ..POLICY
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                g.begin(live, request(1, &cookie), 100, || ACTOR),
                Err(InvalidPolicy)
            );
        }
        assert_eq!((g.last_now, g.idle_until, g.pages), (2, 12, 1));
        assert!(g.begin(LIVE, request(1, &cookie), 3, || ACTOR).is_ok());
        for policy in [
            Policy {
                max_page_size: MAX_PAGE_SIZE + 1,
                ..CEILING
            },
            Policy {
                max_pages: MAX_PAGES + 1,
                ..CEILING
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..CEILING
            },
            Policy {
                max_bytes: MAX_BYTES + 1,
                ..CEILING
            },
            Policy {
                idle_seconds: MAX_TTL_SECONDS + 1,
                ..CEILING
            },
        ] {
            assert_eq!(
                Guard::new(BINDING, policy, TestKey::default(), SEARCH, QUERY).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn matching_evidence_always_wins_and_foreign_evidence_is_blind() {
        let bad = Policy {
            idle_seconds: 0,
            ..POLICY
        };
        for (revoked, aborted, reason) in [
            (true, false, Revoked),
            (false, true, Aborted),
            (true, true, Revoked),
        ] {
            let live = Snapshot {
                revoked,
                aborted,
                policy: bad,
                ..LIVE
            };
            for binding in [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    user_id: 24,
                    ..BINDING
                },
                Binding {
                    generation: 0,
                    ..BINDING
                },
                Binding {
                    generation: 5,
                    ..BINDING
                },
            ] {
                let mut g = guard();
                let foreign = Snapshot { binding, ..live };
                assert_eq!(g.observe(foreign), Err(AccessDenied));
                assert_eq!(g.observe(LIVE), Ok(()));
                assert_eq!(
                    g.begin(live, request(-1, &[]), -1, || panic!()),
                    Err(reason)
                );
                assert_eq!(g.observe(foreign), Err(AccessDenied));
                assert_eq!(
                    g.observe(Snapshot {
                        revoked: !revoked,
                        aborted: !aborted,
                        ..LIVE
                    }),
                    Err(reason)
                );
                assert_eq!(g.begin(LIVE, request(1, &[]), 0, || panic!()), Err(reason));
            }
            let mut g = guard();
            g.begin(LIVE, request(1, &[]), 1, || ACTOR).unwrap();
            assert_eq!(
                g.commit_page(live, &[1], false, -1, || panic!()).err(),
                Some(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
        }
    }

    #[test]
    fn only_the_current_cookie_can_abandon() {
        let mut g = guard();
        for (size, cookie) in [(0, &[][..]), (1, &[8; 32][..])] {
            assert_eq!(
                g.begin(LIVE, request(size, cookie), 0, || ACTOR),
                Err(InvalidCookie)
            );
        }
        let cookie = first(&mut g);
        for wrong in [&[][..], &[0; 32], &[255; 32], &[9; 31], &[9; 33]] {
            assert_eq!(
                g.begin(LIVE, request(0, wrong), 2, || ACTOR),
                Err(InvalidCookie)
            );
        }
        let live = Snapshot {
            policy: Policy {
                max_pages: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.begin(live, request(1, &cookie), 2, || ACTOR),
            Err(LimitExceeded)
        );
        assert_eq!(g.begin(live, request(0, &cookie), 2, || ACTOR), Ok(None));
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 2, || ACTOR),
            Err(Aborted)
        );
        assert_eq!((g.pages, g.entries, g.bytes), (1, 2, 20));
    }

    #[test]
    fn changing_size_is_allowed_but_never_clamped_and_final_page_closes() {
        let mut g = guard();
        let cookie = first(&mut g);
        for size in [-1, 4, i64::MAX] {
            assert_eq!(
                g.begin(LIVE, request(size, &cookie), 3, || ACTOR),
                Err(InvalidSize)
            );
        }
        let page = g
            .begin(LIVE, request(3, &cookie), 3, || ACTOR)
            .unwrap()
            .unwrap();
        assert_eq!(
            page,
            PageBudget {
                page_size: 3,
                remaining_entries: 3,
                remaining_bytes: 30
            }
        );
        let result = g
            .commit_page(LIVE, &[10, 12, 8], false, 4, || ACTOR)
            .unwrap();
        assert!(result.cookie.is_none());
        assert_eq!((g.pages, g.entries, g.bytes), (2, 5, 50));
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 4, || ACTOR),
            Err(Complete)
        );
    }

    #[test]
    fn over_budget_or_malformed_pages_never_issue_or_partially_charge() {
        let mut g = guard();
        let cookie = first(&mut g);
        g.begin(LIVE, request(3, &cookie), 3, || ACTOR).unwrap();
        for (sizes, more, error) in [
            (&[][..], true, InvalidPage),
            (&[1, 1, 1, 1], false, InvalidPage),
            (&[0], false, InvalidPage),
            (&[usize::MAX], false, LimitExceeded),
            (&[31], false, LimitExceeded),
            (&[30], true, LimitExceeded),
            (&[1, 1, 1], true, LimitExceeded),
        ] {
            assert_eq!(
                g.commit_page(LIVE, sizes, more, 3, || ACTOR).err(),
                Some(error)
            );
        }
        for policy in [
            Policy {
                max_entries: 3,
                ..POLICY
            },
            Policy {
                max_pages: 2,
                ..POLICY
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                g.commit_page(live, &[1, 1], true, 3, || ACTOR).err(),
                Some(LimitExceeded)
            );
        }
        assert_eq!((g.entries, g.bytes, g.issued.len()), (2, 20, 1));
        let last = g
            .commit_page(LIVE, &[1], true, 3, || ACTOR)
            .unwrap()
            .cookie
            .unwrap();
        g.begin(LIVE, request(1, &last), 4, || ACTOR).unwrap();
        assert_eq!(
            g.commit_page(LIVE, &[1], true, 4, || ACTOR).err(),
            Some(LimitExceeded)
        );
        assert!(g
            .commit_page(LIVE, &[], false, 4, || ACTOR)
            .unwrap()
            .cookie
            .is_none());
    }

    #[test]
    fn cookies_are_specific_to_the_search_query_and_principal_generation() {
        let mut g = guard();
        let cookie = first(&mut g);
        for query_digest in [[0; 32], [7; 32]] {
            let changed = Request {
                query_digest,
                ..request(1, &cookie)
            };
            assert_eq!(g.begin(LIVE, changed, 2, || ACTOR), Err(InvalidCookie));
        }
        for (binding, id, query_digest) in [
            (
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                SEARCH,
                QUERY,
            ),
            (
                Binding {
                    user_id: 24,
                    ..BINDING
                },
                SEARCH,
                QUERY,
            ),
            (
                Binding {
                    generation: 5,
                    ..BINDING
                },
                SEARCH,
                QUERY,
            ),
            (BINDING, [8; 32], QUERY),
            (BINDING, SEARCH, [9; 32]),
        ] {
            let mut peer =
                Guard::new(binding, POLICY, TestKey::default(), id, query_digest).unwrap();
            let actor = Actor {
                domain: Some(binding.tenant_id),
                user_id: binding.user_id,
                generation: binding.generation,
                direct: true,
            };
            let live = Snapshot { binding, ..LIVE };
            let initial = Request {
                query_digest,
                ..request(1, &[])
            };
            peer.begin(live, initial, 1, || actor).unwrap();
            let own = peer
                .commit_page(live, &[1], true, 2, || actor)
                .unwrap()
                .cookie
                .unwrap();
            let foreign = Request {
                query_digest,
                ..request(1, &cookie)
            };
            assert_eq!(peer.begin(live, foreign, 2, || actor), Err(InvalidCookie));
            assert_eq!(
                g.begin(LIVE, request(1, &own), 2, || ACTOR),
                Err(InvalidCookie)
            );
        }
        assert!(g.begin(LIVE, request(1, &cookie), 2, || ACTOR).is_ok());
    }

    #[test]
    fn replay_is_terminal_only_for_the_affected_search() {
        for finished in [false, true] {
            let mut g = guard();
            let cookie = first(&mut g);
            g.begin(LIVE, request(1, &cookie), 3, || ACTOR).unwrap();
            if finished {
                let _response = g.commit_page(LIVE, &[2], true, 3, || ACTOR).unwrap();
            }
            assert_eq!(g.begin(LIVE, request(1, &cookie), 3, || ACTOR), Err(Replay));
            assert_eq!(g.observe(LIVE), Err(Replay));
            assert_eq!(guard().observe(LIVE), Ok(()));
        }
    }

    #[test]
    fn zero_and_reused_issuer_outputs_are_refused() {
        let mut g = guard();
        let cookie = first(&mut g);
        g.begin(LIVE, request(1, &cookie), 3, || ACTOR).unwrap();
        for tag in [[0; 32], [255; 32], cookie] {
            g.key.fixed = Some(tag);
            assert_eq!(
                g.commit_page(LIVE, &[2], true, 3, || ACTOR).err(),
                Some(Unavailable)
            );
        }
        assert_eq!((g.entries, g.bytes, g.issued.len()), (2, 20, 1));
    }

    #[test]
    fn an_in_flight_page_must_satisfy_both_policy_snapshots() {
        let mut g = guard();
        let cookie = first(&mut g);
        let tight = Snapshot {
            policy: Policy {
                max_bytes: 21,
                ..POLICY
            },
            ..LIVE
        };
        g.begin(tight, request(2, &cookie), 3, || ACTOR).unwrap();
        let bad = Snapshot {
            policy: Policy {
                max_pages: 0,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.commit_page(bad, &[1], false, 100, || ACTOR).err(),
            Some(InvalidPolicy)
        );
        assert_eq!(
            g.commit_page(LIVE, &[2], false, 4, || ACTOR).err(),
            Some(LimitExceeded)
        );
        let stale = Actor {
            generation: 5,
            ..ACTOR
        };
        assert_eq!(
            g.commit_page(LIVE, &[1], false, 4, || stale).err(),
            Some(AccessDenied)
        );
        assert!(g
            .commit_page(LIVE, &[1], false, 4, || ACTOR)
            .unwrap()
            .cookie
            .is_none());
        assert_eq!((g.entries, g.bytes), (3, 21));
    }

    #[test]
    fn hard_page_ceiling_bounds_digest_history() {
        let mut g = Guard::new(BINDING, CEILING, TestKey::default(), SEARCH, QUERY).unwrap();
        let live = Snapshot {
            policy: CEILING,
            ..LIVE
        };
        let mut cookie: Option<[u8; 32]> = None;
        for page in 1..=MAX_PAGES {
            let wire = cookie.as_ref().map_or(&[][..], |tag| tag.as_slice());
            g.begin(live, request(1, wire), 0, || ACTOR).unwrap();
            let more = page < MAX_PAGES;
            if !more {
                assert_eq!(
                    g.commit_page(live, &[1], true, 0, || ACTOR).err(),
                    Some(LimitExceeded)
                );
            }
            cookie = g.commit_page(live, &[1], more, 0, || ACTOR).unwrap().cookie;
            assert_eq!(cookie.is_some(), more);
        }
        assert_eq!(g.issued.len(), MAX_PAGES - 1);
        assert_eq!(g.observe(live), Err(Complete));
    }

    #[test]
    fn idle_deadlines_are_checked_exclusive_and_only_success_renews() {
        let mut g = guard();
        let cookie = first(&mut g);
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                g.begin(LIVE, request(1, &cookie), now, || ACTOR),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(
            g.begin(LIVE, request(1, &[9; 32]), 11, || ACTOR),
            Err(InvalidCookie)
        );
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 10, || ACTOR),
            Err(InvalidClock)
        );
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 12, || ACTOR),
            Err(Expired)
        );
        assert_eq!(
            g.begin(LIVE, request(1, &cookie), 11, || ACTOR),
            Err(Expired)
        );

        let mut g = guard();
        let cookie = first(&mut g);
        g.begin(LIVE, request(1, &cookie), 11, || ACTOR).unwrap();
        let live = Snapshot {
            policy: Policy {
                idle_seconds: 3,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.commit_page(live, &[5], false, 14, || ACTOR).err(),
            Some(Expired)
        );
        assert_eq!(g.observe(LIVE), Err(Expired));
    }
}
