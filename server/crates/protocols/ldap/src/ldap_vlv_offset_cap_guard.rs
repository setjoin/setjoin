//! Single-use VLV byOffset contexts after RFC 2891 sort admission. Keep one
//! guard per search in bounded per-tenant and per-bind storage. Serialize
//! observations, admission and delivery. Evict at the absolute deadline and
//! abort on rebind, disconnect or failed delivery. Never restore from the wire.
//!
//! Reauthorize visibility and acquire the tenant's sort permit on every window.
//! Hold it through the response. Only the requesting connection receives the
//! new contextID. Return uniform wire errors without logging search inputs.
#![forbid(unsafe_code)]

pub use crate::ldap_paged_size_floor_guard::State;
use crate::paged_cookie_guard::MAX_TTL_SECONDS;
pub use crate::search_page_cap_guard::PageKey;
use crate::sort_key_allowlist::SortPermit;
use crate::vlv_sort_plan::{
    SortKey, Target, VlvRequest, MAX_CANDIDATES, MAX_SORT_KEYS, MAX_WINDOW,
};
pub use crate::vlv_window_budget_guard::WindowRequest;
pub use crate::vlv_window_cap_guard::ContextId;
use setjoin_authz::principals::UserPrincipal;
use Denial::*;

const DOMAIN: &[u8] = b"setjoin/ldap/vlv/offset-cap/v1\0";

/// Trusted listener identity. Advance generation on rebind.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Maximum beforeCount + afterCount. Reserve the target separately.
    pub max_window: usize,
    pub max_offset: usize,
    /// Maximum candidate rows times authorized sort keys per window.
    pub max_sort_cost: usize,
    pub allow_anonymous: bool,
}

impl Policy {
    pub const CEILING: Self = Self {
        max_window: MAX_WINDOW - 1,
        max_offset: MAX_CANDIDATES,
        max_sort_cost: MAX_CANDIDATES * MAX_SORT_KEYS,
        allow_anonymous: true,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_window).contains(&self.max_window)
            || !(1..=ceiling.max_offset).contains(&self.max_offset)
            || !(1..=ceiling.max_sort_cost).contains(&self.max_sort_cost)
            || (self.allow_anonymous && !ceiling.allow_anonymous)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

/// Server evidence for the current search. Digest the validated base, scope,
/// filter, projection, ordered keys, ABP and directory epoch together.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    pub query_digest: [u8; 32],
    pub sort: &'a SortPermit,
    /// Enforced upper bound on the entire input to the sort. Refuse incomplete
    /// snapshots. Never derive this value from the client's contentCount.
    pub candidate_limit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    AccessDenied,
    InvalidPolicy,
    InvalidClock,
    InvalidOffset,
    WindowTooLarge,
    SortTooExpensive,
    InvalidContext,
    Unavailable,
    Revoked,
    Aborted,
    Replay,
    Expired,
}

#[must_use]
pub struct Window<'a> {
    pub request: VlvRequest<'a>,
    pub candidate_limit: usize,
    pub context_id: ContextId,
}

impl<'a> Live<'a> {
    fn window(self, input: WindowRequest<'_>) -> Result<VlvRequest<'a>, Denial> {
        let offset = usize::try_from(input.offset).map_err(|_| InvalidOffset)?;
        let estimate = usize::try_from(input.content_count).map_err(|_| InvalidOffset)?;
        if !(1..=self.policy.max_offset).contains(&offset)
            || estimate > MAX_CANDIDATES
            || (estimate != 0 && offset > estimate)
        {
            return Err(InvalidOffset);
        }
        let before_count = usize::try_from(input.before_count).map_err(|_| WindowTooLarge)?;
        let after_count = usize::try_from(input.after_count).map_err(|_| WindowTooLarge)?;
        before_count
            .checked_add(after_count)
            .filter(|&n| n <= self.policy.max_window)
            .and_then(|n| n.checked_add(1))
            .filter(|&span| span <= MAX_WINDOW)
            .ok_or(WindowTooLarge)?;

        let sort_keys = self.sort.keys();
        let cost = self
            .candidate_limit
            .checked_mul(sort_keys.len())
            .ok_or(SortTooExpensive)?;
        if !(1..=MAX_CANDIDATES).contains(&self.candidate_limit)
            || !(1..=MAX_SORT_KEYS).contains(&sort_keys.len())
            || cost > self.policy.max_sort_cost
        {
            return Err(SortTooExpensive);
        }
        if offset > self.candidate_limit {
            return Err(InvalidOffset);
        }
        Ok(VlvRequest {
            sort_keys,
            before_count,
            after_count,
            target: Target::Offset(offset),
        })
    }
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

fn owner(actor: Option<Actor>, binding: Binding, policy: Policy) -> Result<i64, Denial> {
    match actor {
        Some(user) => user.require_direct_user(binding),
        None if policy.allow_anonymous => Ok(0),
        None => Err(AccessDenied),
    }
}

struct Cursor<D> {
    serial: u64,
    expires_at: i64,
    pin: D,
    query: D,
    keys: Vec<SortKey>,
}

/// Use a dedicated key from `ldap_search_page_key!` in the host. Its
/// SHA-256 CtOutput pins and full HMAC verify_slice comparisons are required.
/// A signed sequence number permits replay detection with one retained pin.
pub struct LdapVlvOffsetCapGuard<K: PageKey> {
    binding: Binding,
    owner_id: i64,
    ceiling: Policy,
    search_id: [u8; 32],
    key: K,
    cursor: Option<Cursor<K::Digest>>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<K: PageKey> LdapVlvOffsetCapGuard<K> {
    /// Use a fresh random server search ID even for identical queries.
    /// None means an explicitly anonymous bind. Never downgrade a failed Bind.
    pub fn new(
        binding: Binding,
        user: Option<&UserPrincipal>,
        ceiling: Policy,
        search_id: [u8; 32],
        key: K,
    ) -> Result<Self, Denial> {
        Self::bind(binding, user.map(Actor::from), ceiling, search_id, key)
    }

    fn bind(
        binding: Binding,
        actor: Option<Actor>,
        ceiling: Policy,
        search_id: [u8; 32],
        key: K,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == 0 {
            return Err(InvalidBinding);
        }
        ceiling.validate(Policy::CEILING)?;
        let owner_id = owner(actor, binding, ceiling)?;
        if K::ct_output(search_id) == K::ct_output([0; 32]) {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            owner_id,
            ceiling,
            search_id,
            key,
            cursor: None,
            last_now: 0,
            terminal: None,
        })
    }

    /// Apply trusted lifecycle events even without a principal, policy or clock.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if self.binding != binding {
            return Err(InvalidBinding);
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
        self.cursor = None;
        self.terminal = Some(reason);
        reason
    }

    pub fn expires_at(&self) -> Option<i64> {
        self.cursor.as_ref().map(|cursor| cursor.expires_at)
    }

    /// Only an absent contextID opens a search. Sample monotonic seconds
    /// under the bind lock. Successful navigation rotates the ID without
    /// renewing its lifetime.
    pub fn admit<'a>(
        &mut self,
        user: Option<&UserPrincipal>,
        live: Live<'a>,
        input: WindowRequest<'_>,
        now: i64,
    ) -> Result<Window<'a>, Denial> {
        self.observe(live.binding, live.state)?;
        self.admit_active(user.map(Actor::from), live, input, now)
    }

    fn admit_active<'a>(
        &mut self,
        actor: Option<Actor>,
        live: Live<'a>,
        input: WindowRequest<'_>,
        now: i64,
    ) -> Result<Window<'a>, Denial> {
        live.policy.validate(self.ceiling)?;
        if owner(actor, self.binding, live.policy)? != self.owner_id {
            return Err(AccessDenied);
        }
        if now < 0 || now < self.last_now {
            return Err(InvalidClock);
        }
        let ttl = i64::try_from(MAX_TTL_SECONDS).map_err(|_| InvalidPolicy)?;
        let deadline = now.checked_add(ttl).ok_or(InvalidClock)?;
        let request = live.window(input)?;
        if K::ct_output(live.query_digest) == K::ct_output([0; 32]) {
            return Err(InvalidContext);
        }
        if self.expires_at().is_some_and(|end| now >= end) {
            return Err(self.close(Expired));
        }
        let (serial, expires_at) = self.next(live, input.context_id, deadline)?;
        let context_id = self.issue(live, serial, expires_at)?;
        self.last_now = now;
        Ok(Window {
            request,
            candidate_limit: live.candidate_limit,
            context_id,
        })
    }

    fn next(
        &mut self,
        live: Live<'_>,
        context_id: Option<&[u8]>,
        deadline: i64,
    ) -> Result<(u64, i64), Denial> {
        match (&self.cursor, context_id) {
            (None, None) => Ok((1, deadline)),
            (Some(cursor), Some(bytes)) => {
                if cursor.query != K::ct_output(live.query_digest)
                    || cursor.keys != live.sort.keys()
                {
                    return Err(InvalidContext);
                }
                let (prefix, tail) = bytes.split_first_chunk::<8>().ok_or(InvalidContext)?;
                let presented = u64::from_be_bytes(*prefix);
                let tag = tail.try_into().map_err(|_| InvalidContext)?;
                let pin = Self::pin(tag).ok_or(InvalidContext)?;
                let message = self.message(live.query_digest, cursor.expires_at, presented)?;
                if presented == 0 || !self.key.verify(&message, tag) {
                    return Err(InvalidContext);
                }
                // Authenticate old serials before letting them close this search.
                if presented < cursor.serial {
                    return Err(self.close(Replay));
                }
                if presented != cursor.serial || pin != cursor.pin {
                    return Err(InvalidContext);
                }
                Ok((
                    presented.checked_add(1).ok_or(Unavailable)?,
                    cursor.expires_at,
                ))
            }
            _ => Err(InvalidContext),
        }
    }

    fn issue(&mut self, live: Live<'_>, serial: u64, expires_at: i64) -> Result<ContextId, Denial> {
        let message = self.message(live.query_digest, expires_at, serial)?;
        let tag = self.key.sign(&message).ok_or(Unavailable)?;
        let pin = Self::pin(&tag).ok_or(Unavailable)?;
        let mut context_id = [0; 40];
        let (prefix, tail) = context_id.split_first_chunk_mut::<8>().ok_or(Unavailable)?;
        *prefix = serial.to_be_bytes();
        let output: &mut [u8; 32] = tail.try_into().map_err(|_| Unavailable)?;
        *output = tag;
        if let Some(cursor) = &mut self.cursor {
            if cursor.pin == pin {
                return Err(Unavailable);
            }
            cursor.serial = serial;
            cursor.pin = pin;
        } else {
            let mut keys = Vec::new();
            keys.try_reserve_exact(live.sort.keys().len())
                .map_err(|_| Unavailable)?;
            keys.extend_from_slice(live.sort.keys());
            self.cursor = Some(Cursor {
                serial,
                expires_at,
                pin,
                query: K::ct_output(live.query_digest),
                keys,
            });
        }
        Ok(context_id)
    }

    fn pin(tag: &[u8; 32]) -> Option<K::Digest> {
        let zero = K::ct_output([0; 32]);
        let digest = K::cookie_digest(tag);
        ((K::ct_output(*tag) != zero) & (digest != zero)).then_some(digest)
    }

    fn message(&self, query: [u8; 32], expiry: i64, serial: u64) -> Result<Vec<u8>, Denial> {
        let mut message = Vec::new();
        message
            .try_reserve_exact(DOMAIN.len() + 6 * 8 + 2 * 32)
            .map_err(|_| Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&self.binding.conn_id.to_be_bytes());
        message.extend_from_slice(&self.binding.generation.to_be_bytes());
        message.extend_from_slice(&self.owner_id.to_be_bytes());
        message.extend_from_slice(&self.search_id);
        message.extend_from_slice(&query);
        message.extend_from_slice(&expiry.to_be_bytes());
        message.extend_from_slice(&serial.to_be_bytes());
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr_redaction_acl::ReadGrants;
    use crate::control_allowlist::SortKey as Key;
    use crate::paged_cookie_guard::CookieSigner;
    use crate::sort_key_allowlist::{SortIndexes, TenantSortGuard};
    use crate::vlv_sort_plan::Scope;
    use std::hash::{DefaultHasher, Hasher};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 11,
        generation: 3,
    };
    const MEMBER: Actor = Actor {
        domain: Some(7),
        user_id: 19,
        generation: 3,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_window: 4,
        max_offset: 100,
        max_sort_cost: 200,
        allow_anonymous: true,
    };
    const FIRST: WindowRequest<'static> = WindowRequest {
        offset: 1,
        content_count: 0,
        before_count: 2,
        after_count: 2,
        context_id: None,
    };

    // Deterministic test provider with independently fallible sign and verify.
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

        fn cookie_digest(cookie: &[u8; 32]) -> Self::Digest {
            cookie.map(|b| !b)
        }
    }

    type Guard = LdapVlvOffsetCapGuard<TestKey>;

    fn guard() -> Guard {
        Guard::new(BINDING, None, POLICY, [5; 32], TestKey::default()).unwrap()
    }

    fn sort(reverse: bool) -> SortPermit {
        let key = |attribute| Key {
            attribute,
            ordering_rule: None,
            reverse,
        };
        TenantSortGuard::new(7, 1)
            .unwrap()
            .admit(
                Scope {
                    tenant_id: 7,
                    abp_segment: Some("north"),
                },
                SortIndexes {
                    cn: true,
                    mail: true,
                    ..Default::default()
                },
                ReadGrants {
                    cn: true,
                    mail: true,
                    ..Default::default()
                },
                &[key("cn"), key("mail")],
            )
            .unwrap()
    }

    fn live(sort: &SortPermit) -> Live<'_> {
        Live {
            binding: BINDING,
            state: State::Active,
            policy: POLICY,
            query_digest: [6; 32],
            sort,
            candidate_limit: 100,
        }
    }

    fn resume(id: &[u8]) -> WindowRequest<'_> {
        WindowRequest {
            context_id: Some(id),
            ..FIRST
        }
    }

    #[test]
    fn binding_and_direct_owner_are_checked_even_when_anonymous_is_allowed() {
        let permit = sort(false);
        let live = live(&permit);
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(binding, None, POLICY, [5; 32], TestKey::default()).err(),
                Some(InvalidBinding)
            );
        }
        let mut g =
            Guard::bind(BINDING, Some(MEMBER), POLICY, [5; 32], TestKey::default()).unwrap();
        for actor in [
            Actor {
                domain: None,
                ..MEMBER
            },
            Actor {
                domain: Some(9),
                ..MEMBER
            },
            Actor {
                user_id: 0,
                ..MEMBER
            },
            Actor {
                user_id: 20,
                ..MEMBER
            },
            Actor {
                generation: 0,
                ..MEMBER
            },
            Actor {
                generation: 4,
                ..MEMBER
            },
            Actor {
                direct: false,
                ..MEMBER
            },
        ] {
            assert_eq!(
                g.admit_active(Some(actor), live, FIRST, 10).err(),
                Some(AccessDenied)
            );
        }
        assert_eq!(g.admit(None, live, FIRST, 10).err(), Some(AccessDenied));
        assert_eq!(
            guard().admit_active(Some(MEMBER), live, FIRST, 10).err(),
            Some(AccessDenied)
        );
        let strict = Policy {
            allow_anonymous: false,
            ..POLICY
        };
        assert_eq!(
            Guard::new(BINDING, None, strict, [5; 32], TestKey::default()).err(),
            Some(AccessDenied)
        );
        let strict_live = Live {
            policy: strict,
            ..live
        };
        assert_eq!(
            guard().admit(None, strict_live, FIRST, 0).err(),
            Some(AccessDenied)
        );
        assert!(g.admit_active(Some(MEMBER), strict_live, FIRST, 0).is_ok());
    }

    #[test]
    fn binding_precedes_terminal_state_which_precedes_all_other_checks() {
        let permit = sort(false);
        let live = live(&permit);
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                conn_id: 12,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
        ];
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Replay, Replay),
        ] {
            let mut g = guard();
            for binding in foreign {
                assert_eq!(g.observe(binding, state), Err(InvalidBinding));
            }
            assert!(g.admit(None, live, FIRST, 1).is_ok());
            let bad = Live {
                state,
                policy: Policy {
                    max_window: 0,
                    ..POLICY
                },
                ..live
            };
            assert_eq!(g.admit(None, bad, FIRST, -1).err(), Some(reason));
            assert_eq!(g.admit(None, live, FIRST, i64::MAX).err(), Some(reason));
            assert_eq!(g.observe(BINDING, State::Active), Err(reason));
            assert_eq!(g.last_now, 1);
            assert!(g.cursor.is_none());
            for binding in foreign {
                assert_eq!(g.observe(binding, State::Active), Err(InvalidBinding));
            }
            let mut member =
                Guard::bind(BINDING, Some(MEMBER), POLICY, [5; 32], TestKey::default()).unwrap();
            assert_eq!(member.observe(BINDING, state), Err(reason));
            assert_eq!(member.admit(None, live, FIRST, 0).err(), Some(reason));
        }
    }

    #[test]
    fn both_edges_charge_all_neighbors_and_the_full_sort() -> Result<(), Denial> {
        let permit = sort(false);
        let live = live(&permit);
        let mut g = guard();
        let first = g.admit(None, live, FIRST, 0)?;
        assert_eq!(
            (first.request.before_count, first.request.after_count),
            (2, 2)
        );
        let next = resume(&first.context_id);
        for candidate_limit in [0, 101, MAX_CANDIDATES + 1, usize::MAX] {
            let expensive = Live {
                candidate_limit,
                ..live
            };
            assert_eq!(
                g.admit(None, expensive, next, 20).err(),
                Some(SortTooExpensive)
            );
        }
        let lower = Live {
            policy: Policy {
                max_sort_cost: 199,
                ..POLICY
            },
            ..live
        };
        let tiny = WindowRequest {
            content_count: 1,
            before_count: 0,
            after_count: 0,
            ..next
        };
        assert_eq!(g.admit(None, lower, tiny, 20).err(), Some(SortTooExpensive));
        let last = WindowRequest {
            offset: 100,
            content_count: 100,
            before_count: 0,
            after_count: 4,
            ..next
        };
        let smaller = Live {
            candidate_limit: 99,
            ..live
        };
        assert_eq!(g.admit(None, smaller, last, 20).err(), Some(InvalidOffset));
        let moved = g.admit(None, live, last, 1)?;
        assert!(matches!(moved.request.target, Target::Offset(100)));
        assert_eq!(moved.request.after_count, 4);
        assert_eq!(moved.candidate_limit, 100);
        assert!(moved.context_id != first.context_id);
        Ok(())
    }

    #[test]
    fn signed_fields_and_combined_bounds_are_never_clamped() {
        let permit = sort(false);
        let live = live(&permit);
        let mut g = guard();
        for (offset, content_count) in [
            (i64::MIN, 0),
            (0, 0),
            (101, 0),
            (i64::MAX, 0),
            (1, -1),
            (1, 10_001),
            (1, i64::MAX),
            (3, 2),
        ] {
            let bad = WindowRequest {
                offset,
                content_count,
                ..FIRST
            };
            assert_eq!(g.admit(None, live, bad, 20).err(), Some(InvalidOffset));
        }
        for (before_count, after_count) in [
            (-1, 0),
            (0, -1),
            (5, 0),
            (2, 3),
            (0, 5),
            (i64::MAX, i64::MAX),
        ] {
            let bad = WindowRequest {
                before_count,
                after_count,
                ..FIRST
            };
            assert_eq!(g.admit(None, live, bad, 20).err(), Some(WindowTooLarge));
        }
        assert!(g.cursor.is_none());
        assert_eq!(g.last_now, 0);
        let mut hard =
            Guard::new(BINDING, None, Policy::CEILING, [5; 32], TestKey::default()).unwrap();
        let high = Live {
            policy: Policy::CEILING,
            ..live
        };
        let full = WindowRequest {
            before_count: 999,
            after_count: 0,
            ..FIRST
        };
        let over = WindowRequest {
            after_count: 1,
            ..full
        };
        assert_eq!(hard.admit(None, high, over, 1).err(), Some(WindowTooLarge));
        assert!(hard.admit(None, high, full, 1).is_ok());
    }

    #[test]
    fn policy_and_clock_failures_neither_consume_nor_renew() -> Result<(), Denial> {
        let permit = sort(false);
        let live = live(&permit);
        let mut g = guard();
        let first = g.admit(None, live, FIRST, 10)?;
        let next = resume(&first.context_id);
        for policy in [
            Policy {
                max_window: 0,
                ..POLICY
            },
            Policy {
                max_window: 5,
                ..POLICY
            },
            Policy {
                max_offset: 0,
                ..POLICY
            },
            Policy {
                max_offset: 101,
                ..POLICY
            },
            Policy {
                max_sort_cost: 0,
                ..POLICY
            },
            Policy {
                max_sort_cost: 201,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(None, Live { policy, ..live }, next, 500).err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(g.admit(None, live, next, now).err(), Some(InvalidClock));
        }
        let strict = Live {
            policy: Policy {
                allow_anonymous: false,
                ..POLICY
            },
            ..live
        };
        assert_eq!(g.admit(None, strict, next, 500).err(), Some(AccessDenied));
        assert_eq!(g.last_now, 10);
        let end = 10 + i64::try_from(MAX_TTL_SECONDS).unwrap();
        let second = g.admit(None, live, next, end - 1)?;
        assert_eq!(g.expires_at(), Some(end));
        let next = resume(&second.context_id);
        assert_eq!(g.admit(None, live, next, end).err(), Some(Expired));
        assert!(g.cursor.is_none());
        assert_eq!(g.admit(None, live, next, 10).err(), Some(Expired));
        Ok(())
    }

    #[test]
    fn only_authenticated_replay_closes_its_own_search() -> Result<(), Denial> {
        let permit = sort(false);
        let live = live(&permit);
        let mut g = guard();
        let first = g.admit(None, live, FIRST, 1)?;
        let old = resume(&first.context_id);
        let second = g.admit(None, live, old, 2)?;
        let mut forged = second.context_id;
        forged[7] = 1;
        assert_eq!(
            g.admit(None, live, resume(&forged), 3).err(),
            Some(InvalidContext)
        );
        assert!(g.admit(None, live, resume(&second.context_id), 3).is_ok());
        let mut other = Guard::new(BINDING, None, POLICY, [8; 32], TestKey::default())?;
        let own = other.admit(None, live, FIRST, 1)?;
        assert_eq!(g.admit(None, live, old, 4).err(), Some(Replay));
        assert_eq!(g.observe(BINDING, State::Active), Err(Replay));
        assert!(g.cursor.is_none());
        assert_eq!(other.admit(None, live, old, 4).err(), Some(InvalidContext));
        assert!(other.admit(None, live, resume(&own.context_id), 2).is_ok());
        Ok(())
    }

    #[test]
    fn each_owner_field_is_authenticated_even_for_identical_queries() -> Result<(), Denial> {
        let permit = sort(false);
        let live = live(&permit);
        let first = guard().admit(None, live, FIRST, 1)?;
        let stolen = resume(&first.context_id);
        for (binding, actor) in [
            (
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                None,
            ),
            (
                Binding {
                    conn_id: 12,
                    ..BINDING
                },
                None,
            ),
            (
                Binding {
                    generation: 4,
                    ..BINDING
                },
                None,
            ),
            (BINDING, Some(MEMBER)),
        ] {
            let mut other = Guard::bind(binding, actor, POLICY, [5; 32], TestKey::default())?;
            let scoped = Live { binding, ..live };
            let own = other.admit_active(actor, scoped, FIRST, 1)?;
            assert_eq!(
                other.admit_active(actor, scoped, stolen, 10).err(),
                Some(InvalidContext)
            );
            assert!(other
                .admit_active(actor, scoped, resume(&own.context_id), 2)
                .is_ok());
        }
        Ok(())
    }

    #[test]
    fn invalid_contexts_are_opaque_and_never_restart() -> Result<(), Denial> {
        let permit = sort(false);
        let live = live(&permit);
        let mut g = guard();
        assert_eq!(
            g.admit(None, live, resume(&[1; 40]), 10).err(),
            Some(InvalidContext)
        );
        let first = g.admit(None, live, FIRST, 1)?;
        let next = resume(&first.context_id);
        let mut forged = first.context_id;
        forged[39] ^= 1;
        for id in [
            None,
            Some(&[] as &[u8]),
            Some(&[0; 40]),
            Some(&[1; 39]),
            Some(&[1; 41]),
            Some(&forged),
        ] {
            let input = WindowRequest {
                context_id: id,
                ..FIRST
            };
            let error = g.admit(None, live, input, 10).err();
            assert_eq!(error, Some(InvalidContext));
            assert_eq!(format!("{error:?}"), "Some(InvalidContext)");
        }
        let changed = sort(true);
        for bad in [
            Live {
                query_digest: [0; 32],
                ..live
            },
            Live {
                query_digest: [9; 32],
                ..live
            },
            Live {
                sort: &changed,
                ..live
            },
        ] {
            assert_eq!(g.admit(None, bad, next, 10).err(), Some(InvalidContext));
        }
        g.key.reject = true;
        assert_eq!(g.admit(None, live, next, 10).err(), Some(InvalidContext));
        g.key.reject = false;
        let pin = g.cursor.as_ref().unwrap().pin;
        g.cursor.as_mut().unwrap().pin = [1; 32];
        assert_eq!(g.admit(None, live, next, 10).err(), Some(InvalidContext));
        g.cursor.as_mut().unwrap().pin = pin;
        assert!(g.admit(None, live, next, 2).is_ok());
        Ok(())
    }

    #[test]
    fn a_repeated_signer_output_cannot_consume_the_current_context() -> Result<(), Denial> {
        let permit = sort(false);
        let live = live(&permit);
        let mut g = guard();
        let first = g.admit(None, live, FIRST, 1)?;
        let next = resume(&first.context_id);
        g.key.forced = first.context_id.last_chunk().copied();
        assert_eq!(g.admit(None, live, next, 10).err(), Some(Unavailable));
        assert_eq!(g.last_now, 1);
        g.key.forced = None;
        assert!(g.admit(None, live, next, 2).is_ok());
        Ok(())
    }

    #[test]
    fn zero_material_and_out_of_range_ceilings_cannot_open_a_search() {
        let permit = sort(false);
        let live = live(&permit);
        let new = |policy, id| Guard::new(BINDING, None, policy, id, TestKey::default());
        assert_eq!(new(POLICY, [0; 32]).err(), Some(InvalidBinding));
        for policy in [
            Policy {
                max_window: MAX_WINDOW,
                ..POLICY
            },
            Policy {
                max_offset: MAX_CANDIDATES + 1,
                ..POLICY
            },
            Policy {
                max_sort_cost: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(new(policy, [5; 32]).err(), Some(InvalidPolicy));
        }
        let mut g = guard();
        let bad = Live {
            query_digest: [0; 32],
            ..live
        };
        assert_eq!(g.admit(None, bad, FIRST, 10).err(), Some(InvalidContext));
        for tag in [[0; 32], [255; 32]] {
            g.key.forced = Some(tag);
            assert_eq!(g.admit(None, live, FIRST, 10).err(), Some(Unavailable));
            assert!(g.cursor.is_none());
            assert_eq!(g.last_now, 0);
        }
    }
}
