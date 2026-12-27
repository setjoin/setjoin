//! Absolute byOffset admission after RFC 2891 sort authorization. Keep one
//! guard per search in bounded bind-local storage. Serialize observations and
//! windows, drop expired searches and never reconstruct state from a cookie.
//! Recheck visibility and hold the tenant sort permit through each response.
//! Only an absent contextID opens a search. Navigation never renews its TTL.
#![forbid(unsafe_code)]

pub use crate::control_allowlist_guard::Binding;
use crate::paged_cookie_guard::{CookieSigner, MAX_TTL_SECONDS};
use crate::vlv_cursor_cap::ContextId;
use crate::vlv_sort_plan::{MAX_CANDIDATES, MAX_WINDOW};
pub use crate::vlv_window_budget_guard::WindowRequest;
use setjoin_authz::principals::UserPrincipal;

const DOMAIN: &[u8] = b"setjoin/ldap/vlv/offset-bounds/v1\0";

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_before: usize,
    pub max_after: usize,
    /// Includes the target, even if there are fewer visible entries.
    pub max_window: usize,
    /// Bounds both the absolute offset and any nonzero client estimate.
    pub max_candidates: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Revoked,
    Aborted,
}

/// Independently resolved server evidence. Digest the validated base, scope,
/// filter, projection, ABP, directory epoch and ordered sort keys together.
/// Only the window and the client's count estimate may change.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    pub search_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    InvalidOffset,
    WindowTooLarge,
    InvalidContext,
    Unavailable,
}

/// The estimate is never a row count or an allocation size. Use the checked
/// one-based offset with the complete authorized result in the GAL planner.
pub struct Bounds {
    pub offset: usize,
    pub before_count: usize,
    pub after_count: usize,
    pub span: usize,
}

#[must_use]
pub struct Window {
    pub bounds: Bounds,
    pub context_id: ContextId,
}

impl Policy {
    fn validate(self) -> Result<(), Error> {
        if !(1..=MAX_WINDOW).contains(&self.max_window)
            || !(1..=MAX_CANDIDATES).contains(&self.max_candidates)
            || self.max_before >= self.max_window
            || self.max_after >= self.max_window
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn bounds(self, request: WindowRequest<'_>) -> Result<Bounds, Error> {
        let offset = usize::try_from(request.offset).map_err(|_| Error::InvalidOffset)?;
        let estimate = usize::try_from(request.content_count).map_err(|_| Error::InvalidOffset)?;
        if !(1..=self.max_candidates).contains(&offset)
            || estimate > self.max_candidates
            || (estimate != 0 && offset > estimate)
        {
            return Err(Error::InvalidOffset);
        }
        let before = usize::try_from(request.before_count).map_err(|_| Error::WindowTooLarge)?;
        let after = usize::try_from(request.after_count).map_err(|_| Error::WindowTooLarge)?;
        let span = before
            .checked_add(1)
            .and_then(|n| n.checked_add(after))
            .filter(|&n| n <= self.max_window)
            .ok_or(Error::WindowTooLarge)?;
        if before > self.max_before || after > self.max_after {
            return Err(Error::WindowTooLarge);
        }
        Ok(Bounds {
            offset,
            before_count: before,
            after_count: after,
            span,
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Error> {
        if binding.tenant_id <= 0
            || binding.user_id <= 0
            || binding.generation == 0
            || self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || !self.direct
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

/// Construct in the host with hmac 0.12 and sha2 0.10. Use a dedicated random
/// VLV key and a fresh random search ID, both 32 bytes. The shared signer
/// verifies the complete contextID with verify_slice.
#[macro_export]
macro_rules! vlv_offset_bounds_guard {
    ($binding:expr, $user:expr, $search_id:expr, $key:expr $(,)?) => {{
        use $crate::vlv_offset_bounds_guard::{Error, VlvOffsetBoundsGuard};
        $crate::vlv_hmac_sha256!($key)
            .map_err(|_| Error::Unavailable)
            .and_then(|signer| {
                VlvOffsetBoundsGuard::new($binding, $user, $search_id, signer, |left, right| {
                    use ::sha2::{digest::CtOutput, Sha256};
                    CtOutput::<Sha256>::new((*left).into()) == CtOutput::new((*right).into())
                })
            })
    }};
}

type DigestEq = fn(&[u8; 32], &[u8; 32]) -> bool;

struct Context {
    search_digest: [u8; 32],
    expires_at: i64,
}

pub struct VlvOffsetBoundsGuard<S> {
    binding: Binding,
    state: State,
    search_id: [u8; 32],
    signer: S,
    equal: DigestEq,
    context: Option<Context>,
    last_now: i64,
}

impl<S: CookieSigner> VlvOffsetBoundsGuard<S> {
    /// Trusted providers only. Prefer [`crate::vlv_offset_bounds_guard!`].
    /// Compare all 32 bytes in constant time, including zero checks.
    pub fn new(
        binding: Binding,
        user: &UserPrincipal,
        search_id: [u8; 32],
        signer: S,
        equal: DigestEq,
    ) -> Result<Self, Error> {
        Self::bind(binding, user.into(), search_id, signer, equal)
    }

    fn bind(
        binding: Binding,
        actor: Actor,
        search_id: [u8; 32],
        signer: S,
        equal: DigestEq,
    ) -> Result<Self, Error> {
        actor.require_direct_user(binding)?;
        if !equal(&[0; 32], &[0; 32]) || equal(&search_id, &[0; 32]) {
            return Err(Error::InvalidContext);
        }
        Ok(Self {
            binding,
            state: State::Active,
            search_id,
            signer,
            equal,
            context: None,
            last_now: 0,
        })
    }

    /// Record trusted evidence without a clock, policy or principal. A
    /// foreign event can neither affect nor inspect a terminal search.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if self.state == State::Active && state != State::Active {
            self.state = state;
        }
        match self.state {
            State::Active => Ok(()),
            State::Revoked => Err(Error::Revoked),
            State::Aborted => Err(Error::Aborted),
        }
    }

    /// Supply trusted monotonic seconds and the current sealed bind. A
    /// missing principal still permits a matching terminal observation.
    pub fn admit(
        &mut self,
        user: Option<&UserPrincipal>,
        live: Live,
        request: WindowRequest<'_>,
        now: i64,
    ) -> Result<Window, Error> {
        self.observe(live.binding, live.state)?;
        let actor = user.ok_or(Error::AccessDenied)?;
        self.admit_active(actor.into(), live, request, now)
    }

    fn admit_active(
        &mut self,
        actor: Actor,
        live: Live,
        request: WindowRequest<'_>,
        now: i64,
    ) -> Result<Window, Error> {
        actor.require_direct_user(self.binding)?;
        live.policy.validate()?;
        let ttl = i64::try_from(MAX_TTL_SECONDS).map_err(|_| Error::InvalidPolicy)?;
        if now < 0 || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        let deadline = now.checked_add(ttl).ok_or(Error::InvalidTime)?;
        let bounds = live.policy.bounds(request)?;
        if (self.equal)(&live.search_digest, &[0; 32]) {
            return Err(Error::InvalidContext);
        }
        let context_id = match (&self.context, request.context_id) {
            (None, None) => {
                let context = Context {
                    search_digest: live.search_digest,
                    expires_at: deadline,
                };
                let tag = self
                    .signer
                    .sign(&self.message(&context)?)
                    .filter(|tag| !(self.equal)(tag, &[0; 32]))
                    .ok_or(Error::Unavailable)?;
                self.context = Some(context);
                tag
            }
            (Some(context), Some(bytes)) => {
                let tag = ContextId::try_from(bytes).map_err(|_| Error::InvalidContext)?;
                if !(self.equal)(&context.search_digest, &live.search_digest)
                    || (self.equal)(&tag, &[0; 32])
                    || !self.signer.verify(&self.message(context)?, &tag)
                {
                    return Err(Error::InvalidContext);
                }
                if now >= context.expires_at {
                    // A later clock regression cannot revive an expired ID.
                    self.last_now = now;
                    return Err(Error::InvalidContext);
                }
                tag
            }
            _ => return Err(Error::InvalidContext),
        };
        self.last_now = now;
        Ok(Window { bounds, context_id })
    }

    fn message(&self, context: &Context) -> Result<Vec<u8>, Error> {
        // Fixed-width binding, unique search nonce, query and absolute expiry.
        let mut message = Vec::new();
        message
            .try_reserve_exact(DOMAIN.len() + 4 * 8 + 2 * 32)
            .map_err(|_| Error::Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&self.binding.user_id.to_be_bytes());
        message.extend_from_slice(&self.binding.generation.to_be_bytes());
        message.extend_from_slice(&self.search_id);
        message.extend_from_slice(&context.search_digest);
        message.extend_from_slice(&context.expires_at.to_be_bytes());
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        user_id: 11,
        generation: 3,
    };
    const MEMBER: Actor = Actor {
        tenant_id: Some(7),
        user_id: 11,
        generation: 3,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_before: 2,
        max_after: 3,
        max_window: 5,
        max_candidates: 100,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
        search_digest: [8; 32],
    };
    const FIRST: WindowRequest<'static> = WindowRequest {
        offset: 1,
        content_count: 0,
        before_count: 0,
        after_count: 0,
        context_id: None,
    };

    // Assign a distinct test tag to each distinct authenticated message.
    #[derive(Default)]
    struct Recorder(RefCell<Vec<Vec<u8>>>);

    impl CookieSigner for &Recorder {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            let mut messages = self.0.borrow_mut();
            if !messages.iter().any(|m| m == message) {
                messages.push(message.to_vec());
            }
            let index = messages.iter().position(|m| m == message)?;
            Some([u8::try_from(index + 1).ok()?; 32])
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            self.sign(message).as_ref() == Some(tag)
        }
    }

    fn guard(signer: &Recorder) -> VlvOffsetBoundsGuard<&Recorder> {
        VlvOffsetBoundsGuard::bind(BINDING, MEMBER, [4; 32], signer, PartialEq::eq).unwrap()
    }

    #[test]
    fn direct_member_must_match_the_whole_binding() {
        for actor in [
            Actor {
                tenant_id: None,
                ..MEMBER
            },
            Actor {
                tenant_id: Some(9),
                ..MEMBER
            },
            Actor {
                user_id: 12,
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
            assert_eq!(actor.require_direct_user(BINDING), Err(Error::AccessDenied));
        }
        for (tenant_id, user_id, generation) in [(0, 11, 3), (7, -1, 3), (7, 11, 0)] {
            let actor = Actor {
                tenant_id: Some(tenant_id),
                user_id,
                generation,
                direct: true,
            };
            let binding = Binding {
                tenant_id,
                user_id,
                generation,
            };
            assert_eq!(actor.require_direct_user(binding), Err(Error::AccessDenied));
        }
    }

    #[test]
    fn matching_terminal_event_wins_before_auth_clock_and_policy() {
        let signer = Recorder::default();
        for (state, error) in [
            (State::Revoked, Error::Revoked),
            (State::Aborted, Error::Aborted),
        ] {
            let mut event = guard(&signer);
            assert_eq!(event.observe(BINDING, state), Err(error));
            assert_eq!(event.admit(None, LIVE, FIRST, 0).err(), Some(error));

            let mut guard = guard(&signer);
            let foreign = [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    user_id: 12,
                    ..BINDING
                },
                Binding {
                    generation: 4,
                    ..BINDING
                },
            ];
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(Error::AccessDenied));
            }
            assert_eq!(guard.observe(BINDING, State::Active), Ok(()));
            let bad = Live {
                state,
                policy: Policy {
                    max_window: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(guard.admit(None, bad, FIRST, -1).err(), Some(error));
            assert_eq!(guard.admit(None, LIVE, FIRST, i64::MAX).err(), Some(error));
            assert_eq!(guard.observe(BINDING, State::Active), Err(error));
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(Error::AccessDenied));
            }
            assert_eq!(guard.last_now, 0);
        }
        assert!(signer.0.borrow().is_empty());
    }

    #[test]
    fn entire_span_is_charged_at_both_edges_and_navigation_does_not_renew() -> Result<(), Error> {
        let signer = Recorder::default();
        let mut guard = guard(&signer);
        let first = WindowRequest {
            before_count: 2,
            after_count: 2,
            ..FIRST
        };
        let issued = guard.admit_active(MEMBER, LIVE, first, 0)?;
        assert_eq!((issued.bounds.offset, issued.bounds.span), (1, 5));
        let last = WindowRequest {
            offset: 100,
            content_count: 100,
            before_count: 1,
            after_count: 3,
            context_id: Some(&issued.context_id),
        };
        let end = i64::try_from(MAX_TTL_SECONDS).unwrap();
        let moved = guard.admit_active(MEMBER, LIVE, last, end - 2)?;
        let bounds = moved.bounds;
        assert_eq!((bounds.offset, bounds.span), (100, 5));
        assert_eq!((bounds.before_count, bounds.after_count), (1, 3));
        assert!(moved.context_id == issued.context_id);
        let back = WindowRequest {
            context_id: last.context_id,
            ..first
        };
        assert_eq!(
            guard
                .admit_active(MEMBER, LIVE, back, end - 1)?
                .bounds
                .offset,
            1
        );
        assert_eq!(
            guard.admit_active(MEMBER, LIVE, back, end).err(),
            Some(Error::InvalidContext)
        );
        assert_eq!(
            guard.admit_active(MEMBER, LIVE, back, end - 1).err(),
            Some(Error::InvalidTime)
        );
        Ok(())
    }

    #[test]
    fn signed_bounds_and_overflow_fail_before_signing_or_advancing_time() {
        let signer = Recorder::default();
        let mut guard = guard(&signer);
        for (offset, content_count) in [
            (i64::MIN, 0),
            (0, 0),
            (101, 0),
            (i64::MAX, 0),
            (1, -1),
            (1, 101),
            (1, i64::MAX),
            (3, 2),
        ] {
            let bad = WindowRequest {
                offset,
                content_count,
                ..FIRST
            };
            assert_eq!(
                guard.admit_active(MEMBER, LIVE, bad, 100).err(),
                Some(Error::InvalidOffset)
            );
        }
        for (before_count, after_count) in [
            (-1, 0),
            (0, -1),
            (3, 0),
            (0, 4),
            (2, 3),
            (i64::MAX, i64::MAX),
        ] {
            let bad = WindowRequest {
                before_count,
                after_count,
                ..FIRST
            };
            assert_eq!(
                guard.admit_active(MEMBER, LIVE, bad, 100).err(),
                Some(Error::WindowTooLarge)
            );
        }
        assert_eq!(guard.last_now, 0);
        assert!(signer.0.borrow().is_empty());
    }

    #[test]
    fn invalid_live_limits_and_clocks_cannot_poison_a_valid_context() -> Result<(), Error> {
        let signer = Recorder::default();
        let mut guard = guard(&signer);
        let issued = guard.admit_active(MEMBER, LIVE, FIRST, 10)?;
        let next = WindowRequest {
            context_id: Some(&issued.context_id),
            ..FIRST
        };
        for policy in [
            Policy {
                max_before: 5,
                ..POLICY
            },
            Policy {
                max_after: 5,
                ..POLICY
            },
            Policy {
                max_window: 0,
                ..POLICY
            },
            Policy {
                max_window: MAX_WINDOW + 1,
                ..POLICY
            },
            Policy {
                max_candidates: 0,
                ..POLICY
            },
            Policy {
                max_candidates: MAX_CANDIDATES + 1,
                ..POLICY
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                guard.admit_active(MEMBER, live, next, 500).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.admit_active(MEMBER, LIVE, next, now).err(),
                Some(Error::InvalidTime)
            );
        }
        assert_eq!(guard.last_now, 10);
        let tighter = Live {
            policy: Policy {
                max_before: 0,
                max_after: 0,
                max_window: 1,
                max_candidates: 1,
            },
            ..LIVE
        };
        let too_wide = WindowRequest {
            after_count: 1,
            ..next
        };
        assert_eq!(
            guard.admit_active(MEMBER, tighter, too_wide, 500).err(),
            Some(Error::WindowTooLarge)
        );
        assert_eq!(
            guard.admit_active(MEMBER, tighter, next, 11)?.bounds.span,
            1
        );
        Ok(())
    }

    #[test]
    fn zero_nonce_or_failed_signing_cannot_create_a_context() {
        struct FailedSigner(Option<ContextId>);

        impl CookieSigner for FailedSigner {
            fn sign(&self, _: &[u8]) -> Option<ContextId> {
                self.0
            }
            fn verify(&self, _: &[u8], _: &ContextId) -> bool {
                false
            }
        }

        let bind = |nonce, tag| {
            VlvOffsetBoundsGuard::bind(BINDING, MEMBER, nonce, FailedSigner(tag), PartialEq::eq)
        };
        assert_eq!(bind([0; 32], None).err(), Some(Error::InvalidContext));
        for tag in [None, Some([0; 32])] {
            let mut guard = bind([4; 32], tag).unwrap();
            assert_eq!(
                guard.admit_active(MEMBER, LIVE, FIRST, 10).err(),
                Some(Error::Unavailable)
            );
            assert!(guard.context.is_none());
            assert_eq!(guard.last_now, 0);
        }
    }

    #[test]
    fn absent_zero_malformed_and_stale_contexts_are_opaque() -> Result<(), Error> {
        let signer = Recorder::default();
        let mut guard = guard(&signer);
        let bad = Live {
            search_digest: [0; 32],
            ..LIVE
        };
        assert_eq!(
            guard.admit_active(MEMBER, bad, FIRST, 30).err(),
            Some(Error::InvalidContext)
        );
        let bogus = WindowRequest {
            context_id: Some(&[1; 32]),
            ..FIRST
        };
        assert_eq!(
            guard.admit_active(MEMBER, LIVE, bogus, 30).err(),
            Some(Error::InvalidContext)
        );
        let issued = guard.admit_active(MEMBER, LIVE, FIRST, 1)?;
        let mut changed = issued.context_id;
        changed[31] ^= 1;
        for context_id in [
            None,
            Some(&[] as &[u8]),
            Some(&[0; 32]),
            Some(&[1; 31]),
            Some(&[1; 33]),
            Some(&changed),
        ] {
            let request = WindowRequest {
                context_id,
                ..FIRST
            };
            let error = guard.admit_active(MEMBER, LIVE, request, 30).err();
            assert_eq!(error, Some(Error::InvalidContext));
            assert_eq!(format!("{error:?}"), "Some(InvalidContext)");
        }
        let next = WindowRequest {
            context_id: Some(&issued.context_id),
            ..FIRST
        };
        let stale = Live {
            search_digest: [9; 32],
            ..LIVE
        };
        assert_eq!(
            guard.admit_active(MEMBER, stale, next, 30).err(),
            Some(Error::InvalidContext)
        );
        assert_eq!(guard.admit_active(MEMBER, LIVE, next, 2)?.bounds.span, 1);
        Ok(())
    }

    #[test]
    fn cookies_cannot_move_between_tenants_users_generations_or_searches() -> Result<(), Error> {
        let signer = Recorder::default();
        let original = guard(&signer).admit_active(MEMBER, LIVE, FIRST, 1)?;
        let stolen = WindowRequest {
            context_id: Some(&original.context_id),
            ..FIRST
        };
        for (tenant_id, user_id, generation, nonce) in
            [(8, 11, 3, 4), (7, 12, 3, 4), (7, 11, 4, 4), (7, 11, 3, 5)]
        {
            let binding = Binding {
                tenant_id,
                user_id,
                generation,
            };
            let actor = Actor {
                tenant_id: Some(tenant_id),
                user_id,
                generation,
                direct: true,
            };
            let live = Live { binding, ..LIVE };
            let mut other =
                VlvOffsetBoundsGuard::bind(binding, actor, [nonce; 32], &signer, PartialEq::eq)?;
            let own = other.admit_active(actor, live, FIRST, 1)?;
            assert_eq!(
                other.admit_active(actor, live, stolen, 30).err(),
                Some(Error::InvalidContext)
            );
            let next = WindowRequest {
                context_id: Some(&own.context_id),
                ..FIRST
            };
            assert_eq!(other.admit_active(actor, live, next, 2)?.bounds.span, 1);
        }
        Ok(())
    }
}
