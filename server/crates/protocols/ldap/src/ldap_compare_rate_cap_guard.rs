//! RFC 4511 Compare admission before any assertion lookup. Serialize one
//! guard per authenticated binding and share one window per tenant across
//! connections, rebinds and generations. Never rebuild either from wire data.
//! The host owns TLS, DN canonicalization, visibility and attribute ACLs.
//! Return a uniform refusal with empty matched DN and diagnostics.
//!
//! Supply stable server-keyed hashes of canonical identities, resolving aliases
//! and folding ASCII mailbox local parts first. Never hash the assertion.
//! Use the host's `ldap_search_page_key!` adapter for SHA-256 CtOutput equality.
//! No paging key material or cookies are used here.
#![forbid(unsafe_code)]

pub use crate::bind_throttle_guard::{MAX_CHARGES, MAX_WINDOW_SECONDS};
pub use crate::gal_filter::MAX_ASSERTION_BYTES;
pub use crate::ldap_filter_depth_cap_guard::State;
use crate::search_page_cap_guard::PageKey;
use setjoin_authz::principals::UserPrincipal;
use Denial::*;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub bind_dn_hash: [u8; 32],
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_per_tenant: usize,
    pub max_per_bind: usize,
    pub max_per_target: usize,
    /// Fixed for the lifetime of a tenant window. Changing the duration
    /// requires draining the old window to avoid forgetting live charges.
    pub window_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(2..=MAX_CHARGES).contains(&self.max_per_tenant)
            || !(1..self.max_per_tenant).contains(&self.max_per_bind)
            || !(1..self.max_per_tenant).contains(&self.max_per_target)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn validate_live(self, ceiling: Self) -> Result<(), Denial> {
        self.validate()?;
        if self.max_per_tenant > ceiling.max_per_tenant
            || self.max_per_bind > ceiling.max_per_bind
            || self.max_per_target > ceiling.max_per_target
            || self.window_seconds != ceiling.window_seconds
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Target metadata comes from the host for this exact request. Pass the
/// original attribute description and raw assertion octets unchanged.
pub struct Compare<'a> {
    pub target_tenant_id: i64,
    pub target_hash: [u8; 32],
    pub attribute: &'a str,
    pub assertion: &'a [u8],
}

/// Internal audit categories only. Neither the attribute nor the limiting
/// dimension is reported, even when a credential attribute is attempted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    AccessDenied,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidClock,
    InvalidTarget,
    ForbiddenAttribute,
    InvalidAssertion,
    RateLimited,
    Unavailable,
    AuditUnavailable,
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

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<i64, Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.user_id <= 0
            || self.generation == 0
            || self.generation != binding.generation
        {
            return Err(AccessDenied);
        }
        Ok(self.user_id)
    }
}

struct Charge<D> {
    user_id: i64,
    bind: D,
    target: D,
    until: i64,
}

/// One bounded history covers all three limits. A single bind or target
/// must leave space for others. No per-DN buckets survive expiry.
pub struct TenantWindow<K: PageKey> {
    tenant_id: i64,
    ceiling: Policy,
    charges: Vec<Charge<K::Digest>>,
    last_now: i64,
}

impl<K: PageKey> TenantWindow<K> {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(InvalidBinding);
        }
        ceiling.validate()?;
        let mut charges = Vec::new();
        charges
            .try_reserve_exact(ceiling.max_per_tenant)
            .map_err(|_| Unavailable)?;
        Ok(Self {
            tenant_id,
            ceiling,
            charges,
            last_now: 0,
        })
    }

    fn charge(&mut self, policy: Policy, now: i64, next: Charge<K::Digest>) -> Result<(), Denial> {
        let mut tenant = policy.max_per_tenant;
        let mut bind = policy.max_per_bind;
        let mut target = policy.max_per_target;
        for prior in self.charges.iter().filter(|entry| entry.until > now) {
            tenant = tenant.checked_sub(1).ok_or(RateLimited)?;
            // Rebinding or rotating aliases cannot refund this user's attempts.
            if prior.user_id == next.user_id || prior.bind == next.bind {
                bind = bind.checked_sub(1).ok_or(RateLimited)?;
            }
            if prior.target == next.target {
                target = target.checked_sub(1).ok_or(RateLimited)?;
            }
            if tenant == 0 || bind == 0 || target == 0 {
                return Err(RateLimited);
            }
        }
        // Strictly fewer live entries than the reserved capacity.
        self.charges.retain(|entry| entry.until > now);
        self.charges.push(next);
        self.last_now = now;
        Ok(())
    }
}

pub struct LdapCompareRateCapGuard<K: PageKey> {
    tenant_id: i64,
    generation: u64,
    bind: K::Digest,
    user_id: i64,
    terminal: Option<Denial>,
}

impl<K: PageKey> LdapCompareRateCapGuard<K> {
    pub fn new(binding: Binding, user: &UserPrincipal) -> Result<Self, Denial> {
        Self::bind(binding, user.into())
    }

    fn bind(binding: Binding, actor: Actor) -> Result<Self, Denial> {
        let bind = K::ct_output(binding.bind_dn_hash);
        if binding.tenant_id <= 0 || binding.generation == 0 || bind == K::ct_output([0; 32]) {
            return Err(InvalidBinding);
        }
        Ok(Self {
            tenant_id: binding.tenant_id,
            generation: binding.generation,
            bind,
            user_id: actor.require_direct_user(binding)?,
            terminal: None,
        })
    }

    /// Deliver trusted lifecycle events even without a clock or principal.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.generation != self.generation
            || K::ct_output(binding.bind_dn_hash) != self.bind
        {
            return Err(BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Revoked,
            State::Aborted => Aborted,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Sample trusted monotonic seconds under the tenant lock. Audit the
    /// admission decision exactly once before dispatch. An unacknowledged
    /// audit refuses dispatch. Never refund on cancellation, failure or miss.
    pub fn admit(
        &mut self,
        window: &mut TenantWindow<K>,
        live: Live,
        user: Option<&UserPrincipal>,
        request: Compare<'_>,
        now: i64,
        audit: impl FnOnce(Result<(), Denial>) -> bool,
    ) -> Result<(), Denial> {
        self.admit_as(window, live, || user.map(Actor::from), request, now, audit)
    }

    fn admit_as(
        &mut self,
        window: &mut TenantWindow<K>,
        live: Live,
        actor: impl FnOnce() -> Option<Actor>,
        request: Compare<'_>,
        now: i64,
        audit: impl FnOnce(Result<(), Denial>) -> bool,
    ) -> Result<(), Denial> {
        let decision = self.check(window, live, actor, request, now);
        if !audit(decision) && decision.is_ok() {
            return Err(AuditUnavailable);
        }
        decision
    }

    fn check(
        &mut self,
        window: &mut TenantWindow<K>,
        live: Live,
        actor: impl FnOnce() -> Option<Actor>,
        request: Compare<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        let user_id = actor()
            .ok_or(AccessDenied)?
            .require_direct_user(live.binding)?;
        if self.user_id != user_id || window.tenant_id != self.tenant_id {
            return Err(AccessDenied);
        }
        live.policy.validate_live(window.ceiling)?;
        if now < 0 || now < window.last_now {
            return Err(InvalidClock);
        }
        let until = now
            .checked_add(live.policy.window_seconds)
            .filter(|end| *end < i64::MAX)
            .ok_or(InvalidClock)?;
        let target = K::ct_output(request.target_hash);
        if request.target_tenant_id != self.tenant_id || target == K::ct_output([0; 32]) {
            return Err(InvalidTarget);
        }
        request.validate()?;
        window.charge(
            live.policy,
            now,
            Charge {
                user_id,
                bind: K::ct_output(live.binding.bind_dn_hash),
                target,
                until,
            },
        )
    }
}

impl Compare<'_> {
    fn validate(&self) -> Result<(), Denial> {
        // Exact public GAL descriptors only. Never strip options, resolve
        // numeric OIDs or fall back to the display name for unknown types.
        const SAFE: &[&str] = &["cn", "displayName", "givenName", "sn", "mail", "title"];
        if !SAFE
            .iter()
            .any(|name| name.eq_ignore_ascii_case(self.attribute))
        {
            return Err(ForbiddenAttribute);
        }
        if !(1..=MAX_ASSERTION_BYTES).contains(&self.assertion.len()) {
            return Err(InvalidAssertion);
        }
        let value = std::str::from_utf8(self.assertion).map_err(|_| InvalidAssertion)?;
        if value.trim().is_empty() || value.chars().any(forbidden) {
            return Err(InvalidAssertion);
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paged_cookie_guard::CookieSigner;

    struct TestKey;

    impl CookieSigner for TestKey {
        fn sign(&self, _: &[u8]) -> Option<[u8; 32]> {
            unreachable!()
        }

        fn verify(&self, _: &[u8], _: &[u8; 32]) -> bool {
            unreachable!()
        }
    }

    impl PageKey for TestKey {
        type Digest = [u8; 32];

        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }

        fn cookie_digest(_: &[u8; 32]) -> Self::Digest {
            unreachable!()
        }
    }

    type Guard = LdapCompareRateCapGuard<TestKey>;
    type Window = TenantWindow<TestKey>;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        bind_dn_hash: [1; 32],
        generation: 3,
    };
    const USER: Actor = Actor {
        domain_id: Some(7),
        user_id: 11,
        generation: 3,
        direct: true,
    };
    const POLICY: Policy = Policy {
        max_per_tenant: 6,
        max_per_bind: 3,
        max_per_target: 2,
        window_seconds: 10,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };

    fn window() -> Window {
        Window::new(7, POLICY).unwrap()
    }

    fn guard() -> Guard {
        Guard::bind(BINDING, USER).unwrap()
    }

    fn request(target: u8) -> Compare<'static> {
        Compare {
            target_tenant_id: 7,
            target_hash: [target; 32],
            attribute: "cn",
            assertion: b"Sample Name",
        }
    }

    fn attempt(window: &mut Window, id: u8, target: u8, now: i64) -> Result<(), Denial> {
        let actor = Actor {
            user_id: i64::from(id),
            ..USER
        };
        let binding = Binding {
            bind_dn_hash: [id; 32],
            ..BINDING
        };
        Guard::bind(binding, actor)?.check(
            window,
            Live { binding, ..LIVE },
            || Some(actor),
            request(target),
            now,
        )
    }

    #[test]
    fn requires_valid_binding_and_the_same_direct_user_on_every_call() {
        for binding in [
            Binding {
                tenant_id: 0,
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
        ] {
            assert!(matches!(Guard::bind(binding, USER), Err(InvalidBinding)));
        }
        let mut w = window();
        let mut g = guard();
        for actor in [
            Actor {
                domain_id: None,
                ..USER
            },
            Actor {
                domain_id: Some(8),
                ..USER
            },
            Actor { user_id: 0, ..USER },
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
            assert!(matches!(Guard::bind(BINDING, actor), Err(AccessDenied)));
            assert_eq!(
                g.check(&mut w, LIVE, || Some(actor), request(1), 4),
                Err(AccessDenied)
            );
        }
        for actor in [
            None,
            Some(Actor {
                user_id: 12,
                ..USER
            }),
        ] {
            assert_eq!(
                g.check(&mut w, LIVE, || actor, request(1), 4),
                Err(AccessDenied)
            );
        }
        let mut foreign = Window::new(8, POLICY).unwrap();
        assert_eq!(
            g.check(&mut foreign, LIVE, || Some(USER), request(1), 4),
            Err(AccessDenied)
        );
        for bad in [
            request(0),
            Compare {
                target_tenant_id: 8,
                ..request(1)
            },
        ] {
            assert_eq!(
                g.check(&mut w, LIVE, || Some(USER), bad, 4),
                Err(InvalidTarget)
            );
        }
        assert!(w.charges.is_empty() && foreign.charges.is_empty());
        assert_eq!((w.last_now, foreign.last_now), (0, 0));
    }

    #[test]
    fn observe_checks_every_binding_component_before_reading_or_setting_latches() {
        let mut g = guard();
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
            Binding {
                bind_dn_hash: [2; 32],
                ..BINDING
            },
        ];
        for other in foreign {
            assert_eq!(g.observe(other, State::Aborted), Err(BindingMismatch));
        }
        assert_eq!(g.observe(BINDING, State::Active), Ok(()));
        assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
        for other in foreign {
            assert_eq!(g.observe(other, State::Active), Err(BindingMismatch));
        }
        assert_eq!(g.observe(BINDING, State::Aborted), Err(Revoked));
    }

    #[test]
    fn terminal_evidence_precedes_actor_clock_policy_and_input_checks() {
        for (state, denial) in [(State::Aborted, Aborted), (State::Revoked, Revoked)] {
            let mut w = window();
            let mut g = guard();
            let live = Live {
                state,
                policy: Policy {
                    max_per_bind: 0,
                    ..POLICY
                },
                ..LIVE
            };
            let mut event = None;
            assert_eq!(
                g.admit(&mut w, live, None, request(0), -1, |result| {
                    event = Some(result);
                    false
                }),
                Err(denial)
            );
            assert_eq!(event, Some(Err(denial)));
            assert_eq!(
                g.check(&mut w, LIVE, || unreachable!(), request(1), i64::MAX),
                Err(denial)
            );
            assert_eq!(
                g.check(&mut w, LIVE, || Some(USER), request(1), 1),
                Err(denial)
            );
            assert!(w.charges.is_empty());
            assert_eq!(attempt(&mut w, 2, 1, 1), Ok(()));
        }
    }

    #[test]
    fn closed_allowlist_refuses_credentials_options_and_aliases() {
        for attribute in ["CN", "displayNAME", "GivenName", "sn", "Mail", "Title"] {
            assert_eq!(
                Compare {
                    attribute,
                    ..request(1)
                }
                .validate(),
                Ok(())
            );
        }
        let mut g = guard();
        let mut w = window();
        for attribute in [
            "userPassword",
            "UserPaSSword",
            "unicodePwd",
            "mfaSecret",
            "recoveryCodes",
            "apiKeyHash",
            "authPassword",
            "pwdHistory",
            "2.5.4.35",
            "2.5.4.3",
            "cn;binary",
            "mail;lang-en",
            "cn ",
            " CN",
            "cn:caseExactMatch:",
            "cn\0",
            "*",
            "",
            "unknown",
            &"x".repeat(8192),
        ] {
            let input = Compare {
                attribute,
                assertion: b"\xff",
                ..request(1)
            };
            assert_eq!(
                g.check(&mut w, LIVE, || Some(USER), input, 42),
                Err(ForbiddenAttribute)
            );
        }
        assert!(w.charges.is_empty());
        assert_eq!(w.last_now, 0);
    }

    #[test]
    fn rejects_out_of_range_limits_and_live_relaxation_without_sweeping_history() {
        assert!(matches!(Window::new(0, POLICY), Err(InvalidBinding)));
        let mut w = window();
        let mut g = guard();
        let check = |g: &mut Guard, w: &mut Window, policy, now| {
            g.check(w, Live { policy, ..LIVE }, || Some(USER), request(2), now)
        };
        assert_eq!(check(&mut g, &mut w, POLICY, 5), Ok(()));
        for policy in [
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: MAX_CHARGES + 1,
                ..POLICY
            },
            Policy {
                max_per_bind: 0,
                ..POLICY
            },
            Policy {
                max_per_bind: POLICY.max_per_tenant,
                ..POLICY
            },
            Policy {
                max_per_target: 0,
                ..POLICY
            },
            Policy {
                max_per_target: POLICY.max_per_tenant,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: -1,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(Window::new(7, policy), Err(InvalidPolicy)));
            assert_eq!(check(&mut g, &mut w, policy, 50), Err(InvalidPolicy));
        }
        for policy in [
            Policy {
                max_per_tenant: 7,
                ..POLICY
            },
            Policy {
                max_per_bind: 4,
                ..POLICY
            },
            Policy {
                max_per_target: 3,
                ..POLICY
            },
            Policy {
                window_seconds: 9,
                ..POLICY
            },
            Policy {
                window_seconds: 11,
                ..POLICY
            },
        ] {
            assert_eq!(check(&mut g, &mut w, policy, 50), Err(InvalidPolicy));
        }
        for now in [-1, 4, i64::MAX - 10, i64::MAX - 1, i64::MAX] {
            assert_eq!(check(&mut g, &mut w, POLICY, now), Err(InvalidClock));
        }
        assert_eq!((w.last_now, w.charges.len()), (5, 1));
        let strict = Policy {
            max_per_target: 1,
            ..POLICY
        };
        assert_eq!(check(&mut g, &mut w, strict, 6), Err(RateLimited));
        assert_eq!(check(&mut g, &mut w, POLICY, 6), Ok(()));
    }

    #[test]
    fn target_limit_spans_binds_attributes_and_values_and_slides_per_charge() {
        let mut w = window();
        assert_eq!(attempt(&mut w, 1, 9, 0), Ok(()));
        assert_eq!(attempt(&mut w, 2, 9, 6), Ok(()));
        let input = Compare {
            attribute: "sn",
            assertion: b"Other",
            ..request(9)
        };
        assert_eq!(
            guard().check(&mut w, LIVE, || Some(USER), input, 9),
            Err(RateLimited)
        );
        assert_eq!(attempt(&mut w, 3, 8, 9), Ok(()));
        assert_eq!(attempt(&mut w, 3, 9, 10), Ok(()));
        assert_eq!(attempt(&mut w, 4, 9, 15), Err(RateLimited));
        assert_eq!(attempt(&mut w, 4, 9, 16), Ok(()));
    }

    #[test]
    fn bind_limit_survives_reconnect_generation_and_alias_rotation() {
        let mut w = window();
        for target in 1..=3 {
            assert_eq!(attempt(&mut w, 1, target, 5), Ok(()));
        }
        assert_eq!(attempt(&mut w, 1, 4, 6), Err(RateLimited));
        // The same canonical bind also retains its budget after reassignment.
        assert_eq!(
            guard().check(&mut w, LIVE, || Some(USER), request(4), 6),
            Err(RateLimited)
        );
        let actor = Actor {
            user_id: 1,
            generation: 4,
            ..USER
        };
        let binding = Binding {
            bind_dn_hash: [4; 32],
            generation: 4,
            ..BINDING
        };
        let mut rebound = Guard::bind(binding, actor).unwrap();
        let live = Live { binding, ..LIVE };
        assert_eq!(
            rebound.check(&mut w, live, || Some(actor), request(4), 6),
            Err(RateLimited)
        );
        assert_eq!(attempt(&mut w, 2, 4, 6), Ok(()));
        assert_eq!(
            rebound.check(&mut w, live, || Some(actor), request(4), 15),
            Ok(())
        );
    }

    #[test]
    fn full_window_reclaims_expired_slots_without_evicting_live_charges() {
        let mut w = window();
        let capacity = w.charges.capacity();
        for id in 1..=6 {
            assert_eq!(attempt(&mut w, id, id, i64::from(id)), Ok(()));
        }
        assert_eq!(attempt(&mut w, 7, 7, 10), Err(RateLimited));
        assert_eq!(attempt(&mut w, 7, 7, 11), Ok(()));
        assert_eq!(w.charges.len(), 6);
        assert_eq!(attempt(&mut w, 8, 8, 11), Err(RateLimited));
        assert_eq!(attempt(&mut w, 8, 8, 21), Ok(()));
        assert_eq!(w.charges.len(), 1);
        assert_eq!(w.charges.capacity(), capacity);
    }

    #[test]
    fn audit_only_receives_categories_and_failure_cannot_refund_or_authorize() {
        let mut g = guard();
        let mut w = window();
        let mut events = Vec::new();
        let mut audit = |result| {
            events.push(result);
            false
        };
        let bad = Compare {
            attribute: "userPassword",
            ..request(2)
        };
        assert_eq!(
            g.admit_as(&mut w, LIVE, || Some(USER), bad, 4, &mut audit),
            Err(ForbiddenAttribute)
        );
        assert_eq!(
            g.admit_as(&mut w, LIVE, || Some(USER), request(2), 4, &mut audit),
            Err(AuditUnavailable)
        );
        assert_eq!(
            g.admit_as(
                &mut w,
                LIVE,
                || Some(USER),
                request(2),
                4,
                |result| {
                    events.push(result);
                    true
                }
            ),
            Ok(())
        );
        assert_eq!(
            g.admit_as(
                &mut w,
                LIVE,
                || Some(USER),
                request(2),
                4,
                |result| {
                    events.push(result);
                    true
                }
            ),
            Err(RateLimited)
        );
        assert_eq!(
            format!("{events:?}"),
            "[Err(ForbiddenAttribute), Ok(()), Ok(()), Err(RateLimited)]"
        );
        assert_eq!(w.charges.len(), 2);
    }

    #[test]
    fn assertions_are_bounded_text_not_ber_binary_or_blank() {
        for assertion in [
            b"".as_slice(),
            b"   ",
            b"\xff",
            &[b'x'; MAX_ASSERTION_BYTES + 1],
        ] {
            assert_eq!(
                Compare {
                    assertion,
                    ..request(1)
                }
                .validate(),
                Err(InvalidAssertion)
            );
        }
        let text = "é".repeat(MAX_ASSERTION_BYTES / 2);
        assert_eq!(
            Compare {
                assertion: text.as_bytes(),
                ..request(1)
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            Compare {
                assertion: "李 明".as_bytes(),
                ..request(1)
            }
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn reject_controls_whitespace_bidi_fillers_and_selectors_in_both_fields() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{200d}',
                '\u{2028}',
                '\u{2029}',
                '\u{202e}',
                '\u{2066}',
                '\u{2069}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{1d173}',
                '\u{e007f}',
            ])
        {
            let bad = format!("c{c}n");
            assert_eq!(
                Compare {
                    attribute: &bad,
                    ..request(1)
                }
                .validate(),
                Err(ForbiddenAttribute)
            );
            assert_eq!(
                Compare {
                    assertion: bad.as_bytes(),
                    ..request(1)
                }
                .validate(),
                Err(InvalidAssertion)
            );
        }
    }
}
