//! Serialize checks and authoritative events through one guard per session
//! generation. Keep it across token refreshes. On state loss require a new
//! sign-in and binding. The host owns durable revocation and absolute expiry.
//! Only a successful evaluation admits issuance or use of a browser cookie.
#![forbid(unsafe_code)]

pub use crate::signin_freq_window_guard::MAX_INTERVAL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.

/// Fixed internal codes only. Return a uniform refusal externally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Blocked,
    Revoked,
    UserDisabled,
    InvalidClock,
    InvalidPolicy,
    PersistentBrowserBlocked,
    ReauthRequired,
}

/// Resolve independently from session authority on every observation.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        session_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        let session_id = CtOutput::new(Sha256::digest(session_id));
        if session_id == CtOutput::new(Sha256::digest([0; 16]))
            || session_id == CtOutput::new([0; 32].into())
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id,
            generation,
        })
    }
}

/// Single-use projection of the sealed principal for this request.
pub struct Actor {
    domain: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    direct: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(
        self,
        tenant: i64,
        user_id: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user_id != user_id
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// The security column of admin-identity's private roles::PERM_CLASSES.
// The catalog parity test includes permissions shared with other classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Authority<'a> {
    actor: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(
        self,
        writer: Actor,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        writer.require_direct_user(tenant, self.actor, self.generation)?;
        let expected = "security";
        let [write] = crate::POLICY_WRITE;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !(1..=256).contains(&self.roles)
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(write)
            // Another unrestricted role cannot widen an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Tenant policy snapshot. Publish only after the authoritative write and
/// audit commit. Never accept policy values from the browser.
#[derive(Clone, Copy)]
pub struct Policy {
    tenant_id: i64,
    max_reauth_secs: i64,
    allow_persistent_browser: bool,
}

impl Policy {
    /// Use both sealed principals from the same policy administration request.
    pub fn authorize(
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        tenant_id: i64,
        max_reauth_secs: i64,
        allow_persistent_browser: bool,
    ) -> Result<Self, Denial> {
        let policy = Self {
            tenant_id,
            max_reauth_secs,
            allow_persistent_browser,
        };
        policy.validate(tenant_id)?;
        Authority {
            actor: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(Actor::from_principal(writer), tenant_id, |keys| {
            admin.global_any(keys)
        })?;
        Ok(policy)
    }

    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if tenant <= 0
            || self.tenant_id != tenant
            || !(1..=MAX_INTERVAL_SECS).contains(&self.max_reauth_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
    Revoked,
    UserDisabled,
}

/// Fresh server evidence for this binding. Missing policy is None. Treat
/// unverified management or compliance as false. Use trusted Unix seconds.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub state: State,
    pub policy: Option<Policy>,
    /// Latest verified interactive reauthentication since sign-in, if any.
    pub last_reauth: Option<i64>,
    pub persistent_browser: bool,
    pub managed_device: bool,
    pub compliant_device: bool,
}

pub struct CaSessionSigninFreqGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    auth_time: i64,
    last_reauth: Option<i64>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl CaSessionSigninFreqGuard {
    /// Initialize once from the original verified sign-in. Construction
    /// alone does not admit access, even on a managed device.
    pub fn new(
        binding: Binding,
        actor: Actor,
        policy: Policy,
        auth_time: i64,
        now: i64,
    ) -> Result<Self, Denial> {
        actor.require_direct_user(binding.tenant_id, binding.user_id, binding.generation)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || !(0..=now).contains(&auth_time) {
            return Err(Denial::InvalidClock);
        }
        policy.validate(binding.tenant_id)?;
        Ok(Self {
            binding,
            ceiling: policy,
            held_floor: policy,
            auth_time,
            last_reauth: None,
            last_now: now,
            terminal: None,
        })
    }

    /// Deliver matching lifecycle events even without a clock, principal
    /// or policy. Only the first terminal reason survives for this binding.
    pub fn observe(&mut self, binding: &Binding, state: State) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Revoked => Denial::Revoked,
            State::UserDisabled => Denial::UserDisabled,
            State::Unknown | State::Quarantined => return Err(Denial::Blocked),
            State::Active => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Polling and token refresh never restart the exclusive window.
    pub fn evaluate(&mut self, actor: Actor, live: Live<'_>, now: i64) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        let binding = &self.binding;
        actor.require_direct_user(binding.tenant_id, binding.user_id, binding.generation)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(binding.tenant_id)?;
        if policy.max_reauth_secs > self.ceiling.max_reauth_secs
            || (policy.allow_persistent_browser && !self.ceiling.allow_persistent_browser)
        {
            return Err(Denial::InvalidPolicy);
        }
        let anchor = live.last_reauth.unwrap_or(self.auth_time);
        if live.last_reauth < self.last_reauth || !(self.auth_time..=now).contains(&anchor) {
            return Err(Denial::InvalidClock);
        }
        let interval = self.held_floor.max_reauth_secs.min(policy.max_reauth_secs);
        let deadline = anchor.checked_add(interval).ok_or(Denial::InvalidClock)?;

        // Retain valid tightening even on denial. A later relaxation must
        // never revive an expired window or remove a persistence ban.
        self.held_floor.max_reauth_secs = interval;
        self.held_floor.allow_persistent_browser &= policy.allow_persistent_browser;
        self.last_now = now;
        self.last_reauth = live.last_reauth;
        if live.persistent_browser
            && !(self.held_floor.allow_persistent_browser
                && live.managed_device
                && live.compliant_device)
        {
            return Err(Denial::PersistentBrowserBlocked);
        }
        if now >= deadline {
            return Err(Denial::ReauthRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_reauth_secs: 10,
        allow_persistent_browser: true,
    };

    fn interval(max_reauth_secs: i64) -> Policy {
        Policy {
            max_reauth_secs,
            ..POLICY
        }
    }

    fn actor() -> Actor {
        Actor {
            domain: Some(7),
            user_id: ActorId::new(2).unwrap(),
            generation: Generation(4),
            direct: true,
        }
    }

    fn binding() -> Binding {
        Binding::new(7, actor().user_id, [3; 16], Generation(4)).unwrap()
    }

    fn guard() -> CaSessionSigninFreqGuard {
        CaSessionSigninFreqGuard::new(binding(), actor(), POLICY, 100, 100).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            state: State::Active,
            policy: Some(POLICY),
            last_reauth: None,
            persistent_browser: false,
            managed_device: false,
            compliant_device: false,
        }
    }

    #[test]
    fn binding_rejects_missing_components_and_isolates_terminal_evidence() {
        let id = actor().user_id;
        for bad in [
            Binding::new(0, id, [3; 16], Generation(4)),
            Binding::new(-1, id, [3; 16], Generation(4)),
            Binding::new(7, id, [0; 16], Generation(4)),
            Binding::new(7, id, [3; 16], Generation(0)),
        ] {
            assert!(matches!(bad, Err(BindingMismatch)));
        }
        let b = binding();
        for other in [
            Binding::new(8, id, [3; 16], Generation(4)),
            Binding::new(7, ActorId::new(3).unwrap(), [3; 16], Generation(4)),
            Binding::new(7, id, [4; 16], Generation(4)),
            Binding::new(7, id, [3; 16], Generation(5)),
        ] {
            let other = other.unwrap();
            let mut g = guard();
            assert_eq!(g.observe(&other, State::UserDisabled), Err(BindingMismatch));
            assert_eq!(g.evaluate(actor(), live(&b), 100), Ok(()));
            assert_eq!(g.observe(&b, State::Revoked), Err(Revoked));
            assert_eq!(g.evaluate(actor(), live(&other), -1), Err(BindingMismatch));
            assert_eq!(g.observe(&b, State::Active), Err(Revoked));
        }
    }

    #[test]
    fn stops_preempt_actor_clock_policy_and_transient_state() {
        let b = binding();
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::UserDisabled, UserDisabled),
        ] {
            for now in [-1, 99, 100, i64::MAX] {
                let mut g = guard();
                let event = Live {
                    state,
                    policy: None,
                    last_reauth: Some(i64::MAX),
                    ..live(&b)
                };
                let invalid = Actor {
                    direct: false,
                    ..actor()
                };
                assert_eq!(g.evaluate(invalid, event, now), Err(reason));
                assert_eq!(g.observe(&b, State::Quarantined), Err(reason));
                assert_eq!(g.evaluate(actor(), live(&b), -1), Err(reason));
                assert_eq!(g.evaluate(actor(), live(&b), 100), Err(reason));
            }
        }
    }

    #[test]
    fn only_verified_reauth_restarts_the_exclusive_window() {
        let b = binding();
        let mut g = CaSessionSigninFreqGuard::new(binding(), actor(), POLICY, 0, 3).unwrap();
        for now in [3, 5, 9, 9] {
            assert_eq!(g.evaluate(actor(), live(&b), now), Ok(()));
        }
        assert_eq!(g.evaluate(actor(), live(&b), 10), Err(ReauthRequired));
        assert_eq!(g.evaluate(actor(), live(&b), 9), Err(InvalidClock));
        let fresh = Live {
            last_reauth: Some(10),
            ..live(&b)
        };
        assert_eq!(g.evaluate(actor(), fresh, 10), Ok(()));
        for last_reauth in [None, Some(9), Some(20)] {
            let stale = Live {
                last_reauth,
                ..fresh
            };
            assert_eq!(g.evaluate(actor(), stale, 19), Err(InvalidClock));
        }
        assert_eq!(g.evaluate(actor(), fresh, 18), Ok(()));
        assert_eq!(g.evaluate(actor(), fresh, 20), Err(ReauthRequired));
    }

    #[test]
    fn tighter_window_survives_denial_relaxation_and_reauth() {
        let b = binding();
        let mut g = guard();
        let strict = Live {
            policy: Some(interval(4)),
            ..live(&b)
        };
        assert_eq!(g.evaluate(actor(), strict, 104), Err(ReauthRequired));
        assert_eq!(g.evaluate(actor(), live(&b), 105), Err(ReauthRequired));
        let fresh = Live {
            last_reauth: Some(105),
            ..live(&b)
        };
        assert_eq!(g.evaluate(actor(), fresh, 108), Ok(()));
        assert_eq!(g.evaluate(actor(), fresh, 109), Err(ReauthRequired));
    }

    #[test]
    fn persistent_cookie_requires_both_device_signals_on_every_use() {
        let b = binding();
        let mut g = guard();
        let persistent = Live {
            persistent_browser: true,
            managed_device: true,
            compliant_device: true,
            ..live(&b)
        };
        assert_eq!(g.evaluate(actor(), persistent, 100), Ok(()));
        for (managed_device, compliant_device) in [(true, false), (false, true), (false, false)] {
            let denied = Live {
                managed_device,
                compliant_device,
                ..persistent
            };
            assert_eq!(
                g.evaluate(actor(), denied, 101),
                Err(PersistentBrowserBlocked)
            );
            assert_eq!(g.evaluate(actor(), live(&b), 101), Ok(()));
        }
        assert_eq!(g.evaluate(actor(), persistent, 102), Ok(()));
        let ban = Live {
            policy: Some(Policy {
                allow_persistent_browser: false,
                ..interval(5)
            }),
            ..persistent
        };
        assert_eq!(g.evaluate(actor(), ban, 103), Err(PersistentBrowserBlocked));
        assert_eq!(
            g.evaluate(actor(), persistent, 104),
            Err(PersistentBrowserBlocked)
        );
        assert_eq!(g.evaluate(actor(), live(&b), 104), Ok(()));
        assert_eq!(g.evaluate(actor(), live(&b), 105), Err(ReauthRequired));
    }

    #[test]
    fn original_persistence_ban_cannot_be_traded_for_a_shorter_interval() {
        let policy = Policy {
            allow_persistent_browser: false,
            ..POLICY
        };
        let mut g = CaSessionSigninFreqGuard::new(binding(), actor(), policy, 100, 100).unwrap();
        let b = binding();
        let session = Live {
            managed_device: true,
            compliant_device: true,
            policy: Some(policy),
            ..live(&b)
        };
        let beyond = Live {
            policy: Some(interval(1)),
            ..session
        };
        assert_eq!(g.evaluate(actor(), beyond, 109), Err(InvalidPolicy));
        assert_eq!(g.evaluate(actor(), session, 108), Ok(()));
        let persistent = Live {
            persistent_browser: true,
            ..session
        };
        assert_eq!(
            g.evaluate(actor(), persistent, 108),
            Err(PersistentBrowserBlocked)
        );
    }

    #[test]
    fn reject_invalid_initial_ceiling_and_timestamps() {
        let new =
            |policy, at, now| CaSessionSigninFreqGuard::new(binding(), actor(), policy, at, now);
        for seconds in [-1, 0, MAX_INTERVAL_SECS + 1, i64::MAX] {
            assert!(matches!(new(interval(seconds), 0, 0), Err(InvalidPolicy)));
        }
        for seconds in [1, MAX_INTERVAL_SECS] {
            assert!(new(interval(seconds), 0, 0).is_ok());
        }
        for (at, now) in [
            (-1, 0),
            (0, -1),
            (1, 0),
            (0, i64::MAX),
            (i64::MAX, i64::MAX),
        ] {
            assert!(matches!(new(POLICY, at, now), Err(InvalidClock)));
        }
    }

    #[test]
    fn bad_live_policy_cannot_advance_time_reauth_or_tighten_the_floor() {
        let b = binding();
        let mut g = guard();
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..interval(1)
            }),
            Some(interval(-1)),
            Some(interval(0)),
            Some(interval(11)),
            Some(interval(i64::MAX)),
        ] {
            let bad = Live {
                policy: policy.map(|p| Policy {
                    allow_persistent_browser: false,
                    ..p
                }),
                last_reauth: Some(109),
                ..live(&b)
            };
            assert_eq!(g.evaluate(actor(), bad, 109), Err(InvalidPolicy));
            assert_eq!(
                (g.last_now, g.last_reauth, g.held_floor.max_reauth_secs),
                (100, None, 10)
            );
            assert!(g.held_floor.allow_persistent_browser);
        }
        assert_eq!(g.evaluate(actor(), live(&b), 108), Ok(()));
    }

    #[test]
    fn invalid_clocks_and_transient_blocks_cannot_poison_state() {
        let mut g = guard();
        let b = binding();
        let strict = Live {
            policy: Some(interval(1)),
            ..live(&b)
        };
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.evaluate(actor(), strict, now), Err(InvalidClock));
        }
        for at in [-1, 99, 110, i64::MAX] {
            let bad = Live {
                last_reauth: Some(at),
                ..strict
            };
            assert_eq!(g.evaluate(actor(), bad, 109), Err(InvalidClock));
        }
        for state in [State::Unknown, State::Quarantined] {
            assert_eq!(
                g.evaluate(actor(), Live { state, ..strict }, 109),
                Err(Blocked)
            );
        }
        assert_eq!(g.evaluate(actor(), live(&b), 108), Ok(()));
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        Authority {
            actor: actor().user_id,
            generation: actor().generation,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn sealed_user_and_policy_writer_must_each_match_their_own_authority() {
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["access.policy_write".into()]);
        let b = binding();
        let mut g = guard();
        let invalid_actors = || {
            [
                Actor {
                    domain: None,
                    ..actor()
                },
                Actor {
                    domain: Some(8),
                    ..actor()
                },
                Actor {
                    user_id: ActorId::new(3).unwrap(),
                    ..actor()
                },
                Actor {
                    generation: Generation(0),
                    ..actor()
                },
                Actor {
                    generation: Generation(5),
                    ..actor()
                },
                Actor {
                    direct: false,
                    ..actor()
                },
            ]
        };
        for bad in invalid_actors() {
            let strict = Live {
                policy: Some(interval(1)),
                ..live(&b)
            };
            assert_eq!(g.evaluate(bad, strict, 109), Err(Forbidden));
        }
        assert_eq!(g.evaluate(actor(), live(&b), 108), Ok(()));
        for bad in invalid_actors() {
            assert_eq!(
                authority(&classes, &perms).authorize(bad, 7, |_| true),
                Err(Forbidden)
            );
        }
        for bad in invalid_actors() {
            assert!(matches!(
                CaSessionSigninFreqGuard::new(binding(), bad, POLICY, 0, 0),
                Err(Forbidden)
            ));
        }
    }

    #[test]
    fn exact_security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);

        let classes = BTreeSet::from(["security".into()]);
        let permissions = security.into_iter().map(str::to_owned).collect();
        assert_eq!(
            authority(&classes, &permissions).authorize(actor(), 7, |_| false),
            Ok(())
        );
    }

    #[test]
    fn policy_requires_enforcement_one_security_class_and_exact_write_permission() {
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["access.policy_write".into()]);
        for wrong in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["Security".into()])),
            Some(BTreeSet::from(["system".into()])),
            Some(BTreeSet::from(["security".into(), "audit".into()])),
        ] {
            let auth = Authority {
                classes: wrong.as_ref(),
                ..authority(&classes, &perms)
            };
            assert_eq!(auth.authorize(actor(), 7, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "access.policy_write.extra",
            "users.create",
            "audit.read",
            "*",
            "",
        ] {
            let mut mixed = perms.clone();
            mixed.insert(extra.into());
            assert_eq!(
                authority(&classes, &mixed).authorize(actor(), 7, |_| true),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["access.policy_read".into()]);
        assert_eq!(
            authority(&classes, &read).authorize(actor(), 7, |_| true),
            Err(Forbidden)
        );
    }

    #[test]
    fn unrelated_global_permission_cannot_lift_a_confined_write() {
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["access.policy_write".into(), "access.policy_read".into()]);
        for (admin_scope, roles, unconfined) in [
            (Some(8), 1, true),
            (Some(7), 1, false),
            (Some(7), 0, true),
            (None, 257, true),
        ] {
            let auth = Authority {
                admin_scope,
                roles,
                unconfined,
                ..authority(&classes, &perms)
            };
            assert_eq!(auth.authorize(actor(), 7, |_| true), Err(Forbidden));
        }
        for (admin_scope, roles) in [(Some(7), 2), (None, 1), (None, 2)] {
            let auth = || Authority {
                admin_scope,
                roles,
                ..authority(&classes, &perms)
            };
            assert_eq!(
                auth().authorize(actor(), 7, |keys| keys.contains(&"access.policy_read")),
                Err(Forbidden)
            );
            assert_eq!(
                auth().authorize(actor(), 7, |keys| keys == ["access.policy_write"]),
                Ok(())
            );
        }
    }
}
