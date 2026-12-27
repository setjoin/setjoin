//! Serialize administrative lifetime approvals and authoritative events through
//! one guard per tenant policy generation. Restore the held limits, clock,
//! terminal evidence and unexpired refresh receipts before serving after a
//! restart. A new generation requires independent approval.
//!
//! The host verifies sign-ins, token signatures, ownership and session status,
//! and commits rotations, policy writes and audit. Supply trusted Unix seconds
//! and fresh sealed principals. Never log inputs or expose internal reasons.
#![forbid(unsafe_code)]

pub use crate::signin_freq_window_guard::MAX_INTERVAL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_REFRESH_RECEIPTS: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub generation: Generation,
}

/// Positive seconds. The same ordering applies to approved ceilings, live
/// snapshots and requested lifetimes. Equality at any boundary is allowed.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub access_ttl: i64,
    pub id_ttl: i64,
    pub refresh_ttl: i64,
    pub sign_in_freq_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.access_ttl <= 0
            || self.access_ttl > self.id_ttl
            || self.id_ttl > self.refresh_ttl
            || self.refresh_ttl > self.sign_in_freq_secs
            || self.sign_in_freq_secs > MAX_INTERVAL_SECS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn stricter(self, other: Self) -> Self {
        Self {
            access_ttl: self.access_ttl.min(other.access_ttl),
            id_ttl: self.id_ttl.min(other.id_ttl),
            refresh_ttl: self.refresh_ttl.min(other.refresh_ttl),
            sign_in_freq_secs: self.sign_in_freq_secs.min(other.sign_in_freq_secs),
            ..self
        }
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
    Locked,
    Immutable,
    LegalHold,
}

/// Resolve the binding independently of the request. Deliver terminal
/// evidence even when the policy or administrative principal is unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Action {
    /// Tighten the generation's limits for all subsequent approvals.
    Tighten,
    /// A verified interactive sign-in at the current instant.
    SignIn,
    /// Rotate a verified single-use refresh credential. Supply the original
    /// interactive sign-in time and the current exclusive reauthentication
    /// deadline from session authority. Derive SHA-256 from the entire token.
    Refresh {
        signed_in_at: i64,
        reauth_at: i64,
        issued_at: i64,
        expires_at: i64,
        sha256: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    AboveCeiling,
    ReauthRequired,
    InvalidRefresh,
    Replay,
    Capacity,
}

// Mirror the security column of admin-identity's private roles::PERM_CLASSES,
// including shared permissions. A test checks the complete column for drift.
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
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::POLICY_WRITE;
        // An unrestricted assignment cannot lift a second role's OU grant.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Receipt {
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct CaTokenLifetimeCapGuard {
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    spent: Vec<Receipt>,
}

fn deadline(start: i64, seconds: i64) -> Result<i64, Denial> {
    start
        .checked_add(seconds)
        .filter(|end| *end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidClock)
}

impl CaTokenLifetimeCapGuard {
    /// Pin a previously approved ceiling independently of live reads.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.policy_id <= 0
            || binding.generation == Generation(0)
            || binding != ceiling.binding
        {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate()?;
        Ok(Self {
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            spent: Vec::new(),
        })
    }

    /// Clockless lifecycle delivery only. Success grants no access. Transient
    /// state is checked only after authorization in evaluate.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        use Denial::*;
        let reason = if matches!(live.state, State::LegalHold) || self.terminal == Some(LegalHold) {
            LegalHold
        } else if matches!(live.state, State::Immutable) || self.terminal == Some(Immutable) {
            Immutable
        } else if matches!(live.state, State::Locked) || self.terminal == Some(Locked) {
            Locked
        } else if live.compromised || self.terminal == Some(Compromised) {
            Compromised
        } else if live.revoked || self.terminal == Some(Revoked) {
            Revoked
        } else if live.disabled || self.terminal == Some(Disabled) {
            Disabled
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Only success approves the exact request. Shorter lifetimes for a
    /// single issuance do not change the policy for other sessions.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Policy,
        action: Action,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, action, now, |tenant| {
            Authority::from_principals(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: Live,
        request: Policy,
        action: Action,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.ceiling.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }

        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate()?;
        if policy.binding != self.ceiling.binding || policy.stricter(self.ceiling) != policy {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let floor = self.held_floor.stricter(policy);
        // The longest interval bounds every shorter token deadline as well.
        deadline(now, floor.sign_in_freq_secs)?;

        // A valid live tightening survives a denied request. Commit the
        // rollback fence before reclaiming any expired refresh receipts.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|old| old.expires_at > now);

        request.validate()?;
        if request.stricter(floor) != request {
            return Err(Denial::AboveCeiling);
        }
        match action {
            Action::Tighten => self.held_floor = request,
            Action::SignIn => {}
            Action::Refresh {
                signed_in_at,
                reauth_at,
                issued_at,
                expires_at,
                sha256,
            } => {
                if !(0..=now).contains(&issued_at)
                    || !(0..=issued_at).contains(&signed_in_at)
                    || expires_at <= now
                    || expires_at > reauth_at
                    || reauth_at > deadline(signed_in_at, self.ceiling.sign_in_freq_secs)?
                    || expires_at > deadline(issued_at, self.ceiling.refresh_ttl)?
                {
                    return Err(Denial::InvalidRefresh);
                }
                // A session can have a shorter window than the policy.
                // Persist the approved deadline with its successor.
                let reauth = deadline(signed_in_at, request.sign_in_freq_secs)?;
                if reauth > reauth_at
                    || now >= reauth
                    || now >= deadline(issued_at, floor.refresh_ttl)?
                    || deadline(now, request.refresh_ttl)? > reauth
                {
                    return Err(Denial::ReauthRequired);
                }
                self.consume(sha256, expires_at)?;
            }
        }
        Ok(())
    }

    fn consume(&mut self, sha256: [u8; 32], expires_at: i64) -> Result<(), Denial> {
        let digest = CtOutput::<Sha256>::new(sha256.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidRefresh);
        }
        // Scan every live receipt. Replay fences only this credential.
        let mut replay = false;
        for old in &self.spent {
            replay |= old.digest == digest;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_REFRESH_RECEIPTS {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Receipt { digest, expires_at });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 9,
        generation: Generation(4),
    };
    const CAP: Policy = limits(10, 20, 30, 60);
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        compromised: false,
        revoked: false,
        disabled: false,
        policy: Some(CAP),
    };

    const fn limits(
        access_ttl: i64,
        id_ttl: i64,
        refresh_ttl: i64,
        sign_in_freq_secs: i64,
    ) -> Policy {
        Policy {
            binding: BINDING,
            access_ttl,
            id_ttl,
            refresh_ttl,
            sign_in_freq_secs,
        }
    }

    fn guard() -> CaTokenLifetimeCapGuard {
        CaTokenLifetimeCapGuard::new(BINDING, CAP).unwrap()
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let identity = (ActorId::new(3).unwrap(), Generation(8));
        Authority {
            user: identity,
            domain: Some(7),
            direct: true,
            admin: identity,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn invalid_binding_or_foreign_ceiling_cannot_initialize() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                policy_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                CaTokenLifetimeCapGuard::new(binding, Policy { binding, ..CAP }),
                Err(BindingMismatch)
            ));
        }
        assert!(matches!(
            CaTokenLifetimeCapGuard::new(
                Binding {
                    policy_id: 10,
                    ..BINDING
                },
                CAP
            ),
            Err(BindingMismatch)
        ));
    }

    #[test]
    fn both_bindings_precede_terminal_delivery_and_disclosure() {
        let mut g = guard();
        let compromised = Live {
            compromised: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let foreign = Policy { binding, ..CAP };
            for live in [
                compromised,
                Live {
                    state: State::Quarantined,
                    ..LIVE
                },
            ] {
                assert_eq!(
                    g.check(live, foreign, Action::SignIn, -1, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                let other = Live { binding, ..live };
                assert_eq!(
                    g.check(other, CAP, Action::SignIn, -1, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                assert_eq!(g.observe(other), Err(BindingMismatch));
            }
            assert_eq!(g.observe(LIVE), Ok(()));
            let mut revoked = guard();
            assert_eq!(
                revoked.observe(Live {
                    revoked: true,
                    ..LIVE
                }),
                Err(Revoked)
            );
            assert_eq!(
                revoked.check(compromised, foreign, Action::SignIn, 0, authorized),
                Err(BindingMismatch)
            );
            assert_eq!(
                revoked.observe(Live {
                    binding,
                    ..compromised
                }),
                Err(BindingMismatch)
            );
            assert_eq!(revoked.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn clockless_stops_upgrade_in_priority_order_and_never_downgrade() {
        let mut g = guard();
        let disabled = Live {
            disabled: true,
            policy: None,
            ..LIVE
        };
        let revoked = Live {
            revoked: true,
            ..disabled
        };
        let compromised = Live {
            compromised: true,
            ..revoked
        };
        let events = [
            (disabled, Disabled),
            (revoked, Revoked),
            (compromised, Compromised),
            (
                Live {
                    state: State::Locked,
                    ..compromised
                },
                Locked,
            ),
            (
                Live {
                    state: State::Immutable,
                    ..compromised
                },
                Immutable,
            ),
            (
                Live {
                    state: State::LegalHold,
                    ..compromised
                },
                LegalHold,
            ),
        ];
        for (event, reason) in events {
            assert_eq!(g.observe(event), Err(reason));
            assert_eq!(g.observe(disabled), Err(reason));
            assert_eq!(
                g.check(LIVE, CAP, Action::SignIn, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            let mut fresh = guard();
            assert_eq!(
                fresh.check(event, CAP, Action::SignIn, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(fresh.observe(LIVE), Err(reason));
        }
        for (event, _) in events {
            assert_eq!(g.observe(event), Err(LegalHold));
        }
    }

    #[test]
    fn authorization_precedes_transient_state_policy_request_and_clock() {
        let mut g = guard();
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["access.policy_write".into()]);
        let spliced = Authority {
            roles: 2,
            ..authority(&classes, &perms)
        };
        for state in [State::Quarantined, State::Unknown, State::Active] {
            for policy in [None, Some(limits(1, 1, 1, 1))] {
                let live = Live {
                    state,
                    policy,
                    ..LIVE
                };
                assert_eq!(g.observe(live), Ok(()));
                for now in [-1, 100, i64::MAX] {
                    assert_eq!(
                        g.check(live, limits(0, 0, 0, 0), Action::Tighten, now, |tenant| {
                            spliced.authorize(tenant)
                        }),
                        Err(Forbidden)
                    );
                }
            }
        }
        for (state, reason) in [
            (State::Quarantined, Quarantined),
            (State::Unknown, Forbidden),
        ] {
            let live = Live {
                state,
                policy: None,
                ..LIVE
            };
            assert_eq!(
                g.check(live, CAP, Action::SignIn, -1, authorized),
                Err(reason)
            );
        }
        assert_eq!(g.check(LIVE, CAP, Action::SignIn, 0, authorized), Ok(()));
    }

    #[test]
    fn sealed_identity_single_tenant_role_and_enforced_security_are_required() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let valid = || authority(&classes, &permissions);
        assert_eq!(valid().authorize(7), Ok(()));
        let id = valid().user.0;
        let zero = (id, Generation(0));
        for bad in [
            Authority {
                direct: false,
                ..valid()
            },
            Authority {
                domain: None,
                ..valid()
            },
            Authority {
                domain: Some(8),
                ..valid()
            },
            Authority {
                user: zero,
                admin: zero,
                ..valid()
            },
            Authority {
                admin: (id, Generation(9)),
                ..valid()
            },
            Authority {
                admin: (ActorId::new(4).unwrap(), Generation(8)),
                ..valid()
            },
            Authority {
                admin_scope: None,
                ..valid()
            },
            Authority {
                admin_scope: Some(8),
                ..valid()
            },
            Authority {
                roles: 0,
                ..valid()
            },
            Authority {
                roles: 2,
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                classes: None,
                ..valid()
            },
        ] {
            assert_eq!(bad.authorize(7), Err(Forbidden));
        }
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(authority(&wrong, &permissions).authorize(7), Err(Forbidden));
        }
    }

    #[test]
    fn exact_security_catalog_accepts_full_set_and_rejects_unrelated_grants() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|c| c == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);

        let classes = BTreeSet::from(["security".into()]);
        let mut all: BTreeSet<_> = security.into_iter().map(str::to_owned).collect();
        assert_eq!(authority(&classes, &all).authorize(7), Ok(()));
        all.insert("users.impersonate".into());
        assert_eq!(authority(&classes, &all).authorize(7), Err(Forbidden));
        let read = BTreeSet::from(["access.policy_read".into()]);
        assert_eq!(authority(&classes, &read).authorize(7), Err(Forbidden));
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "access.policy_write.extra",
            "*",
            "",
        ] {
            let mixed = BTreeSet::from(["access.policy_write".into(), extra.into()]);
            assert_eq!(authority(&classes, &mixed).authorize(7), Err(Forbidden));
        }
    }

    #[test]
    fn positive_ordered_seconds_are_required_at_every_boundary() {
        for seconds in [1, MAX_INTERVAL_SECS] {
            let policy = limits(seconds, seconds, seconds, seconds);
            let mut g = CaTokenLifetimeCapGuard::new(BINDING, policy).unwrap();
            let live = Live {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(g.check(live, policy, Action::SignIn, 0, authorized), Ok(()));
        }
        for bad in [i64::MIN, -1, 0, MAX_INTERVAL_SECS + 1, i64::MAX] {
            for policy in [
                limits(bad, 20, 30, 60),
                limits(10, bad, 30, 60),
                limits(10, 20, bad, 60),
                limits(10, 20, 30, bad),
                limits(bad, bad, bad, bad),
            ] {
                assert!(matches!(
                    CaTokenLifetimeCapGuard::new(BINDING, policy),
                    Err(InvalidPolicy)
                ));
                let mut g = guard();
                assert_eq!(
                    g.check(LIVE, policy, Action::Tighten, 0, authorized),
                    Err(InvalidPolicy)
                );
                assert!(g.held_floor == CAP);
            }
        }
        for policy in [limits(2, 1, 3, 4), limits(1, 3, 2, 4), limits(1, 2, 4, 3)] {
            assert_eq!(policy.validate(), Err(InvalidPolicy));
        }
    }

    #[test]
    fn invalid_live_input_and_clock_cannot_tighten_or_advance_time() {
        let mut g = guard();
        let tight = limits(1, 2, 3, 4);
        let other = Binding {
            policy_id: 8,
            ..BINDING
        };
        assert_eq!(g.check(LIVE, CAP, Action::SignIn, 10, authorized), Ok(()));
        for policy in [
            None,
            Some(Policy {
                binding: other,
                ..tight
            }),
            Some(limits(0, 1, 2, 3)),
            Some(limits(1, 3, 2, 4)),
            Some(limits(11, 11, 11, 11)),
            Some(limits(1, 21, 21, 21)),
            Some(limits(1, 2, 31, 31)),
            Some(limits(1, 2, 3, 61)),
            Some(limits(1, 2, 3, i64::MAX)),
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                g.check(live, tight, Action::Tighten, 99, authorized),
                Err(InvalidPolicy)
            );
        }
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, 9, MAX_UNIX_SECONDS - 3, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                g.check(live, tight, Action::Tighten, now, authorized),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 10);
        assert!(g.held_floor == CAP);
        assert_eq!(g.check(LIVE, CAP, Action::SignIn, 11, authorized), Ok(()));
        assert_eq!(
            g.check(LIVE, CAP, Action::SignIn, MAX_UNIX_SECONDS - 60, authorized),
            Ok(())
        );
        assert_eq!(deadline(i64::MAX, 1), Err(InvalidClock));
    }

    #[test]
    fn retain_each_stricter_limit_even_on_denial_without_promoting_one_off_ttls() {
        let mut g = guard();
        let short = limits(1, 1, 1, 1);
        assert_eq!(g.check(LIVE, short, Action::SignIn, 0, authorized), Ok(()));
        assert!(g.held_floor == CAP);
        let first = Live {
            policy: Some(limits(4, 20, 24, 60)),
            ..LIVE
        };
        let second = Live {
            policy: Some(limits(10, 12, 30, 40)),
            ..LIVE
        };
        assert_eq!(
            g.check(first, CAP, Action::SignIn, 1, authorized),
            Err(AboveCeiling)
        );
        assert_eq!(
            g.check(second, CAP, Action::Tighten, 2, authorized),
            Err(AboveCeiling)
        );
        let held = limits(4, 12, 24, 40);
        assert!(g.held_floor == held);
        assert_eq!(
            g.check(LIVE, held, Action::SignIn, 1, authorized),
            Err(InvalidClock)
        );
        for proposal in [
            limits(5, 10, 20, 30),
            limits(3, 13, 20, 30),
            limits(3, 10, 25, 30),
            limits(3, 10, 20, 41),
        ] {
            assert_eq!(
                g.check(LIVE, proposal, Action::Tighten, 2, authorized),
                Err(AboveCeiling)
            );
            assert!(g.held_floor == held);
        }
        assert_eq!(g.check(LIVE, held, Action::SignIn, 2, authorized), Ok(()));
        assert_eq!(g.check(LIVE, short, Action::Tighten, 2, authorized), Ok(()));
        assert_eq!(
            g.check(LIVE, held, Action::SignIn, 2, authorized),
            Err(AboveCeiling)
        );
        assert!(g.held_floor == short);
    }

    fn refresh(signed_in_at: i64, issued_at: i64, expires_at: i64, key: u8) -> Action {
        Action::Refresh {
            signed_in_at,
            reauth_at: signed_in_at + CAP.sign_in_freq_secs,
            issued_at,
            expires_at,
            sha256: [key; 32],
        }
    }

    #[test]
    fn rotation_preserves_the_exclusive_interactive_deadline() {
        let mut g = guard();
        let renewal = refresh(0, 29, 59, 1);
        assert_eq!(
            g.check(LIVE, CAP, renewal, 31, authorized),
            Err(ReauthRequired)
        );
        // A shorter refresh may end exactly at the sign-in boundary.
        let shorter = limits(10, 20, 29, 60);
        assert_eq!(g.check(LIVE, shorter, renewal, 31, authorized), Ok(()));
        let one = limits(1, 1, 1, 60);
        assert_eq!(
            g.check(
                LIVE,
                limits(1, 1, 1, 59),
                refresh(0, 30, 60, 2),
                59,
                authorized
            ),
            Err(ReauthRequired)
        );
        let tight = Live {
            policy: Some(limits(1, 2, 3, 60)),
            ..LIVE
        };
        assert_eq!(
            g.check(tight, one, refresh(60, 60, 90, 3), 63, authorized),
            Err(ReauthRequired)
        );
        assert_eq!(
            g.check(LIVE, one, refresh(60, 60, 90, 3), 63, authorized),
            Err(ReauthRequired)
        );
    }

    #[test]
    fn renewal_cannot_trade_short_token_ttls_for_a_longer_session() {
        let mut g = guard();
        let action = Action::Refresh {
            signed_in_at: 10,
            reauth_at: 40,
            issued_at: 10,
            expires_at: 35,
            sha256: [1; 32],
        };
        assert_eq!(
            g.check(LIVE, limits(1, 2, 3, 31), action, 20, authorized),
            Err(ReauthRequired)
        );
        assert_eq!(
            g.check(LIVE, limits(1, 2, 3, 30), action, 20, authorized),
            Ok(())
        );
    }

    #[test]
    fn reject_unusable_refresh_evidence_without_spending_a_key() {
        let mut g = guard();
        for action in [
            refresh(-1, 0, 30, 1),
            refresh(1, 0, 30, 1),
            refresh(0, 11, 30, 1),
            refresh(0, 0, 10, 1),
            refresh(0, 0, 31, 1),
            refresh(0, 31, 61, 1),
            refresh(0, 0, i64::MAX, 1),
            refresh(0, 0, 30, 0),
        ] {
            assert_eq!(
                g.check(LIVE, CAP, action, 10, authorized),
                Err(InvalidRefresh)
            );
        }
        assert!(g.spent.is_empty());
        assert_eq!(
            g.check(LIVE, CAP, refresh(0, 0, 30, 1), 10, authorized),
            Ok(())
        );
    }

    #[test]
    fn replay_is_local_and_only_a_valid_clock_and_policy_reclaim_receipts() {
        let mut g = guard();
        let first = refresh(0, 0, 20, 1);
        let second = refresh(0, 0, 30, 2);
        assert_eq!(g.check(LIVE, CAP, first, 1, authorized), Ok(()));
        assert_eq!(g.check(LIVE, CAP, first, 2, authorized), Err(Replay));
        assert_eq!(g.check(LIVE, CAP, second, 2, authorized), Ok(()));
        let missing = Live {
            policy: None,
            ..LIVE
        };
        assert_eq!(
            g.check(missing, CAP, first, 30, authorized),
            Err(InvalidPolicy)
        );
        assert_eq!(
            g.check(LIVE, CAP, first, i64::MAX, authorized),
            Err(InvalidClock)
        );
        assert_eq!(g.spent.len(), 2);
        assert_eq!(g.check(LIVE, CAP, first, 19, authorized), Err(Replay));
        assert_eq!(
            g.check(LIVE, CAP, first, 20, authorized),
            Err(InvalidRefresh)
        );
        assert_eq!(g.spent.len(), 1);
        assert_eq!(g.check(LIVE, CAP, second, 20, authorized), Err(Replay));
        assert_eq!(g.check(LIVE, CAP, first, 19, authorized), Err(InvalidClock));
        assert_eq!(g.check(LIVE, CAP, Action::SignIn, 30, authorized), Ok(()));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn capacity_never_evicts_unexpired_receipts() {
        let mut g = guard();
        g.spent.resize_with(MAX_REFRESH_RECEIPTS, || Receipt {
            digest: CtOutput::new([1; 32].into()),
            expires_at: 10,
        });
        let next = refresh(0, 0, 30, 2);
        assert_eq!(g.check(LIVE, CAP, next, 9, authorized), Err(Capacity));
        assert_eq!(
            g.check(LIVE, CAP, refresh(0, 0, 10, 1), 9, authorized),
            Err(Replay)
        );
        assert_eq!(g.check(LIVE, CAP, next, 10, authorized), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }
}
