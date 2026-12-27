//! RFC 7633 admission for one locally resolved listener generation and leaf.
//! Serialize observations, admission and use of the exact staple. Keep the
//! guard across refreshes and policy reloads. Retire the generation on a leaf
//! change or state loss and restore durable terminal evidence before serving.
//!
//! The host verifies the chain and supplies the listener operator's live
//! principals independently of the TLS peer. Abort on every denial. Never
//! retry by dropping a rejected staple or by treating a fetch error as absence.
#![forbid(unsafe_code)]

pub use crate::ocsp_must_staple_guard::{Status, MAX_WINDOW_SECS};
use crate::tls_session_ticket_key_guard::Checks;
pub use crate::tls_session_ticket_rot_guard::{Binding, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECS: i64 = 253_402_300_799; // End of GeneralizedTime year 9999.
const WRITE: &str = "security.write";

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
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

/// Trusted adapter for the listener host. Use [`crate::tls_ocsp_must_staple_host!`].
pub trait Host: Checks {
    type User;
    type Admin;

    fn access<'a>(&self, user: &'a Self::User, admin: &'a Self::Admin) -> Access<'a>;
}

/// Expand where the sealed principals and sha2 0.10 with digest's mac feature
/// are available. Reuse the TLS host's full-width `CtOutput<Sha256>` comparisons.
#[macro_export]
macro_rules! tls_ocsp_must_staple_host {
    ($vis:vis $name:ident) => {
        $crate::tls_session_ticket_key_checks!($vis $name);

        impl $crate::tls_ocsp_must_staple_guard::Host for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Admin = ::setjoin_authz::principals::AdminPrincipal;

            fn access<'a>(
                &self,
                user: &'a Self::User,
                admin: &'a Self::Admin,
            ) -> $crate::tls_ocsp_must_staple_guard::Access<'a> {
                $crate::tls_ocsp_must_staple_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    domain: user.domain_id(),
                    direct: !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            }
        }
    };
}

#[doc(hidden)]
pub struct Access<'a> {
    pub user: (i64, u64),
    pub admin: (i64, u64),
    pub domain: Option<i64>,
    pub direct: bool,
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // A second role could supply the permission without the same OU scope.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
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

/// Ordered from lowest to highest priority. Only authenticated events qualify.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Terminal(Terminal),
}

#[derive(Clone, Copy)]
pub enum Staple {
    /// Genuine absence only.
    Missing,
    /// Includes unsigned, malformed, unverifiable and unavailable responses.
    Unverified,
    /// The verifier authenticated the signature, responder authority and
    /// exact CertID (issuer and serial) for this leaf. Preserve bad times
    /// so a signed revocation cannot be suppressed by freshness checks.
    Verified {
        status: Status,
        this_update: i64,
        next_update: Option<i64>,
    },
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    /// SHA-256 of the complete DER leaf matched by the verifier.
    pub leaf_sha256: [u8; 32],
    pub state: State,
    pub staple: Staple,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Once required, no subsequent reload may make stapling optional.
    pub mandatory: bool,
    /// Maximum signed interval in seconds, in `1..=MAX_WINDOW_SECS`.
    pub max_window_secs: i64,
    /// Reject any configuration that asks to ignore verification failures.
    pub allow_soft_fail: bool,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Staple,
    Omit,
}

/// Fixed internal codes only. Give peers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    UnsupportedTlsFeature,
    Terminal(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    Missing,
    Unverified,
    Unknown,
    InvalidWindow,
    Future,
    Expired,
    UpdateRollback,
}

pub struct Guard<H> {
    binding: Binding,
    leaf_sha256: [u8; 32],
    host: H,
    terminal: Option<Terminal>,
    held_floor: bool,
    max_window_floor: i64,
    last_now: i64,
    last_this_update: i64,
}

impl<H: Host> Guard<H> {
    /// Pin the independently configured leaf and its TLS Feature extnValue
    /// (OID 1.3.6.1.5.5.7.1.24). The host rejects duplicate extensions. Only
    /// absence or the canonical DER SEQUENCE { INTEGER 5 } is supported.
    pub fn new(
        binding: Binding,
        leaf_sha256: [u8; 32],
        tls_feature_der: Option<&[u8]>,
        host: H,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.listener_id == 0
            || binding.generation == Generation(0)
            || host.same_digest(&leaf_sha256, &[0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        let held_floor = match tls_feature_der {
            None => false,
            Some([0x30, 3, 2, 1, 5]) => true, // status_request
            Some(_) => return Err(Denial::UnsupportedTlsFeature),
        };
        Ok(Self {
            binding,
            leaf_sha256,
            host,
            terminal: None,
            held_floor,
            max_window_floor: MAX_WINDOW_SECS,
            last_now: 0,
            last_this_update: 0,
        })
    }

    /// Record terminal events even without principals, policy or a clock.
    /// Success here alone never permits use of a certificate or staple.
    pub fn observe(&mut self, request: Request) -> Result<(), Denial> {
        if request.binding != self.binding
            || !self
                .host
                .same_digest(&request.leaf_sha256, &self.leaf_sha256)
        {
            return Err(Denial::BindingMismatch);
        }
        if let State::Terminal(reason) = request.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        if matches!(
            request.staple,
            Staple::Verified {
                status: Status::Revoked,
                ..
            }
        ) {
            self.terminal = self.terminal.max(Some(Terminal::Revoked));
        }
        match self.terminal {
            Some(reason) => Err(Denial::Terminal(reason)),
            None => Ok(()),
        }
    }

    /// Check before every use with nondecreasing UTC Unix seconds. The operator
    /// needs one tenant-scoped security role with `security.write`. A signed
    /// Good must cover `thisUpdate <= now < nextUpdate`. Only genuine absence
    /// on an optional leaf can yield [`Decision::Omit`].
    pub fn check(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        request: Request,
        policy: Policy,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.observe(request)?;
        self.host
            .access(user, admin)
            .authorize(self.binding.tenant_id)?;
        if matches!(request.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if policy.allow_soft_fail || !(1..=MAX_WINDOW_SECS).contains(&policy.max_window_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }

        // Retain valid policy tightening and expiry even on a rejected staple.
        self.held_floor |= policy.mandatory;
        self.max_window_floor = self.max_window_floor.min(policy.max_window_secs);
        self.last_now = now;
        let (this, next) = match request.staple {
            Staple::Missing if !self.held_floor => return Ok(Decision::Omit),
            Staple::Missing => return Err(Denial::Missing),
            Staple::Unverified => return Err(Denial::Unverified),
            Staple::Verified {
                status: Status::Unknown,
                ..
            } => return Err(Denial::Unknown),
            Staple::Verified {
                status: Status::Revoked,
                ..
            } => return Err(Denial::Terminal(Terminal::Revoked)),
            Staple::Verified {
                status: Status::Good,
                this_update,
                next_update,
            } => (this_update, next_update.ok_or(Denial::InvalidWindow)?),
        };
        let window = next.checked_sub(this).ok_or(Denial::InvalidWindow)?;
        if this < 0 || next > MAX_UNIX_SECS || !(1..=self.max_window_floor).contains(&window) {
            return Err(Denial::InvalidWindow);
        }
        if now < this {
            return Err(Denial::Future);
        }
        if now >= next {
            return Err(Denial::Expired);
        }
        // One monotone timestamp per bound leaf. A fresh staple can be reused.
        if this < self.last_this_update {
            return Err(Denial::UpdateRollback);
        }
        self.last_this_update = this;
        Ok(Decision::Staple)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Binding = Binding {
        tenant_id: 7,
        listener_id: 123456789,
        generation: Generation(2),
    };
    const LEAF: [u8; 32] = [0xa5; 32];
    const REQUIRED: Option<&[u8]> = Some(&[0x30, 3, 2, 1, 5]);
    const OPTIONAL: Policy = Policy {
        mandatory: false,
        max_window_secs: 100,
        allow_soft_fail: false,
    };
    const STRICT: Policy = Policy {
        mandatory: true,
        ..OPTIONAL
    };
    const INVALID: Policy = Policy {
        allow_soft_fail: true,
        ..STRICT
    };
    const ABSENT: Request = Request {
        binding: LOCAL,
        leaf_sha256: LEAF,
        state: State::Active,
        staple: Staple::Missing,
    };

    fn response(status: Status, this_update: i64, next_update: Option<i64>) -> Request {
        Request {
            staple: Staple::Verified {
                status,
                this_update,
                next_update,
            },
            ..ABSENT
        }
    }

    fn good() -> Request {
        response(Status::Good, 100, Some(200))
    }

    struct TestHost;

    impl Checks for TestHost {
        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            unreachable!("the host supplies the verified leaf fingerprint")
        }
    }

    struct Admin {
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
        }
    }

    type User = (i64, u64, Option<i64>, bool);
    const USER: User = (5, 3, Some(7), true);

    impl Host for TestHost {
        type User = User;
        type Admin = Admin;

        fn access<'a>(&self, user: &'a User, admin: &'a Admin) -> Access<'a> {
            Access {
                user: (user.0, user.1),
                admin: (5, 3),
                domain: user.2,
                direct: user.3,
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
            }
        }
    }

    fn guard(feature: Option<&[u8]>) -> Guard<TestHost> {
        Guard::new(LOCAL, LEAF, feature, TestHost).unwrap()
    }

    #[test]
    fn only_canonical_status_request_or_true_absence() {
        for der in [
            &[] as &[u8],
            &[0x30, 0],
            &[0x30, 3, 2, 1],
            &[0x30, 3, 2, 1, 17],
            &[0x30, 4, 2, 2, 0, 5],
            &[0x30, 3, 2, 1, 5, 0],
            &[0x30, 6, 2, 1, 5, 2, 1, 5],
        ] {
            assert_eq!(
                Guard::new(LOCAL, LEAF, Some(der), TestHost).err(),
                Some(Denial::UnsupportedTlsFeature)
            );
        }
        let mut g = guard(REQUIRED);
        assert_eq!(
            g.check(&USER, &admin(), ABSENT, OPTIONAL, 0),
            Err(Denial::Missing)
        );
        assert_eq!(
            g.check(&USER, &admin(), good(), OPTIONAL, 100),
            Ok(Decision::Staple)
        );
        assert_eq!(
            g.check(&USER, &admin(), ABSENT, OPTIONAL, 100),
            Err(Denial::Missing)
        );
    }

    #[test]
    fn mandatory_reload_survives_both_success_and_failure() {
        for (first, expected) in [
            (ABSENT, Err(Denial::Missing)),
            (good(), Ok(Decision::Staple)),
        ] {
            let mut g = guard(None);
            assert_eq!(
                g.check(&USER, &admin(), ABSENT, OPTIONAL, 0),
                Ok(Decision::Omit)
            );
            assert_eq!(g.check(&USER, &admin(), first, STRICT, 100), expected);
            assert_eq!(
                g.check(&USER, &admin(), ABSENT, OPTIONAL, 101),
                Err(Denial::Missing)
            );
            assert_eq!(
                g.check(&USER, &admin(), good(), OPTIONAL, 101),
                Ok(Decision::Staple)
            );
        }
    }

    #[test]
    fn no_soft_fail_even_when_optional() {
        for feature in [None, REQUIRED] {
            let mut g = guard(feature);
            for (request, reason) in [
                (
                    Request {
                        staple: Staple::Unverified,
                        ..ABSENT
                    },
                    Denial::Unverified,
                ),
                (response(Status::Unknown, -1, None), Denial::Unknown),
                (response(Status::Good, 0, Some(100)), Denial::Expired),
                (response(Status::Good, 101, Some(150)), Denial::Future),
            ] {
                assert_eq!(
                    g.check(&USER, &admin(), request, OPTIONAL, 100),
                    Err(reason)
                );
            }
            assert_eq!(
                g.check(&USER, &admin(), good(), OPTIONAL, 100),
                Ok(Decision::Staple)
            );
            let revoked = response(Status::Revoked, i64::MIN, None);
            assert_eq!(
                g.check(&USER, &admin(), revoked, OPTIONAL, 100),
                Err(Denial::Terminal(Terminal::Revoked))
            );
            assert_eq!(
                g.check(&USER, &admin(), good(), OPTIONAL, 100),
                Err(Denial::Terminal(Terminal::Revoked))
            );
        }
    }

    #[test]
    fn window_is_bounded_and_half_open_and_expiry_survives_clock_rollback() {
        let mut g = guard(REQUIRED);
        for (this, next) in [
            (-1, Some(1)),
            (0, None),
            (0, Some(0)),
            (2, Some(1)),
            (0, Some(101)),
            (i64::MIN, Some(i64::MAX)),
            (i64::MAX, Some(i64::MIN)),
            (MAX_UNIX_SECS, Some(MAX_UNIX_SECS + 1)),
        ] {
            let request = response(Status::Good, this, next);
            assert_eq!(
                g.check(&USER, &admin(), request, OPTIONAL, 0),
                Err(Denial::InvalidWindow)
            );
        }
        let mut g = guard(REQUIRED);
        let limit = Policy {
            max_window_secs: MAX_WINDOW_SECS,
            ..STRICT
        };
        let full = response(Status::Good, 0, Some(MAX_WINDOW_SECS));
        assert_eq!(
            g.check(&USER, &admin(), full, limit, 0),
            Ok(Decision::Staple)
        );
        for now in [100, 100, 199] {
            assert_eq!(
                g.check(&USER, &admin(), good(), STRICT, now),
                Ok(Decision::Staple)
            );
        }
        // Once STRICT tightened max_window_floor to 100s, a stale wider policy
        // must not re-admit a wider staple window.
        assert_eq!(
            g.check(&USER, &admin(), full, limit, 199),
            Err(Denial::InvalidWindow)
        );
        assert_eq!(
            g.check(&USER, &admin(), good(), STRICT, 200),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.check(&USER, &admin(), good(), STRICT, 199),
            Err(Denial::InvalidClock)
        );
        let fresh = response(Status::Good, 200, Some(201));
        assert_eq!(
            g.check(&USER, &admin(), fresh, STRICT, 200),
            Ok(Decision::Staple)
        );
        let older_tight = response(Status::Good, 199, Some(201));
        assert_eq!(
            g.check(&USER, &admin(), older_tight, limit, 200),
            Err(Denial::UpdateRollback)
        );
    }

    #[test]
    fn invalid_policy_or_clock_cannot_advance_either_floor() {
        let mut g = guard(None);
        for max_window_secs in [i64::MIN, -1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            let policy = Policy {
                max_window_secs,
                ..STRICT
            };
            assert_eq!(
                g.check(&USER, &admin(), good(), policy, 190),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(&USER, &admin(), good(), INVALID, 190),
            Err(Denial::InvalidPolicy)
        );
        for now in [i64::MIN, -1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                g.check(&USER, &admin(), ABSENT, STRICT, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            g.check(&USER, &admin(), ABSENT, OPTIONAL, 0),
            Ok(Decision::Omit)
        );
        assert_eq!(
            g.check(&USER, &admin(), good(), OPTIONAL, 100),
            Ok(Decision::Staple)
        );
    }

    #[test]
    fn binding_precedes_every_latch_and_redacts_diagnostics() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..LOCAL
            },
            Binding {
                tenant_id: -1,
                ..LOCAL
            },
            Binding {
                listener_id: 0,
                ..LOCAL
            },
            Binding {
                generation: Generation(0),
                ..LOCAL
            },
        ] {
            assert_eq!(
                Guard::new(binding, LEAF, None, TestHost).err(),
                Some(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            Guard::new(LOCAL, [0; 32], None, TestHost).err(),
            Some(Denial::InvalidBinding)
        );

        let mut other_leaf = LEAF;
        other_leaf[31] ^= 1;
        for foreign in [
            Request {
                binding: Binding {
                    tenant_id: 8,
                    ..LOCAL
                },
                ..ABSENT
            },
            Request {
                binding: Binding {
                    listener_id: 42,
                    ..LOCAL
                },
                ..ABSENT
            },
            Request {
                binding: Binding {
                    generation: Generation(3),
                    ..LOCAL
                },
                ..ABSENT
            },
            Request {
                binding: Binding {
                    generation: Generation(0),
                    ..LOCAL
                },
                ..ABSENT
            },
            Request {
                leaf_sha256: other_leaf,
                ..ABSENT
            },
            Request {
                leaf_sha256: [0; 32],
                ..ABSENT
            },
        ] {
            let mut g = guard(None);
            let event = Request {
                state: State::Terminal(Terminal::Compromised),
                ..foreign
            };
            assert_eq!(g.observe(event), Err(Denial::BindingMismatch));
            assert_eq!(
                g.check(&USER, &admin(), ABSENT, OPTIONAL, 0),
                Ok(Decision::Omit)
            );
            let revoked = response(Status::Revoked, 0, None);
            assert_eq!(g.observe(revoked), Err(Denial::Terminal(Terminal::Revoked)));
            assert_eq!(g.observe(event), Err(Denial::BindingMismatch));
            let request = Request {
                state: State::Quarantined,
                ..foreign
            };
            let result = g.check(&USER, &admin(), request, INVALID, -1);
            assert_eq!(result, Err(Denial::BindingMismatch));
            assert_eq!(format!("{result:?}"), "Err(BindingMismatch)");
            assert_eq!(g.observe(ABSENT), Err(Denial::Terminal(Terminal::Revoked)));
        }
    }

    #[test]
    fn clockless_terminal_priority_precedes_access_policy_and_time() {
        use Terminal::*;
        let mut g = guard(None);
        let denied = Admin {
            roles: 2,
            ..admin()
        };
        let revoked = response(Status::Revoked, i64::MAX, None);
        assert_eq!(
            g.check(&USER, &denied, revoked, INVALID, -1),
            Err(Denial::Terminal(Revoked))
        );
        for reason in [Compromised, Locked, Immutable, LegalHold] {
            let event = Request {
                state: State::Terminal(reason),
                ..revoked
            };
            assert_eq!(g.observe(event), Err(Denial::Terminal(reason)));
            assert_eq!(g.observe(revoked), Err(Denial::Terminal(reason)));
            assert_eq!(
                g.check(&USER, &admin(), good(), OPTIONAL, 100),
                Err(Denial::Terminal(reason))
            );
        }
        let mut other = guard(None);
        let disabled = Request {
            state: State::Terminal(Disabled),
            ..ABSENT
        };
        assert_eq!(other.observe(disabled), Err(Denial::Terminal(Disabled)));
        assert_eq!(other.observe(revoked), Err(Denial::Terminal(Revoked)));
    }

    #[test]
    fn only_a_direct_matching_single_role_security_admin_can_check() {
        let mut g = guard(None);
        let quarantined = Request {
            state: State::Quarantined,
            ..ABSENT
        };
        for user in [
            (0, 3, Some(7), true),
            (6, 3, Some(7), true),
            (5, 0, Some(7), true),
            (5, 4, Some(7), true),
            (5, 3, None, true),
            (5, 3, Some(8), true),
            (5, 3, Some(7), false),
        ] {
            assert_eq!(
                g.check(&user, &admin(), quarantined, INVALID, -1),
                Err(Denial::Forbidden)
            );
        }
        for denied in [
            Admin {
                scope: None,
                ..admin()
            },
            Admin {
                scope: Some(8),
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["audit".into()])),
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["audit".into(), "security".into()])),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from(["users.read".into()]),
                ..admin()
            },
        ] {
            assert_eq!(
                g.check(&USER, &denied, quarantined, INVALID, -1),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                g.check(&USER, &denied, good(), STRICT, 100),
                Err(Denial::Forbidden)
            );
        }
        for bad in ["users.impersonate", "audit.read", "security.write.extra"] {
            let mut mixed = admin();
            mixed.permissions.insert(bad.into());
            assert_eq!(
                g.check(&USER, &mixed, good(), INVALID, -1),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            g.check(&USER, &admin(), quarantined, STRICT, 100),
            Err(Denial::Quarantined)
        );
        let mut full = admin();
        full.permissions = SECURITY_PERMISSIONS.iter().map(|p| (*p).into()).collect();
        assert_eq!(
            g.check(&USER, &full, ABSENT, OPTIONAL, 0),
            Ok(Decision::Omit)
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn stale_looser_max_window_cannot_widen_tightened_floor() {
        let mut g = guard(None);
        let tight = Policy {
            mandatory: true,
            max_window_secs: 100,
            allow_soft_fail: false,
        };
        let loose = Policy {
            mandatory: false,
            max_window_secs: MAX_WINDOW_SECS,
            allow_soft_fail: false,
        };
        assert_eq!(
            g.check(&USER, &admin(), good(), tight, 100),
            Ok(Decision::Staple)
        );
        assert_eq!(g.max_window_floor, 100);
        let wide = response(Status::Good, 100, Some(100 + MAX_WINDOW_SECS));
        assert_eq!(
            g.check(&USER, &admin(), wide, loose, 100),
            Err(Denial::InvalidWindow)
        );
        assert_eq!(g.max_window_floor, 100);
        assert_eq!(
            g.check(
                &USER,
                &admin(),
                response(Status::Good, 100, Some(200)),
                loose,
                100
            ),
            Ok(Decision::Staple)
        );
    }
}
