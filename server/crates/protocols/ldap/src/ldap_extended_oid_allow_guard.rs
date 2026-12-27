//! RFC 4511 ExtendedRequest preflight for one authenticated bind. Serialize
//! admissions and observations and discard the guard on rebind. Supply the
//! original controls before codec conversion can lose criticality bits.
//!
//! This does not enable any operation on the GAL listener. Dispatch still
//! requires operation-specific value, transport and authorization checks.
//! Never forward ignored controls or log names, values, pins or OIDs.
#![forbid(unsafe_code)]

use crate::control_allowlist::MAX_VALUE_BYTES;
pub use crate::control_allowlist::{RequestControl, MAX_CONTROLS};
use crate::extop_allowlist_guard::OID_START_TLS;
pub use crate::ldap_filter_ast_depth_guard::{Authority, DnDigest};
pub use crate::ldap_modify_dn_move_guard::{Binding, Generation, State};
use crate::password_modify_policy_guard::{MAX_ATTEMPTS, MAX_WINDOW_SECONDS};
use crate::schema_attr_validator::validate_oid;
use ldap3_proto::proto::{OID_PASSWORD_MODIFY, OID_WHOAMI};
use std::collections::BTreeSet;
use Denial::*;

// Each bit represents one exact requestName. No prefix or wildcard grants.
pub const WHO_AM_I: u8 = 1;
pub const CANCEL: u8 = 2;
pub const START_TLS: u8 = 4;
pub const PASSWORD_MODIFY: u8 = 8;
const KNOWN: u8 = WHO_AM_I | CANCEL | START_TLS | PASSWORD_MODIFY;
pub const MAX_REQUEST_BYTES: usize = 1 << 20;

/// Internal categories only. Use uniform wire errors with empty diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Disabled,
    Revoked,
    Aborted,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    AccessDenied,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidOid,
    NotAllowed,
    InvalidValue,
    RequestTooLarge,
    ControlLimit,
    UnsupportedCriticalControl,
    DuplicateControl,
    InvalidReplayKey,
    Replay,
    Capacity,
    Unavailable,
}

/// Inclusive caps. Zero controls disables controls. No critical control is
/// implemented for these operations, including controls supported on Search.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty union of WHO_AM_I, CANCEL, START_TLS and PASSWORD_MODIFY.
    pub allowed_oids: u8,
    /// Entire BER-encoded LDAPMessage, including controls and framing.
    pub max_request_bytes: usize,
    pub max_controls: usize,
    pub max_critical_controls: usize,
    pub ignore_noncritical_controls: bool,
    pub max_replay_entries: usize,
    /// Applies to new admissions and all still-retained pins. A pin expires
    /// at the end of the window, even if a duplicate was seen more recently.
    pub replay_window_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.allowed_oids == 0
            || self.allowed_oids & !KNOWN != 0
            || !(1..=MAX_REQUEST_BYTES).contains(&self.max_request_bytes)
            || self.max_controls > MAX_CONTROLS
            || self.max_critical_controls > self.max_controls
            || !(1..=MAX_ATTEMPTS).contains(&self.max_replay_entries)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.replay_window_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_oids = self.allowed_oids & live.allowed_oids;
        if allowed_oids == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            allowed_oids,
            max_request_bytes: self.max_request_bytes.min(live.max_request_bytes),
            max_controls: self.max_controls.min(live.max_controls),
            max_critical_controls: self.max_critical_controls.min(live.max_critical_controls),
            ignore_noncritical_controls: self.ignore_noncritical_controls
                && live.ignore_noncritical_controls,
            max_replay_entries: self.max_replay_entries.min(live.max_replay_entries),
            // A longer retention period is stricter for replay suppression.
            replay_window_seconds: self.replay_window_seconds.max(live.replay_window_seconds),
        })
    }
}

pub struct Live<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub state: State,
    pub quarantined: bool,
    pub policy: Policy,
}

/// Capture the binding and measured LDAPMessage length at ingress. Supply
/// every control in wire order. Reject an explicitly empty Controls sequence
/// at framing time, before it becomes indistinguishable from absent controls.
pub struct Request<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub oid: &'a str,
    pub value: Option<&'a [u8]>,
    pub controls: &'a [RequestControl<'a>],
    pub wire_bytes: usize,
    /// Server-issued unique request pin, stable across retries. LDAP message
    /// IDs are reusable and cannot serve as replay keys.
    pub replay_key: D,
}

// RFC 4512 also accepts descriptors. RFC 4511 LDAPOID requires numeric
// arcs, with the first two constrained by the ASN.1 object identifier tree.
fn numeric_oid(oid: &str) -> Result<(), Denial> {
    validate_oid(oid).map_err(|_| InvalidOid)?;
    let mut arcs = oid.split('.');
    match (arcs.next(), arcs.next()) {
        (Some("0" | "1"), Some(second)) if second.parse::<u8>().is_ok_and(|n| n <= 39) => Ok(()),
        (Some("2"), Some(_)) => Ok(()),
        _ => Err(InvalidOid),
    }
}

impl<D: DnDigest> Request<'_, D> {
    fn screen(&self, floor: Policy) -> Result<(), Denial> {
        if self.wire_bytes > floor.max_request_bytes {
            return Err(RequestTooLarge);
        }
        if self.controls.len() > floor.max_controls
            || self.controls.iter().filter(|c| c.criticality).count() > floor.max_critical_controls
        {
            return Err(ControlLimit);
        }
        numeric_oid(self.oid)?;
        let operation = match self.oid {
            OID_WHOAMI => WHO_AM_I,
            crate::cancel::OID => CANCEL,
            OID_START_TLS => START_TLS,
            OID_PASSWORD_MODIFY => PASSWORD_MODIFY,
            _ => return Err(NotAllowed),
        };
        if floor.allowed_oids & operation == 0 {
            return Err(NotAllowed);
        }
        // Also check the borrowed fields against the measured frame, charging
        // ignored controls. No allocation or decoding of opaque value bytes.
        let mut remaining = self.wire_bytes;
        let mut charge = |oid: &str, value: Option<&[u8]>| {
            let bytes = value.map_or(0, <[u8]>::len);
            if bytes > MAX_VALUE_BYTES {
                return Err(RequestTooLarge);
            }
            remaining = remaining
                .checked_sub(oid.len())
                .and_then(|n| n.checked_sub(bytes))
                .ok_or(RequestTooLarge)?;
            Ok(())
        };
        charge(self.oid, self.value)?;
        if (matches!(operation, WHO_AM_I | START_TLS) && self.value.is_some())
            || (operation == CANCEL && self.value.is_none_or(<[u8]>::is_empty))
        {
            return Err(InvalidValue);
        }
        for (i, control) in self.controls.iter().enumerate() {
            numeric_oid(control.oid)?;
            charge(control.oid, control.value)?;
            if control.criticality {
                return Err(UnsupportedCriticalControl);
            }
            if self.controls.iter().take(i).any(|c| c.oid == control.oid) {
                return Err(DuplicateControl);
            }
        }
        if !floor.ignore_noncritical_controls && !self.controls.is_empty() {
            return Err(NotAllowed);
        }
        Ok(())
    }
}

// Private in admin-identity. Keep exact parity with the catalog test below.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy)]
struct Admin<'a> {
    id: i64,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct Actor<'a> {
    id: i64,
    generation: Generation,
    domain: Option<i64>,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            generation: Generation(user.generation().0),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: Generation(admin.generation().0),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }
}

impl Actor<'_> {
    fn require_direct_user(self, tenant: i64, generation: Generation) -> Result<(), Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(tenant)
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(AccessDenied);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, generation: Generation) -> Result<(), Denial> {
        self.require_direct_user(tenant, generation)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        let classes = admin.classes.ok_or(AccessDenied)?;
        let class = classes.first().ok_or(AccessDenied)?;
        // A tenant-wide grant and users.read must originate in one role.
        if admin.id != self.id
            || admin.generation != generation
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || classes.len() != 1
            || admin.permissions.len() > PERM_CLASSES.len()
            || !admin.permissions.contains("users.read")
            || admin.permissions.contains("users.impersonate")
            || !admin.permissions.iter().all(|permission| {
                PERM_CLASSES
                    .iter()
                    .any(|&(name, allowed)| name == permission && allowed.contains(&class.as_str()))
            })
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

/// Use the host's ldap_dn_digest! adapter (SHA-256 CtOutput equality).
/// Pin the validated canonical DN from the authenticated server session.
pub struct LdapExtendedOidAllowGuard<D: DnDigest> {
    binding: Binding<D>,
    user_id: i64,
    administrative: bool,
    state: State,
    held_floor: Policy,
    last_now: i64,
    seen: Vec<(i64, D)>,
}

impl<D: DnDigest> LdapExtendedOidAllowGuard<D> {
    pub fn new(
        binding: Binding<D>,
        authority: Authority<'_>,
        initial: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), initial)
    }

    fn bind(binding: Binding<D>, actor: Actor<'_>, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || binding.bind_dn_hash == D::zero()
            || binding.bind_dn_hash == D::digest(b"")
        {
            return Err(InvalidBinding);
        }
        actor.authorize(binding.tenant_id, binding.generation)?;
        initial.validate()?;
        Ok(Self {
            binding,
            user_id: actor.id,
            administrative: actor.admin.is_some(),
            state: State::Active,
            held_floor: initial,
            last_now: 0,
            seen: Vec::new(),
        })
    }

    fn check_binding(&self, binding: &Binding<D>) -> Result<(), Denial> {
        if binding.tenant_id != self.binding.tenant_id
            || binding.generation != self.binding.generation
            || binding.bind_dn_hash != self.binding.bind_dn_hash
        {
            return Err(BindingMismatch);
        }
        Ok(())
    }

    /// Call even on loss of clock, policy or authority. Abort supersedes
    /// revocation. An individual Cancel never constitutes a bind-wide abort.
    pub fn observe(&mut self, binding: &Binding<D>, state: State) -> Result<(), Denial> {
        self.check_binding(binding)?;
        self.state = self.state.max(state);
        Err(match self.state {
            State::Active => return Ok(()),
            State::Disabled => Disabled,
            State::Revoked => Revoked,
            State::Aborted => Aborted,
            State::Compromised => Compromised,
            State::Locked => Locked,
            State::Immutable => Immutable,
            State::LegalHold => LegalHold,
        })
    }

    /// Supply fresh sealed principals and monotonic seconds. Dispatch only
    /// the exact screened operation. Successful admission spends its key.
    pub fn admit(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        authority: Option<Authority<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit_as(request, live, || authority.map(Actor::from), now)
    }

    fn admit_as<'a>(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        actor: impl FnOnce() -> Option<Actor<'a>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_binding(request.binding)?;
        self.observe(live.binding, live.state)?;
        let actor = actor().ok_or(AccessDenied)?;
        actor.authorize(self.binding.tenant_id, self.binding.generation)?;
        if actor.id != self.user_id || actor.admin.is_some() != self.administrative {
            return Err(AccessDenied);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now || now.checked_add(floor.replay_window_seconds).is_none()
        {
            return Err(InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.replay_window_seconds)
            .ok_or(InvalidClock)?;
        // Trusted observations survive quarantine and malformed requests.
        // No invalid policy or clock can evict a pin or change the floor.
        self.held_floor = floor;
        self.last_now = now;
        self.seen.retain(|(at, _)| *at > cutoff);
        if live.quarantined {
            return Err(Quarantined);
        }
        request.screen(floor)?;
        if request.replay_key == D::zero() || request.replay_key == D::digest(b"") {
            return Err(InvalidReplayKey);
        }
        // Compare every retained pin regardless of match position.
        if self.seen.iter().fold(false, |found, (_, key)| {
            found | (*key == request.replay_key)
        }) {
            return Err(Replay);
        }
        if self.seen.len() >= floor.max_replay_entries {
            return Err(Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Unavailable)?;
        self.seen.push((now, request.replay_key));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Stand-ins for opaque host CtOutput values. The guard only hashes
    // the empty string to reject pins for absent identities.
    #[derive(PartialEq, Eq)]
    struct Pin(u8);

    impl DnDigest for Pin {
        fn digest(bytes: &[u8]) -> Self {
            assert!(bytes.is_empty());
            Self(255)
        }

        fn zero() -> Self {
            Self(0)
        }
    }

    type Guard = LdapExtendedOidAllowGuard<Pin>;
    const BIND: Binding<Pin> = Binding {
        tenant_id: 7,
        bind_dn_hash: Pin(19),
        generation: Generation(3),
    };
    const USER: Actor<'static> = Actor {
        id: 11,
        generation: BIND.generation,
        domain: Some(BIND.tenant_id),
        direct: true,
        admin: None,
    };
    const POLICY: Policy = Policy {
        allowed_oids: KNOWN,
        max_request_bytes: 256,
        max_controls: 3,
        max_critical_controls: 2,
        ignore_noncritical_controls: true,
        max_replay_entries: 4,
        replay_window_seconds: 10,
    };
    const LIVE: Live<'static, Pin> = Live {
        binding: &BIND,
        state: State::Active,
        quarantined: false,
        policy: POLICY,
    };
    const REQUEST: Request<'static, Pin> = Request {
        binding: &BIND,
        oid: OID_WHOAMI,
        value: None,
        controls: &[],
        wire_bytes: 32,
        replay_key: Pin(1),
    };
    const OPTIONAL: RequestControl<'static> = RequestControl {
        oid: "2.5.1",
        criticality: false,
        value: None,
    };

    fn guard() -> Guard {
        Guard::bind(BIND, USER, POLICY).unwrap()
    }

    fn submit(g: &mut Guard, key: u8, policy: Policy, now: i64) -> Result<(), Denial> {
        g.admit_as(
            Request {
                replay_key: Pin(key),
                ..REQUEST
            },
            Live { policy, ..LIVE },
            || Some(USER),
            now,
        )
    }

    #[test]
    fn refuses_invalid_bindings_and_foreign_evidence_before_any_latch() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BIND
            },
            Binding {
                generation: Generation(0),
                ..BIND
            },
            Binding {
                bind_dn_hash: Pin::zero(),
                ..BIND
            },
            Binding {
                bind_dn_hash: Pin::digest(b""),
                ..BIND
            },
        ] {
            assert!(matches!(
                Guard::bind(bad, USER, POLICY),
                Err(InvalidBinding)
            ));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BIND
            },
            Binding {
                generation: Generation(4),
                ..BIND
            },
            Binding {
                bind_dn_hash: Pin(20),
                ..BIND
            },
        ] {
            let mut g = guard();
            for state in [State::Active, State::Revoked, State::Aborted] {
                const TERMINAL: Live<'static, Pin> = Live {
                    state: State::LegalHold,
                    quarantined: true,
                    ..LIVE
                };
                assert_eq!(
                    g.admit_as(
                        Request {
                            binding: &foreign,
                            ..REQUEST
                        },
                        TERMINAL,
                        || unreachable!(),
                        -1
                    ),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    g.admit(
                        REQUEST,
                        Live {
                            binding: &foreign,
                            ..TERMINAL
                        },
                        None,
                        -1
                    ),
                    Err(BindingMismatch)
                );
                assert_eq!(g.observe(&foreign, State::LegalHold), Err(BindingMismatch));
                assert!(g.state == state);
                if state == State::Active {
                    assert_eq!(g.observe(&BIND, State::Revoked), Err(Revoked));
                } else {
                    assert_eq!(g.observe(&BIND, State::Aborted), Err(Aborted));
                }
            }
        }
    }

    #[test]
    fn matching_terminal_evidence_preempts_authority_and_only_escalates() {
        let mut g = guard();
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(
                g.admit_as(REQUEST, Live { state, ..LIVE }, || unreachable!(), i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(&BIND, State::Active), Err(reason));
            assert_eq!(g.observe(&BIND, State::Disabled), Err(reason));
        }
        let mut g = guard();
        assert_eq!(g.observe(&BIND, State::Revoked), Err(Revoked));
        assert_eq!(g.observe(&BIND, State::Aborted), Err(Aborted));
        assert_eq!(g.observe(&BIND, State::Revoked), Err(Aborted));
    }

    #[test]
    fn authority_precedes_quarantine_policy_clock_and_wire_checks() {
        let mut g = guard();
        for actor in [
            None,
            Some(Actor { id: 0, ..USER }),
            Some(Actor { id: 12, ..USER }),
            Some(Actor {
                generation: Generation(0),
                ..USER
            }),
            Some(Actor {
                generation: Generation(2),
                ..USER
            }),
            Some(Actor {
                domain: None,
                ..USER
            }),
            Some(Actor {
                domain: Some(8),
                ..USER
            }),
            Some(Actor {
                direct: false,
                ..USER
            }),
        ] {
            for quarantined in [false, true] {
                let live = Live {
                    policy: Policy {
                        allowed_oids: 0,
                        ..POLICY
                    },
                    quarantined,
                    ..LIVE
                };
                let req = Request {
                    wire_bytes: usize::MAX,
                    ..REQUEST
                };
                assert_eq!(g.admit_as(req, live, || actor, -1), Err(AccessDenied));
            }
        }
        assert!(g.held_floor == POLICY && g.seen.is_empty());
        assert_eq!(submit(&mut g, 1, POLICY, 0), Ok(()));
    }

    #[test]
    fn permission_catalog_matches_admin_identity() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (_, entries) = table.split_once("= &[").unwrap();
        let (entries, _) = entries.split_once("];").unwrap();
        let expected: Vec<_> = PERM_CLASSES
            .iter()
            .map(|(name, classes)| format!("({name:?}, &{classes:?}),"))
            .collect();
        assert_eq!(
            entries.trim().lines().map(str::trim).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn one_tenant_role_with_exact_enforced_class_and_fixed_mode() {
        let security = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let read = BTreeSet::from(["users.read".into(), "compliance.read".into()]);
        let grant = Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &read,
        };
        fn actor(admin: Admin<'_>) -> Actor<'_> {
            Actor {
                admin: Some(admin),
                ..USER
            }
        }
        let mut g = Guard::bind(BIND, actor(grant), POLICY).unwrap();
        for admin in [
            Admin { id: 12, ..grant },
            Admin {
                generation: Generation(4),
                ..grant
            },
            Admin {
                admin_scope: None,
                ..grant
            },
            Admin {
                admin_scope: Some(8),
                ..grant
            },
            Admin { roles: 0, ..grant },
            Admin { roles: 2, ..grant },
            Admin {
                unconfined: false,
                ..grant
            },
            Admin {
                global: true,
                ..grant
            },
            Admin {
                classes: None,
                ..grant
            },
            Admin {
                classes: Some(&mixed),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["security.write".into()]),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["users.read".into(), "users.impersonate".into()]),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["users.read".into(), "audit.read".into()]),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["users.read".into(), "users.unknown".into()]),
                ..grant
            },
        ] {
            assert_eq!(
                g.admit_as(
                    REQUEST,
                    Live {
                        quarantined: true,
                        ..LIVE
                    },
                    || Some(actor(admin)),
                    -1
                ),
                Err(AccessDenied)
            );
        }
        assert_eq!(
            g.admit_as(REQUEST, LIVE, || Some(USER), 0),
            Err(AccessDenied)
        );
        assert_eq!(
            guard().admit_as(REQUEST, LIVE, || Some(actor(grant)), 0),
            Err(AccessDenied)
        );
        assert_eq!(g.admit_as(REQUEST, LIVE, || Some(actor(grant)), 0), Ok(()));
    }

    #[test]
    fn exact_numeric_names_only_for_operations_and_controls() {
        for oid in [
            "",
            ".",
            "0",
            "1.",
            ".1.2",
            "1..2",
            "01.2",
            "0.01",
            "1.2.03",
            "3.0",
            "0.40",
            "1.40",
            "1.256",
            "2.-0.0",
            "2.+1",
            "whoAmI",
            "2.1\0",
            "2.1 ",
            "2.1\u{000c}",
            "2.1\u{00a0}",
            "2.1\u{115f}",
            "2.1\u{1160}",
            "2.1\u{3164}",
            "2.1\u{ffa0}",
            "2.1\u{fe00}",
            "2.1\u{fe0f}",
            "2.1\u{e0100}",
            "2.1\u{e01ef}",
            "2.\u{ff11}",
            &format!("2.{}", "9".repeat(crate::control_allowlist::MAX_OID_BYTES)),
        ] {
            assert_eq!(Request { oid, ..REQUEST }.screen(POLICY), Err(InvalidOid));
            let controls = [RequestControl { oid, ..OPTIONAL }];
            assert_eq!(
                Request {
                    controls: &controls,
                    ..REQUEST
                }
                .screen(POLICY),
                Err(InvalidOid)
            );
        }
        for oid in ["0.0", "1.39.0", "2.999.0", &format!("{OID_WHOAMI}.1")] {
            assert_eq!(Request { oid, ..REQUEST }.screen(POLICY), Err(NotAllowed));
        }
        for (oid, allowed_oids, value) in [
            (OID_WHOAMI, WHO_AM_I, None),
            (OID_START_TLS, START_TLS, None),
            (OID_PASSWORD_MODIFY, PASSWORD_MODIFY, Some(&b"\x30\x00"[..])),
            (
                crate::cancel::OID,
                CANCEL,
                Some(&b"\x30\x03\x02\x01\x01"[..]),
            ),
        ] {
            let req = Request {
                oid,
                value,
                ..REQUEST
            };
            assert_eq!(
                req.screen(Policy {
                    allowed_oids,
                    ..POLICY
                }),
                Ok(())
            );
            assert_eq!(
                req.screen(Policy {
                    allowed_oids: KNOWN & !allowed_oids,
                    ..POLICY
                }),
                Err(NotAllowed)
            );
        }
        assert_eq!(
            Request {
                value: Some(&[]),
                ..REQUEST
            }
            .screen(POLICY),
            Err(InvalidValue)
        );
        assert_eq!(
            Request {
                oid: crate::cancel::OID,
                ..REQUEST
            }
            .screen(POLICY),
            Err(InvalidValue)
        );
    }

    #[test]
    fn all_controls_and_opaque_bytes_are_charged() {
        let critical = RequestControl {
            criticality: true,
            ..OPTIONAL
        };
        let with = |controls: &[RequestControl<'_>]| {
            Request {
                controls,
                wire_bytes: 128,
                ..REQUEST
            }
            .screen(POLICY)
        };
        assert_eq!(with(&[OPTIONAL]), Ok(()));
        assert_eq!(with(&[OPTIONAL, critical]), Err(UnsupportedCriticalControl));
        assert_eq!(with(&[OPTIONAL, OPTIONAL]), Err(DuplicateControl));
        assert_eq!(with(&[critical; 3]), Err(ControlLimit));
        assert_eq!(with(&[OPTIONAL; 4]), Err(ControlLimit));
        let value = [0; 128];
        assert_eq!(
            with(&[RequestControl {
                value: Some(&value),
                ..OPTIONAL
            }]),
            Err(RequestTooLarge)
        );
        let req = || Request {
            oid: OID_PASSWORD_MODIFY,
            value: Some(&value),
            wire_bytes: POLICY.max_request_bytes,
            ..REQUEST
        };
        assert_eq!(req().screen(POLICY), Ok(()));
        assert_eq!(
            Request {
                wire_bytes: 257,
                ..req()
            }
            .screen(POLICY),
            Err(RequestTooLarge)
        );
        assert_eq!(
            Request {
                wire_bytes: 128,
                ..req()
            }
            .screen(POLICY),
            Err(RequestTooLarge)
        );
        let oversized = [0; MAX_VALUE_BYTES + 1];
        let large = Policy {
            max_request_bytes: MAX_REQUEST_BYTES,
            ..POLICY
        };
        let req = Request {
            wire_bytes: MAX_REQUEST_BYTES,
            value: Some(&oversized),
            ..req()
        };
        assert_eq!(req.screen(large), Err(RequestTooLarge));
    }

    #[test]
    fn stale_policy_cannot_restore_any_cap_flag_window_or_oid() {
        let mut g = guard();
        let tight = Policy {
            allowed_oids: WHO_AM_I,
            max_request_bytes: 64,
            max_controls: 1,
            max_critical_controls: 0,
            ignore_noncritical_controls: false,
            max_replay_entries: 1,
            replay_window_seconds: 20,
        };
        let live = Live {
            policy: tight,
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            g.admit_as(REQUEST, live, || Some(USER), 0),
            Err(Quarantined)
        );
        let mut stale = |request: Request<'_, Pin>| g.admit_as(request, LIVE, || Some(USER), 1);
        assert_eq!(
            stale(Request {
                oid: OID_START_TLS,
                ..REQUEST
            }),
            Err(NotAllowed)
        );
        assert_eq!(
            stale(Request {
                wire_bytes: 65,
                ..REQUEST
            }),
            Err(RequestTooLarge)
        );
        assert_eq!(
            stale(Request {
                controls: &[OPTIONAL; 2],
                ..REQUEST
            }),
            Err(ControlLimit)
        );
        assert_eq!(
            stale(Request {
                controls: &[RequestControl {
                    criticality: true,
                    ..OPTIONAL
                }],
                ..REQUEST
            }),
            Err(ControlLimit)
        );
        assert_eq!(
            stale(Request {
                controls: &[OPTIONAL],
                ..REQUEST
            }),
            Err(NotAllowed)
        );
        assert_eq!(submit(&mut g, 1, POLICY, 1), Ok(()));
        assert_eq!(submit(&mut g, 1, POLICY, 11), Err(Replay));
        assert_eq!(submit(&mut g, 2, POLICY, 20), Err(Capacity));
        assert_eq!(submit(&mut g, 2, POLICY, 21), Ok(()));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn overlapping_updates_keep_only_common_grants_even_on_refusal() {
        let mut g = guard();
        let first = Policy {
            allowed_oids: WHO_AM_I | START_TLS,
            ..POLICY
        };
        let second = Policy {
            allowed_oids: START_TLS | CANCEL,
            ..POLICY
        };
        assert_eq!(submit(&mut g, 1, first, 0), Ok(()));
        assert_eq!(submit(&mut g, 2, second, 1), Err(NotAllowed));
        assert_eq!(g.held_floor.allowed_oids, START_TLS);
        assert_eq!(submit(&mut g, 2, POLICY, 1), Err(NotAllowed));
        let allowed = Request {
            oid: OID_START_TLS,
            replay_key: Pin(2),
            ..REQUEST
        };
        assert_eq!(g.admit_as(allowed, LIVE, || Some(USER), 1), Ok(()));
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_time_never_poison_state() {
        let mut g = guard();
        let held = Policy {
            allowed_oids: WHO_AM_I | CANCEL,
            ..POLICY
        };
        assert_eq!(submit(&mut g, 1, held, 5), Ok(()));
        // Valid in isolation and at bind, disjoint only after tightening.
        let disjoint = Policy {
            allowed_oids: START_TLS,
            max_request_bytes: 1,
            ..POLICY
        };
        assert_eq!(disjoint.validate(), Ok(()));
        for policy in [
            disjoint,
            Policy {
                allowed_oids: 0,
                ..POLICY
            },
            Policy {
                allowed_oids: WHO_AM_I | 128,
                ..POLICY
            },
            Policy {
                max_request_bytes: 0,
                ..POLICY
            },
            Policy {
                max_request_bytes: usize::MAX,
                ..POLICY
            },
            Policy {
                max_controls: MAX_CONTROLS + 1,
                ..POLICY
            },
            Policy {
                max_critical_controls: 4,
                ..POLICY
            },
            Policy {
                max_replay_entries: 0,
                ..POLICY
            },
            Policy {
                replay_window_seconds: 0,
                ..POLICY
            },
            Policy {
                replay_window_seconds: i64::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(submit(&mut g, 2, policy, 1000), Err(InvalidPolicy));
        }
        for now in [-1, 4, i64::MAX - 1, i64::MAX] {
            let tighter = Policy {
                allowed_oids: CANCEL,
                ..POLICY
            };
            assert_eq!(submit(&mut g, 2, tighter, now), Err(InvalidClock));
        }
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 5);
        assert_eq!(submit(&mut g, 1, POLICY, 5), Err(Replay));
        assert_eq!(submit(&mut g, 2, POLICY, 5), Ok(()));
    }

    #[test]
    fn rejected_request_tightens_window_and_replay_is_per_pin() {
        let mut g = guard();
        assert_eq!(submit(&mut g, 0, POLICY, 0), Err(InvalidReplayKey));
        assert_eq!(submit(&mut g, 255, POLICY, 0), Err(InvalidReplayKey));
        assert_eq!(submit(&mut g, 1, POLICY, 0), Ok(()));
        let policy = Policy {
            replay_window_seconds: 30,
            max_replay_entries: 2,
            ..POLICY
        };
        let bad = Request { oid: "", ..REQUEST };
        assert_eq!(
            g.admit_as(bad, Live { policy, ..LIVE }, || Some(USER), 1),
            Err(InvalidOid)
        );
        assert_eq!(submit(&mut g, 1, POLICY, 10), Err(Replay));
        assert_eq!(submit(&mut g, 2, POLICY, 10), Ok(()));
        assert_eq!(submit(&mut g, 3, POLICY, 29), Err(Capacity));
        assert_eq!(submit(&mut g, 3, POLICY, 30), Ok(()));
        assert_eq!(submit(&mut g, 2, POLICY, 30), Err(Replay));
        assert_eq!(submit(&mut g, 2, POLICY, 40), Ok(()));
    }
}
