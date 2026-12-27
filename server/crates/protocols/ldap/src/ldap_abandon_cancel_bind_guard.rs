//! RFC 4511 Abandon and RFC 3909 Cancel for one authenticated LDAP session.
//! Serialize admission, stopping work, crossing the write commit point and
//! response delivery under the same session lock. Discard on rebind. The
//! listener remains read-only and this guard does not dispatch operations.
//!
//! Capture the session binding at enqueue. Use the host's ldap_dn_digest!
//! adapter (SHA-256 CtOutput equality) on the validated canonical bind DN.
//! Keep decisions internal. Abandon never has a response, even on refusal.
//! Omit matched DN and diagnostics from Cancel responses.
#![forbid(unsafe_code)]

pub use crate::bind_throttle_guard::{MAX_CHARGES, MAX_WINDOW_SECONDS};
pub use crate::ldap_filter_ast_depth_guard::Authority;
pub use crate::ldap_modify_dn_move_guard::{DnDigest, Generation, State};
use std::collections::BTreeSet;
use Denial::*;

/// The listener admits at most 16 operations per connection.
pub const MAX_PENDING: usize = 16;
const MAX_TRACKED: usize = MAX_CHARGES + MAX_PENDING;

#[derive(PartialEq, Eq)]
pub struct Binding<D: DnDigest> {
    pub tenant_id: i64,
    pub bind_dn_hash: D,
    pub generation: Generation,
    /// Unique server-issued ID for this successful bind, including rebinds.
    /// The same user and authorization generation may have concurrent sessions.
    pub session_id: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Methods {
    Abandon,
    Cancel,
    Both,
}

impl Methods {
    fn intersect(self, other: Self) -> Result<Self, Denial> {
        match (self, other) {
            (Self::Both, m) | (m, Self::Both) => Ok(m),
            (a, b) if a == b => Ok(a),
            _ => Err(InvalidPolicy),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub max_pending: usize,
    pub max_cancels_per_window: usize,
    /// Rolling window for both control attempts and retired message IDs.
    pub window_seconds: i64,
    pub methods: Methods,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_PENDING).contains(&self.max_pending)
            || !(1..=MAX_CHARGES).contains(&self.max_cancels_per_window)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Ok(Self {
            max_pending: self.max_pending.min(live.max_pending),
            max_cancels_per_window: self.max_cancels_per_window.min(live.max_cancels_per_window),
            window_seconds: self.window_seconds.max(live.window_seconds),
            methods: self.methods.intersect(live.methods)?,
        })
    }
}

pub struct Live<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub state: State,
    pub quarantined: bool,
    pub policy: Policy,
}

pub struct Request<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub action: Action,
}

/// Only explicitly classified operations are stoppable. Use Protected for
/// Bind, Unbind, StartTLS and any unknown or non-interruptible extension.
/// Submit Abandon and Cancel directly as actions, never as ordinary reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Search,
    Compare,
    Write,
    Protected,
}

/// Private registration identity prevents late callbacks acting on reused IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Registration {
    session_id: u64,
    serial: u64,
}

#[derive(Clone, Copy)]
pub enum Action {
    Register {
        message_id: i64,
        operation: Operation,
    },
    /// Host only. Require success BEFORE allowing an irreversible write.
    BeginCommit(Registration),
    /// Host only. Release after work and final response delivery have ended.
    Complete(Registration),
    Abandon {
        message_id: i64,
        target: i64,
    },
    Cancel {
        message_id: i64,
        target: i64,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Registered(Registration),
    CommitAllowed,
    Completed,
    /// Stop the exact registration and suppress further delivery.
    Abandoned(Registration),
    /// Stop the registration and issue its canceled result and Cancel success.
    Canceled(Registration),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidMessageId,
    Replay,
    PendingLimit,
    RateLimited,
    NoSuchOperation,
    CannotCancel,
    TooLate,
    Unavailable,
}

// Exact security column of admin-identity's private PERM_CLASSES. Same
// tenant-wide directory grant as ModifyDN, with no cross-owner override.
const WRITE: &str = "identity.write";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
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
    domain: Option<i64>,
    generation: Generation,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            domain: user.domain_id(),
            generation: Generation(user.generation().0),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: Generation(admin.generation().0),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: admin.global_any(&[WRITE]),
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
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, generation: Generation) -> Result<(), Denial> {
        self.require_direct_user(tenant, generation)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        if admin.id != self.id
            || admin.generation != generation
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || admin
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || admin.permissions.len() > SECURITY_PERMISSIONS.len()
            || !admin.permissions.contains(WRITE)
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Pending(Registration, Operation),
    Committing(Registration),
    Completed(i64),
    Control(i64),
}

impl Phase {
    fn registration(self) -> Option<Registration> {
        match self {
            Self::Pending(key, _) | Self::Committing(key) => Some(key),
            Self::Completed(_) | Self::Control(_) => None,
        }
    }
}

struct Entry {
    id: i64,
    phase: Phase,
}

/// A single bounded ID namespace covers outstanding work, retired targets
/// and control requests. Only retired entries can age out.
pub struct LdapAbandonCancelBindGuard<D: DnDigest> {
    binding: Binding<D>,
    owner: i64,
    administrative: bool,
    state: State,
    held_floor: Policy,
    last_now: i64,
    serial: u64,
    entries: Vec<Entry>,
}

impl<D: DnDigest> LdapAbandonCancelBindGuard<D> {
    /// Use the authenticated session's principals. Administrative mode is
    /// fixed for this bind and requires a fresh scoped grant on every action.
    pub fn new(
        binding: Binding<D>,
        authority: Authority<'_>,
        policy: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), policy)
    }

    fn bind(binding: Binding<D>, actor: Actor<'_>, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || binding.session_id == 0
            || binding.bind_dn_hash == D::zero()
            || binding.bind_dn_hash == D::digest(b"")
        {
            return Err(InvalidBinding);
        }
        actor.authorize(binding.tenant_id, binding.generation)?;
        policy.validate()?;
        Ok(Self {
            binding,
            owner: actor.id,
            administrative: actor.admin.is_some(),
            state: State::Active,
            held_floor: policy,
            last_now: 0,
            serial: 0,
            entries: Vec::new(),
        })
    }

    /// Trusted lifecycle evidence needs no clock, policy or current principal.
    pub fn observe(&mut self, binding: &Binding<D>, state: State) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(BindingMismatch);
        }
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

    /// Sample trusted monotonic seconds while holding the session lock.
    /// Execute only an admitted transition. If a required host transition
    /// fails, abort the session. Never retry it against a new registration.
    pub fn admit(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        authority: Option<Authority<'_>>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        self.admit_as(request, live, || authority.map(Actor::from), now)
    }

    fn admit_as<'a>(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        actor: impl FnOnce() -> Option<Actor<'a>>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        if request.binding != &self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.state)?;
        let actor = actor().ok_or(Forbidden)?;
        actor.authorize(self.binding.tenant_id, self.binding.generation)?;
        if actor.id != self.owner || actor.admin.is_some() != self.administrative {
            return Err(Forbidden);
        }
        if live.quarantined {
            return Err(Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(floor.window_seconds)
                .is_none_or(|end| end == i64::MAX)
        {
            return Err(InvalidClock);
        }
        let cutoff = now.checked_sub(floor.window_seconds).ok_or(InvalidClock)?;
        // A valid sample is authoritative even if the operation is denied.
        // Reclamation and charges must never be rolled back by an older clock.
        self.held_floor = floor;
        self.last_now = now;
        self.entries.retain(
            |e| !matches!(e.phase, Phase::Completed(at) | Phase::Control(at) if at <= cutoff),
        );

        match request.action {
            Action::Register {
                message_id,
                operation,
            } => self.register(message_id, operation),
            Action::BeginCommit(key) => {
                let phase = self.phase_mut(key)?;
                if !matches!(phase, Phase::Pending(_, Operation::Write)) {
                    return Err(TooLate);
                }
                *phase = Phase::Committing(key);
                Ok(Outcome::CommitAllowed)
            }
            Action::Complete(key) => {
                *self.phase_mut(key)? = Phase::Completed(now);
                Ok(Outcome::Completed)
            }
            Action::Abandon { message_id, target } => {
                self.stop(message_id, target, Methods::Abandon)
            }
            Action::Cancel { message_id, target } => self.stop(message_id, target, Methods::Cancel),
        }
    }

    fn reserve_id(&mut self, id: i64) -> Result<(), Denial> {
        if !(1..=i64::from(i32::MAX)).contains(&id) {
            return Err(InvalidMessageId);
        }
        if self.entries.iter().any(|e| e.id == id) {
            return Err(Replay);
        }
        if self.entries.len() >= MAX_TRACKED {
            return Err(Unavailable);
        }
        self.entries.try_reserve(1).map_err(|_| Unavailable)
    }

    fn register(&mut self, id: i64, operation: Operation) -> Result<Outcome, Denial> {
        self.reserve_id(id)?;
        let pending = self
            .entries
            .iter()
            .filter(|e| e.phase.registration().is_some())
            .count();
        if pending >= self.held_floor.max_pending {
            return Err(PendingLimit);
        }
        self.serial = self.serial.checked_add(1).ok_or(Unavailable)?;
        let key = Registration {
            session_id: self.binding.session_id,
            serial: self.serial,
        };
        self.entries.push(Entry {
            id,
            phase: Phase::Pending(key, operation),
        });
        Ok(Outcome::Registered(key))
    }

    fn phase_mut(&mut self, key: Registration) -> Result<&mut Phase, Denial> {
        self.entries
            .iter_mut()
            .find(|e| e.phase.registration() == Some(key))
            .map(|e| &mut e.phase)
            .ok_or(NoSuchOperation)
    }

    fn stop(&mut self, id: i64, target: i64, method: Methods) -> Result<Outcome, Denial> {
        if self.held_floor.methods != Methods::Both && self.held_floor.methods != method {
            return Err(Forbidden);
        }
        if id == target || !(1..=i64::from(i32::MAX)).contains(&target) {
            return Err(InvalidMessageId);
        }
        self.reserve_id(id)?;
        let attempts = self
            .entries
            .iter()
            .filter(|e| matches!(e.phase, Phase::Control(_)))
            .count();
        if attempts >= self.held_floor.max_cancels_per_window {
            return Err(RateLimited);
        }
        // Charge a well-formed control before lookup, even on a miss or a
        // protected target. Retire the control and the target independently.
        self.entries.push(Entry {
            id,
            phase: Phase::Control(self.last_now),
        });
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == target)
            .ok_or(NoSuchOperation)?;
        let key = match entry.phase {
            Phase::Pending(_, Operation::Protected) | Phase::Control(_) => {
                return Err(CannotCancel)
            }
            Phase::Pending(key, _) => key,
            Phase::Committing(_) | Phase::Completed(_) => return Err(TooLate),
        };
        entry.phase = Phase::Completed(self.last_now);
        Ok(if method == Methods::Abandon {
            Outcome::Abandoned(key)
        } else {
            Outcome::Canceled(key)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    #[derive(PartialEq, Eq)]
    struct Pin(u8);

    impl DnDigest for Pin {
        fn zero() -> Self {
            Self(0)
        }

        fn digest(bytes: &[u8]) -> Self {
            Self(if bytes.is_empty() { 1 } else { 2 })
        }
    }

    type Guard = LdapAbandonCancelBindGuard<Pin>;
    const BIND: Binding<Pin> = Binding {
        tenant_id: 7,
        bind_dn_hash: Pin(2),
        generation: Generation(3),
        session_id: 11,
    };
    const USER: Actor<'static> = Actor {
        id: 5,
        domain: Some(7),
        generation: Generation(3),
        direct: true,
        admin: None,
    };
    const POLICY: Policy = Policy {
        max_pending: 4,
        max_cancels_per_window: 6,
        window_seconds: 10,
        methods: Methods::Both,
    };
    const LIVE: Live<'static, Pin> = Live {
        binding: &BIND,
        state: State::Active,
        quarantined: false,
        policy: POLICY,
    };

    fn admin() -> Admin<'static> {
        static SECURITY: LazyLock<BTreeSet<String>> =
            LazyLock::new(|| BTreeSet::from(["security".into()]));
        static GRANT: LazyLock<BTreeSet<String>> =
            LazyLock::new(|| BTreeSet::from([WRITE.into(), "users.read".into()]));
        Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&SECURITY),
            permissions: &GRANT,
        }
    }

    fn guard() -> Guard {
        Guard::bind(BIND, USER, POLICY).unwrap()
    }

    fn request(action: Action) -> Request<'static, Pin> {
        Request {
            binding: &BIND,
            action,
        }
    }

    fn registration(message_id: i64, operation: Operation) -> Action {
        Action::Register {
            message_id,
            operation,
        }
    }

    fn cancel(message_id: i64, target: i64) -> Action {
        Action::Cancel { message_id, target }
    }

    fn abandon(message_id: i64, target: i64) -> Action {
        Action::Abandon { message_id, target }
    }

    fn run(g: &mut Guard, action: Action, now: i64) -> Result<Outcome, Denial> {
        g.admit_as(request(action), LIVE, || Some(USER), now)
    }

    fn start(g: &mut Guard, id: i64, op: Operation, now: i64) -> Registration {
        let Ok(Outcome::Registered(key)) = run(g, registration(id, op), now) else {
            panic!("registration refused")
        };
        key
    }

    #[test]
    fn rejects_invalid_pins_and_requires_the_same_direct_user() {
        for bad in [
            Binding {
                generation: Generation(0),
                ..BIND
            },
            Binding {
                session_id: 0,
                ..BIND
            },
            Binding {
                tenant_id: 0,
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
        let mut g = guard();
        let key = start(&mut g, 1, Operation::Search, 0);
        for bad in [
            Actor { id: 0, ..USER },
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                generation: Generation(0),
                ..USER
            },
            Actor {
                generation: Generation(4),
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            assert!(matches!(Guard::bind(BIND, bad, POLICY), Err(Forbidden)));
            assert_eq!(
                g.admit_as(request(cancel(2, 1)), LIVE, || Some(bad), 0)
                    .err(),
                Some(Forbidden)
            );
        }
        for actor in [
            None,
            Some(Actor { id: 6, ..USER }),
            Some(Actor {
                admin: Some(admin()),
                ..USER
            }),
        ] {
            assert_eq!(
                g.admit_as(request(cancel(2, 1)), LIVE, || actor, 0).err(),
                Some(Forbidden)
            );
        }
        assert!(run(&mut g, cancel(2, 1), 0) == Ok(Outcome::Canceled(key)));
    }

    #[test]
    fn foreign_bindings_neither_set_nor_read_latches() {
        let mut g = guard();
        for foreign in [
            Binding {
                generation: Generation(4),
                ..BIND
            },
            Binding {
                session_id: 12,
                ..BIND
            },
            Binding {
                tenant_id: 8,
                ..BIND
            },
            Binding {
                bind_dn_hash: Pin(3),
                ..BIND
            },
        ] {
            let req = Request {
                binding: &foreign,
                action: cancel(2, 1),
            };
            let live = Live {
                state: State::Aborted,
                quarantined: true,
                ..LIVE
            };
            assert_eq!(
                g.admit_as(req, live, || panic!(), 0).err(),
                Some(BindingMismatch)
            );
            let live = Live {
                binding: &foreign,
                state: State::Aborted,
                ..LIVE
            };
            assert_eq!(
                g.admit_as(request(cancel(2, 1)), live, || panic!(), 0)
                    .err(),
                Some(BindingMismatch)
            );
            assert_eq!(g.observe(&BIND, State::Active), Ok(()));
        }
        let foreign = Binding {
            session_id: 12,
            ..BIND
        };
        assert_eq!(g.observe(&BIND, State::Revoked), Err(Revoked));
        assert_eq!(g.observe(&foreign, State::Aborted), Err(BindingMismatch));
        let req = Request {
            binding: &foreign,
            action: abandon(2, 1),
        };
        assert_eq!(
            g.admit_as(req, LIVE, || panic!(), 0).err(),
            Some(BindingMismatch)
        );
        assert_eq!(g.observe(&BIND, State::Active), Err(Revoked));
    }

    #[test]
    fn terminal_evidence_upgrades_without_authority_policy_or_clock() {
        let mut g = guard();
        for (state, denial) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Revoked, Aborted),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let live = Live {
                state,
                quarantined: true,
                policy: Policy {
                    max_pending: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.admit_as(request(cancel(0, 0)), live, || panic!(), i64::MAX)
                    .err(),
                Some(denial)
            );
            assert_eq!(g.observe(&BIND, State::Active), Err(denial));
        }
    }

    #[test]
    fn exact_security_catalog_including_full_subset() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
        let permissions = security.into_iter().map(String::from).collect();
        let actor = Actor {
            admin: Some(Admin {
                permissions: &permissions,
                ..admin()
            }),
            ..USER
        };
        assert!(Guard::bind(BIND, actor, POLICY).is_ok());
    }

    #[test]
    fn administrative_mode_rechecks_one_tenant_role_before_quarantine_and_inventory() {
        let actor = Actor {
            admin: Some(admin()),
            ..USER
        };
        let mut g = Guard::bind(BIND, actor, POLICY).unwrap();
        let action = registration(1, Operation::Compare);
        assert!(g.admit_as(request(action), LIVE, || Some(actor), 0).is_ok());
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        let impersonate = BTreeSet::from([WRITE.into(), "users.impersonate".into()]);
        let unrelated = BTreeSet::from([WRITE.into(), "users.create".into()]);
        let missing = BTreeSet::from(["users.read".into()]);
        for grant in [
            None,
            Some(Admin { id: 6, ..admin() }),
            Some(Admin {
                generation: Generation(0),
                ..admin()
            }),
            Some(Admin {
                roles: 0,
                ..admin()
            }),
            Some(Admin {
                roles: 2,
                ..admin()
            }),
            Some(Admin {
                admin_scope: None,
                ..admin()
            }),
            Some(Admin {
                admin_scope: Some(8),
                ..admin()
            }),
            Some(Admin {
                global: true,
                ..admin()
            }),
            Some(Admin {
                unconfined: false,
                ..admin()
            }),
            Some(Admin {
                classes: None,
                ..admin()
            }),
            Some(Admin {
                classes: Some(&wrong),
                ..admin()
            }),
            Some(Admin {
                classes: Some(&mixed),
                ..admin()
            }),
            Some(Admin {
                permissions: &impersonate,
                ..admin()
            }),
            Some(Admin {
                permissions: &unrelated,
                ..admin()
            }),
            Some(Admin {
                permissions: &missing,
                ..admin()
            }),
        ] {
            let bad = Actor {
                admin: grant,
                ..USER
            };
            for quarantined in [true, false] {
                let live = Live {
                    quarantined,
                    policy: Policy {
                        max_pending: 0,
                        ..POLICY
                    },
                    ..LIVE
                };
                assert_eq!(
                    g.admit_as(request(cancel(2, 1)), live, || Some(bad), -1)
                        .err(),
                    Some(Forbidden)
                );
            }
            assert_eq!(
                g.admit_as(request(cancel(2, 1)), LIVE, || Some(bad), 0)
                    .err(),
                Some(Forbidden)
            );
        }
        let live = Live {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            g.admit_as(request(cancel(2, 1)), live, || Some(actor), 0)
                .err(),
            Some(Quarantined)
        );
        assert!(matches!(
            g.admit_as(request(cancel(2, 1)), LIVE, || Some(actor), 0),
            Ok(Outcome::Canceled(_))
        ));
    }

    #[test]
    fn message_ids_share_one_positive_bounded_namespace() {
        let mut g = guard();
        let max = i64::from(i32::MAX);
        for id in [i64::MIN, -1, 0, max + 1, i64::MAX] {
            for action in [
                registration(id, Operation::Search),
                cancel(id, 1),
                abandon(1, id),
            ] {
                assert_eq!(run(&mut g, action, 0).err(), Some(InvalidMessageId));
            }
        }
        assert_eq!(run(&mut g, cancel(1, 1), 0).err(), Some(InvalidMessageId));
        assert!(g.entries.is_empty());
        let first = start(&mut g, max, Operation::Compare, 0);
        let other = start(&mut g, 1, Operation::Search, 0);
        assert_eq!(run(&mut g, cancel(1, max), 10).err(), Some(Replay));
        assert_eq!(
            run(&mut g, registration(max, Operation::Search), 10).err(),
            Some(Replay)
        );
        assert!(run(&mut g, abandon(2, max), 11) == Ok(Outcome::Abandoned(first)));
        for id in [2, max] {
            assert_eq!(
                run(&mut g, registration(id, Operation::Search), 20).err(),
                Some(Replay)
            );
            assert_eq!(run(&mut g, cancel(id, 1), 20).err(), Some(Replay));
        }
        assert_eq!(run(&mut g, cancel(3, max), 20).err(), Some(TooLate));
        let reused = start(&mut g, max, Operation::Write, 21);
        assert!(first != reused);
        assert_eq!(
            run(&mut g, Action::Complete(first), 21).err(),
            Some(NoSuchOperation)
        );
        assert!(run(&mut g, cancel(2, 1), 21) == Ok(Outcome::Canceled(other)));
        assert!(run(&mut g, cancel(4, max), 21) == Ok(Outcome::Canceled(reused)));
        assert_eq!(
            run(&mut g, Action::BeginCommit(reused), 21).err(),
            Some(NoSuchOperation)
        );
    }

    #[test]
    fn parallel_sessions_and_control_misses_are_isolated() {
        let mut a = guard();
        let other = Binding {
            session_id: 12,
            ..BIND
        };
        let mut b = Guard::bind(
            Binding {
                session_id: 12,
                ..BIND
            },
            USER,
            POLICY,
        )
        .unwrap();
        let key = start(&mut a, 1, Operation::Write, 0);
        let mut second = |action| {
            b.admit_as(
                Request {
                    binding: &other,
                    action,
                },
                Live {
                    binding: &other,
                    ..LIVE
                },
                || Some(USER),
                0,
            )
        };
        assert!(second(registration(1, Operation::Write)).is_ok());
        assert_eq!(
            second(Action::BeginCommit(key)).err(),
            Some(NoSuchOperation)
        );
        assert_eq!(second(Action::Complete(key)).err(), Some(NoSuchOperation));
        assert!(matches!(second(cancel(2, 1)), Ok(Outcome::Canceled(_))));
        assert_eq!(run(&mut a, cancel(3, 99), 0).err(), Some(NoSuchOperation));
        assert_eq!(run(&mut a, cancel(3, 1), 0).err(), Some(Replay));
        assert_eq!(run(&mut a, cancel(4, 3), 0).err(), Some(CannotCancel));
        assert!(run(&mut a, cancel(2, 1), 0) == Ok(Outcome::Canceled(key)));
    }

    #[test]
    fn neither_method_can_interrupt_protected_or_committed_work() {
        let mut g = guard();
        let write = start(&mut g, 1, Operation::Write, 0);
        let protected = start(&mut g, 2, Operation::Protected, 0);
        assert!(matches!(
            run(&mut g, Action::BeginCommit(write), 1),
            Ok(Outcome::CommitAllowed)
        ));
        for action in [cancel(3, 1), abandon(4, 1)] {
            assert_eq!(run(&mut g, action, 20).err(), Some(TooLate));
        }
        for action in [cancel(5, 2), abandon(6, 2)] {
            assert_eq!(run(&mut g, action, 20).err(), Some(CannotCancel));
        }
        for key in [write, protected] {
            assert!(matches!(
                run(&mut g, Action::Complete(key), 21),
                Ok(Outcome::Completed)
            ));
        }
        assert_eq!(run(&mut g, cancel(7, 1), 21).err(), Some(TooLate));
        assert_eq!(
            run(&mut g, registration(1, Operation::Write), 30).err(),
            Some(Replay)
        );
        start(&mut g, 1, Operation::Write, 31);
    }

    const TIGHT: Policy = Policy {
        max_pending: 1,
        max_cancels_per_window: 1,
        window_seconds: 20,
        methods: Methods::Cancel,
    };

    #[test]
    fn stale_policy_cannot_refund_limits_shorten_window_or_enable_abandon() {
        let mut g = guard();
        let key = start(&mut g, 1, Operation::Search, 0);
        let extra = registration(2, Operation::Compare);
        let live = Live {
            policy: TIGHT,
            ..LIVE
        };
        assert_eq!(
            g.admit_as(request(extra), live, || Some(USER), 1).err(),
            Some(PendingLimit)
        );
        assert_eq!(run(&mut g, extra, 1).err(), Some(PendingLimit));
        assert_eq!(run(&mut g, abandon(2, 1), 1).err(), Some(Forbidden));
        assert!(run(&mut g, cancel(2, 1), 1) == Ok(Outcome::Canceled(key)));
        let next = start(&mut g, 3, Operation::Search, 2);
        assert_eq!(run(&mut g, extra, 20).err(), Some(Replay));
        assert_eq!(run(&mut g, cancel(4, 3), 20).err(), Some(RateLimited));
        assert!(run(&mut g, cancel(4, 3), 21) == Ok(Outcome::Canceled(next)));
        assert!(g.held_floor == TIGHT);
        assert_eq!(g.entries.len(), 2);
    }

    #[test]
    fn disjoint_intersection_rejected_before_floor_clock_and_reclamation() {
        let mut g = guard();
        let policy = Policy {
            methods: Methods::Abandon,
            ..POLICY
        };
        let live = Live { policy, ..LIVE };
        assert_eq!(
            g.admit_as(request(abandon(1, 2)), live, || Some(USER), 3)
                .err(),
            Some(NoSuchOperation)
        );
        let live = Live {
            policy: TIGHT,
            ..LIVE
        };
        assert_eq!(
            g.admit_as(request(cancel(2, 3)), live, || Some(USER), 100)
                .err(),
            Some(InvalidPolicy)
        );
        assert!(g.held_floor == policy);
        assert_eq!(g.last_now, 3);
        assert_eq!(g.entries.len(), 1);
        assert_eq!(run(&mut g, abandon(1, 2), 4).err(), Some(Replay));
        assert_eq!(run(&mut g, abandon(2, 3), 4).err(), Some(NoSuchOperation));
    }

    #[test]
    fn invalid_policy_or_time_cannot_poison_state() {
        let mut g = guard();
        assert_eq!(run(&mut g, cancel(1, 2), 2).err(), Some(NoSuchOperation));
        for policy in [
            Policy {
                max_pending: 0,
                ..TIGHT
            },
            Policy {
                max_pending: MAX_PENDING + 1,
                ..TIGHT
            },
            Policy {
                max_cancels_per_window: 0,
                ..TIGHT
            },
            Policy {
                max_cancels_per_window: MAX_CHARGES + 1,
                ..TIGHT
            },
            Policy {
                window_seconds: 0,
                ..TIGHT
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..TIGHT
            },
        ] {
            assert!(matches!(
                Guard::bind(BIND, USER, policy),
                Err(InvalidPolicy)
            ));
            let live = Live { policy, ..LIVE };
            assert_eq!(
                g.admit_as(request(cancel(2, 3)), live, || Some(USER), 100)
                    .err(),
                Some(InvalidPolicy)
            );
        }
        for now in [
            i64::MIN,
            -1,
            1,
            i64::MAX - TIGHT.window_seconds,
            i64::MAX - 1,
            i64::MAX,
        ] {
            let live = Live {
                policy: TIGHT,
                ..LIVE
            };
            assert_eq!(
                g.admit_as(request(cancel(2, 3)), live, || Some(USER), now)
                    .err(),
                Some(InvalidClock)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 2);
        assert_eq!(g.entries.len(), 1);
        assert_eq!(run(&mut g, abandon(1, 2), 3).err(), Some(Replay));
    }

    #[test]
    fn misses_and_protected_targets_share_a_rolling_budget_across_methods() {
        let policy = Policy {
            max_cancels_per_window: 2,
            ..POLICY
        };
        let mut g = Guard::bind(BIND, USER, policy).unwrap();
        let key = start(&mut g, 1, Operation::Search, 0);
        start(&mut g, 2, Operation::Protected, 0);
        assert_eq!(run(&mut g, abandon(3, 99), 0).err(), Some(NoSuchOperation));
        assert_eq!(run(&mut g, cancel(4, 2), 5).err(), Some(CannotCancel));
        assert_eq!(run(&mut g, cancel(5, 1), 9).err(), Some(RateLimited));
        assert_eq!(run(&mut g, abandon(4, 1), 10).err(), Some(Replay));
        assert_eq!(run(&mut g, cancel(3, 99), 10).err(), Some(NoSuchOperation));
        assert_eq!(run(&mut g, abandon(5, 1), 14).err(), Some(RateLimited));
        assert!(run(&mut g, abandon(4, 1), 15) == Ok(Outcome::Abandoned(key)));
    }

    #[test]
    fn full_history_fails_closed_and_reclaims_only_expired_ids() {
        let mut g = guard();
        let active = start(&mut g, 1, Operation::Search, 0);
        for n in 1..MAX_TRACKED {
            g.entries.push(Entry {
                id: i64::try_from(n).unwrap() + 1,
                phase: Phase::Completed(0),
            });
        }
        let action = cancel(5000, 1);
        assert_eq!(run(&mut g, action, 9).err(), Some(Unavailable));
        assert_eq!(g.entries.len(), MAX_TRACKED);
        assert!(run(&mut g, action, 10) == Ok(Outcome::Canceled(active)));
        assert_eq!(g.entries.len(), 2);
        g.serial = u64::MAX;
        assert_eq!(
            run(&mut g, registration(3, Operation::Write), 11).err(),
            Some(Unavailable)
        );
    }
}
