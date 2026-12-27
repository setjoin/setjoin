//! Opt-in TLS 1.3 KeyUpdate admission (RFC 8446 section 4.6.3).
//!
//! Keep one serialized Guard per listener generation across policy reloads.
//! Use the sealed principal adapter from [`crate::tls_compress_crime_ban_host!`]
//! for the operator responsible for the policy. Resolve all bindings locally.
//! Attach one Connection to each transport, including resumed connections.
//! Never reset it on a live stream. Report close_notify in either direction
//! and aborts immediately, even without a policy, message or clock.
//!
//! The transport authenticates and frames messages. Check in wire order before
//! changing keys. Send any owed reply before application data. Abort on denial,
//! failed transmission or loss of state. No session, peer or key data is needed.
#![forbid(unsafe_code)]

use std::collections::VecDeque;

pub use crate::tls_compress_crime_ban_guard::{Access, Binding, Evidence, Generation, Host, State};
pub use crate::tls_key_update_rate_guard::{
    KeyUpdate, Reply, State as Transport, MAX_KEY_UPDATES, MAX_WINDOW_SECS, TLS13,
};

pub const ALLOW_NOT_REQUESTED: u8 = 1;
pub const ALLOW_REQUESTED: u8 = 2;
const BOTH: u8 = ALLOW_NOT_REQUESTED | ALLOW_REQUESTED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Both directions, including replies, share this sliding budget.
    pub max_key_updates: usize,
    pub window_secs: i64,
    /// Minimum spacing between updates. Zero permits tied timestamps.
    pub min_cooldown_secs: i64,
    /// Nonempty mask of permitted inbound request_update values. Outbound
    /// replies must always use update_not_requested.
    pub allowed_inbound: u8,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_KEY_UPDATES).contains(&self.max_key_updates)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(0..=MAX_WINDOW_SECS).contains(&self.min_cooldown_secs)
            || self.allowed_inbound == 0
            || self.allowed_inbound & !BOTH != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_key_updates: self.max_key_updates.min(live.max_key_updates),
            window_secs: self.window_secs.max(live.window_secs),
            min_cooldown_secs: self.min_cooldown_secs.max(live.min_cooldown_secs),
            allowed_inbound: self.allowed_inbound & live.allowed_inbound,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub transport: Transport,
    /// Current local traffic epoch for this direction, initially zero.
    /// This is transport metadata, never a field from the wire.
    pub epoch: u64,
    /// Direction and the unmodified request_update octet.
    pub update: KeyUpdate,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub next_epoch: u64,
    /// Outstanding obligation after this update, including coalesced requests.
    pub reply: Reply,
}

/// Internal codes only. Give peers a uniform failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unknown,
    InvalidPolicy,
    InvalidClock,
    Closed,
    Aborted,
    Downgraded,
    UnexpectedMessage,
    InvalidRequestUpdate,
    RequestRejected,
    InvalidReply,
    EpochMismatch,
    EpochOverflow,
    Cooldown,
    KeyUpdateLimit,
    Unavailable,
}

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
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

fn require_direct_user(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    // The two sealed (actor, session generation) pairs must agree. The
    // listener generation belongs to a different lifetime.
    if !access.direct
        || access.domain != Some(tenant)
        || access.user.0 <= 0
        || access.user.1 == 0
        || access.user != access.admin
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(access, tenant)?;
    // The host supplies classes only when admin.sod_enforced(). A second
    // role could splice unconfined reach onto an OU-only writer.
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || !access.permissions.contains("security.write")
        || access.permissions.contains("users.impersonate")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct Guard<H> {
    host: H,
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, host: H, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            host,
            binding,
            terminal: None,
            held_floor: initial.validate()?,
            last_now: 0,
        })
    }

    /// Allocate exactly once when creating a transport. No listener-wide
    /// session inventory or peer-supplied lookup key is needed.
    pub fn connection(&self) -> Connection {
        Connection {
            binding: self.binding,
            terminal: None,
            read_epoch: 0,
            write_epoch: 0,
            pending: Reply::None,
            updates: VecDeque::new(),
        }
    }

    /// Clockless listener evidence. Stronger reasons supersede weaker ones
    /// regardless of delivery order. Success alone grants no admission.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply nondecreasing local seconds across the listener generation.
    pub fn check(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live,
        connection: &mut Connection,
        request: Request,
        now: i64,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding || connection.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.evidence)?;
        connection.observe(request.binding, request.transport)?;
        authorize(self.host.access(user, admin), self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Unknown),
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(floor.window_secs.max(floor.min_cooldown_secs))
                .is_none()
        {
            return Err(Denial::InvalidClock);
        }
        // Valid control-plane tightening survives even a refused peer update.
        self.held_floor = floor;
        self.last_now = now;
        connection
            .admit(request, floor, now)
            .inspect_err(|&reason| {
                connection.terminal = Some(reason);
            })
    }
}

/// Owned by a single transport. Keep closure, epoch and flood failures local
/// to this stream. Dropping the transport releases all its history.
pub struct Connection {
    binding: Binding,
    terminal: Option<Denial>,
    read_epoch: u64,
    write_epoch: u64,
    pending: Reply,
    updates: VecDeque<i64>,
}

impl Connection {
    /// Clockless transport evidence, including either side's close_notify.
    pub fn observe(&mut self, binding: Binding, transport: Transport) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match transport {
            Transport::Established(TLS13) | Transport::BeforeFinished => return Ok(()),
            Transport::CloseNotify => Denial::Closed,
            Transport::Aborted => Denial::Aborted,
            Transport::Established(_) | Transport::Downgraded | Transport::Tls12Renegotiation => {
                Denial::Downgraded
            }
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn admit(&mut self, request: Request, floor: Policy, now: i64) -> Result<Admission, Denial> {
        if matches!(request.transport, Transport::BeforeFinished) {
            return Err(Denial::UnexpectedMessage);
        }
        let (epoch, reply) = match request.update {
            KeyUpdate::Inbound(0) if floor.allowed_inbound & ALLOW_NOT_REQUESTED != 0 => {
                (&mut self.read_epoch, self.pending)
            }
            KeyUpdate::Inbound(1) if floor.allowed_inbound & ALLOW_REQUESTED != 0 => {
                (&mut self.read_epoch, Reply::UpdateNotRequested)
            }
            KeyUpdate::Inbound(0 | 1) => return Err(Denial::RequestRejected),
            KeyUpdate::Outbound(1) if self.pending != Reply::None => {
                return Err(Denial::InvalidReply)
            }
            KeyUpdate::Outbound(0 | 1) => (&mut self.write_epoch, Reply::None),
            _ => return Err(Denial::InvalidRequestUpdate),
        };
        if request.epoch != *epoch {
            return Err(Denial::EpochMismatch);
        }
        let next_epoch = epoch.checked_add(1).ok_or(Denial::EpochOverflow)?;
        record(&mut self.updates, floor, now)?;
        *epoch = next_epoch;
        self.pending = reply;
        Ok(Admission { next_epoch, reply })
    }
}

fn record(updates: &mut VecDeque<i64>, floor: Policy, now: i64) -> Result<(), Denial> {
    if let Some(&last) = updates.back() {
        if now.checked_sub(last).ok_or(Denial::InvalidClock)? < floor.min_cooldown_secs {
            return Err(Denial::Cooldown);
        }
    }
    // The Nth most recent timestamp suffices for (now - window, now].
    let cutoff = now
        .checked_sub(floor.window_secs)
        .ok_or(Denial::InvalidClock)?;
    if let Some(index) = updates.len().checked_sub(floor.max_key_updates) {
        if *updates.get(index).ok_or(Denial::Unavailable)? > cutoff {
            return Err(Denial::KeyUpdateLimit);
        }
    }

    // A later tightening may lengthen the window. Reclaim only samples
    // outside every possible window or older than the tightest count cap.
    let expired = now
        .checked_sub(MAX_WINDOW_SECS)
        .ok_or(Denial::InvalidClock)?;
    while updates.front().is_some_and(|&t| t <= expired) || updates.len() >= floor.max_key_updates {
        updates.pop_front();
    }
    updates.try_reserve(1).map_err(|_| Denial::Unavailable)?;
    updates.push_back(now);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::KeyUpdate::{Inbound, Outbound};
    use super::*;
    use std::{collections::BTreeSet, sync::LazyLock};

    const LOCAL: Binding = Binding {
        tenant_id: 7,
        listener_id: 42,
        generation: Generation(3),
    };
    const BASE: Policy = Policy {
        max_key_updates: 4,
        window_secs: 5,
        min_cooldown_secs: 0,
        allowed_inbound: BOTH,
    };
    const STRICT: Policy = Policy {
        max_key_updates: 2,
        window_secs: 15,
        min_cooldown_secs: 3,
        allowed_inbound: ALLOW_NOT_REQUESTED,
    };
    const INVALID: Policy = Policy {
        window_secs: 0,
        ..STRICT
    };
    const OPEN: Transport = Transport::Established(TLS13);

    struct TestHost;

    impl Host for TestHost {
        type User = ();
        type Admin = Access<'static>;

        fn access<'a>(&self, _: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn admin() -> Access<'static> {
        static SECURITY: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security"]));
        static WRITE: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (9, 11),
            admin: (9, 11),
            domain: Some(LOCAL.tenant_id),
            direct: true,
            admin_scope: Some(LOCAL.tenant_id),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&SECURITY),
            permissions: &WRITE,
        }
    }

    fn live(policy: Policy) -> Live {
        Live {
            binding: LOCAL,
            evidence: Evidence::default(),
            state: State::Active,
            policy,
        }
    }

    fn request(update: KeyUpdate, epoch: u64) -> Request {
        Request {
            binding: LOCAL,
            transport: OPEN,
            update,
            epoch,
        }
    }

    fn setup() -> (Guard<TestHost>, Connection) {
        let guard = Guard::new(LOCAL, TestHost, BASE).unwrap();
        let connection = guard.connection();
        (guard, connection)
    }

    fn check(
        g: &mut Guard<TestHost>,
        c: &mut Connection,
        policy: Policy,
        update: KeyUpdate,
        epoch: u64,
        now: i64,
    ) -> Result<Admission, Denial> {
        g.check(&(), &admin(), live(policy), c, request(update, epoch), now)
    }

    #[test]
    fn all_bindings_precede_observation_and_latch_reads() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..LOCAL
            },
            Binding {
                tenant_id: 0,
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
            assert!(matches!(
                Guard::new(binding, TestHost, BASE),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut current = live(INVALID);
        current.state = State::Quarantined;
        current.evidence.legal_hold = true;
        let mut req = request(Inbound(0), 0);
        req.transport = Transport::CloseNotify;
        for binding in [
            Binding {
                tenant_id: 8,
                ..LOCAL
            },
            Binding {
                listener_id: 43,
                ..LOCAL
            },
            Binding {
                generation: Generation(4),
                ..LOCAL
            },
        ] {
            let (mut g, mut c) = setup();
            let mut other = Guard::new(binding, TestHost, BASE).unwrap().connection();
            for latched in [false, true] {
                if latched {
                    let evidence = Evidence {
                        revoked: true,
                        ..Evidence::default()
                    };
                    assert_eq!(g.observe(LOCAL, evidence), Err(Denial::Revoked));
                    assert_eq!(c.observe(LOCAL, Transport::Aborted), Err(Denial::Aborted));
                }
                let mismatch = Err(Denial::BindingMismatch);
                assert_eq!(g.observe(binding, current.evidence), mismatch);
                assert_eq!(c.observe(binding, OPEN), mismatch);
                assert_eq!(
                    g.check(
                        &(),
                        &admin(),
                        current,
                        &mut c,
                        Request { binding, ..req },
                        -1
                    ),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(
                    g.check(&(), &admin(), Live { binding, ..current }, &mut c, req, -1),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(
                    g.check(&(), &admin(), current, &mut other, req, -1),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(g.terminal, latched.then_some(Denial::Revoked));
                assert_eq!(c.terminal, latched.then_some(Denial::Aborted));
                assert_eq!(other.terminal, None);
            }
        }
    }

    #[test]
    fn clockless_evidence_escalates_even_before_rbac_and_never_downgrades() {
        let (mut g, mut c) = setup();
        let empty = Evidence::default();
        let bad = Access {
            direct: false,
            ..admin()
        };
        for (evidence, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..empty
                },
                Denial::Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    ..empty
                },
                Denial::Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..empty
                },
                Denial::Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..empty
                },
                Denial::Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..empty
                },
                Denial::Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..empty
                },
                Denial::LegalHold,
            ),
        ] {
            let current = Live {
                evidence,
                ..live(INVALID)
            };
            assert_eq!(
                g.check(
                    &(),
                    &bad,
                    current,
                    &mut c,
                    request(Inbound(255), 0),
                    i64::MAX
                ),
                Err(reason)
            );
            assert_eq!(g.observe(LOCAL, empty), Err(reason));
            assert_eq!(check(&mut g, &mut c, BASE, Inbound(0), 0, 0), Err(reason));
        }
        let (mut g, _) = setup();
        for evidence in [
            Evidence {
                compromised: true,
                ..empty
            },
            Evidence {
                revoked: true,
                ..empty
            },
        ] {
            assert_eq!(g.observe(LOCAL, evidence), Err(Denial::Compromised));
        }
    }

    #[test]
    fn direct_scoped_operator_precedes_state_policy_clock_and_usage() {
        let (mut g, mut c) = setup();
        let good = admin();
        let req = request(Inbound(2), 9);
        for denied in [
            Access {
                direct: false,
                ..good
            },
            Access {
                user: (0, 11),
                admin: (0, 11),
                ..good
            },
            Access {
                user: (9, 0),
                admin: (9, 0),
                ..good
            },
            Access {
                admin: (9, 3),
                ..good
            },
            Access {
                admin: (8, 11),
                ..good
            },
            Access {
                domain: None,
                ..good
            },
            Access {
                domain: Some(8),
                ..good
            },
            Access {
                admin_scope: None,
                ..good
            },
            Access {
                admin_scope: Some(8),
                ..good
            },
            Access { roles: 0, ..good },
            Access { roles: 2, ..good },
            Access {
                unconfined: false,
                ..good
            },
            Access {
                global_any: true,
                ..good
            },
            Access {
                classes: None,
                ..good
            },
        ] {
            for state in [State::Quarantined, State::Unknown, State::Active] {
                let current = Live {
                    state,
                    ..live(INVALID)
                };
                assert_eq!(
                    g.check(&(), &denied, current, &mut c, req, -1),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(
                g.check(&(), &denied, live(STRICT), &mut c, req, 99),
                Err(Denial::Forbidden)
            );
        }
        for (state, reason) in [
            (State::Quarantined, Denial::Quarantined),
            (State::Unknown, Denial::Unknown),
        ] {
            let current = Live {
                state,
                ..live(INVALID)
            };
            assert_eq!(g.check(&(), &good, current, &mut c, req, -1), Err(reason));
        }
        assert_eq!((g.last_now, g.held_floor), (0, BASE));
        assert_ne!(good.user.1, LOCAL.generation.0);
        assert!(check(&mut g, &mut c, BASE, Inbound(1), 0, 0).is_ok());
    }

    #[test]
    fn exact_security_catalog_and_subset() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(security, names(SECURITY_PERMISSIONS));
        let tenant = LOCAL.tenant_id;
        assert_eq!(
            authorize(
                Access {
                    permissions: &security,
                    ..admin()
                },
                tenant
            ),
            Ok(())
        );
        for permissions in [
            names(&["users.read"]),
            names(&["security.write", "users.impersonate"]),
            names(&["security.write", "security.read"]),
            names(&["security.write", "audit.read"]),
            names(&["security.write", "*"]),
        ] {
            assert_eq!(
                authorize(
                    Access {
                        permissions: &permissions,
                        ..admin()
                    },
                    tenant
                ),
                Err(Denial::Forbidden)
            );
        }
        for classes in [
            names(&[]),
            names(&["audit"]),
            names(&["security", "system"]),
        ] {
            assert_eq!(
                authorize(
                    Access {
                        classes: Some(&classes),
                        ..admin()
                    },
                    tenant
                ),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn close_and_transport_failures_are_permanent_and_connection_local() {
        let (mut g, mut healthy) = setup();
        for (transport, reason) in [
            (Transport::CloseNotify, Denial::Closed),
            (Transport::Aborted, Denial::Aborted),
            (Transport::Downgraded, Denial::Downgraded),
            (Transport::Tls12Renegotiation, Denial::Downgraded),
            (Transport::Established(0x0303), Denial::Downgraded),
            (Transport::Established(0x0305), Denial::Downgraded),
        ] {
            let mut c = g.connection();
            assert_eq!(c.observe(LOCAL, transport), Err(reason));
            assert_eq!(c.observe(LOCAL, OPEN), Err(reason));
            let mut c = g.connection();
            let req = Request {
                transport,
                ..request(Inbound(2), 0)
            };
            assert_eq!(
                g.check(&(), &admin(), live(INVALID), &mut c, req, -1),
                Err(reason)
            );
            for update in [Inbound(0), Outbound(1)] {
                assert_eq!(check(&mut g, &mut c, BASE, update, 0, 100), Err(reason));
            }
        }
        assert!(check(&mut g, &mut healthy, BASE, Inbound(0), 0, 0).is_ok());
    }

    #[test]
    fn early_and_malformed_updates_never_advance_or_request_a_reply() {
        for direction in [Inbound, Outbound] {
            let (mut g, mut c) = setup();
            let req = Request {
                transport: Transport::BeforeFinished,
                ..request(direction(0), 0)
            };
            assert_eq!(
                g.check(&(), &admin(), live(BASE), &mut c, req, 0),
                Err(Denial::UnexpectedMessage)
            );
            for octet in 2..=u8::MAX {
                let mut c = g.connection();
                assert_eq!(
                    check(&mut g, &mut c, BASE, direction(octet), 0, 0),
                    Err(Denial::InvalidRequestUpdate)
                );
                assert_eq!(c.observe(LOCAL, OPEN), Err(Denial::InvalidRequestUpdate));
                assert_eq!(
                    (c.read_epoch, c.write_epoch, c.pending),
                    (0, 0, Reply::None)
                );
                assert!(c.updates.is_empty());
            }
        }
    }

    #[test]
    fn independent_epochs_and_coalesced_reply_obligation_survive_window_expiry() {
        let (mut g, mut c) = setup();
        for (now, update, epoch, reply) in [
            (0, Outbound(1), 0, Reply::None),
            (0, Inbound(1), 0, Reply::UpdateNotRequested),
            (0, Inbound(1), 1, Reply::UpdateNotRequested),
            (0, Inbound(0), 2, Reply::UpdateNotRequested),
            (5, Outbound(0), 1, Reply::None),
            (5, Inbound(1), 3, Reply::UpdateNotRequested),
        ] {
            assert_eq!(
                check(&mut g, &mut c, BASE, update, epoch, now),
                Ok(Admission {
                    next_epoch: epoch + 1,
                    reply
                })
            );
        }
        assert_eq!(
            check(&mut g, &mut c, BASE, Outbound(1), 2, 50),
            Err(Denial::InvalidReply)
        );
        assert_eq!(
            (c.read_epoch, c.write_epoch, c.pending),
            (4, 2, Reply::UpdateNotRequested)
        );
    }

    #[test]
    fn epochs_cannot_replay_skip_or_wrap() {
        for update in [Inbound(0), Outbound(0)] {
            for bad_epoch in [0, 2, u64::MAX] {
                let (mut g, mut c) = setup();
                assert!(check(&mut g, &mut c, BASE, update, 0, 0).is_ok());
                assert_eq!(
                    check(&mut g, &mut c, BASE, update, bad_epoch, 10),
                    Err(Denial::EpochMismatch)
                );
                assert_eq!(
                    check(&mut g, &mut c, BASE, update, 1, 10),
                    Err(Denial::EpochMismatch)
                );
                assert_eq!(c.updates, [0]);
            }
            let (mut g, mut c) = setup();
            c.read_epoch = u64::MAX - 1;
            c.write_epoch = u64::MAX - 1;
            assert_eq!(
                check(&mut g, &mut c, BASE, update, u64::MAX - 1, 0),
                Ok(Admission {
                    next_epoch: u64::MAX,
                    reply: Reply::None
                })
            );
            assert_eq!(
                check(&mut g, &mut c, BASE, update, u64::MAX, 10),
                Err(Denial::EpochOverflow)
            );
            assert_eq!(c.observe(LOCAL, OPEN), Err(Denial::EpochOverflow));
            assert_eq!(c.updates, [0]);
        }
    }

    #[test]
    fn sliding_window_counts_both_directions_and_does_not_reset_at_a_boundary() {
        let (mut g, mut c) = setup();
        for (now, update, epoch) in [
            (0, Inbound(0), 0),
            (4, Outbound(1), 0),
            (4, Inbound(1), 1),
            (4, Outbound(0), 1),
            (5, Inbound(0), 2),
        ] {
            assert!(check(&mut g, &mut c, BASE, update, epoch, now).is_ok());
        }
        for now in [8, 100] {
            assert_eq!(
                check(&mut g, &mut c, BASE, Inbound(0), 3, now),
                Err(Denial::KeyUpdateLimit)
            );
        }
        assert_eq!(c.updates, [4, 4, 4, 5]);
        let mut other = g.connection();
        assert!(check(&mut g, &mut other, BASE, Inbound(0), 0, 8).is_ok());
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_even_after_a_denied_update() {
        let (mut g, mut c) = setup();
        let mut cooldown = g.connection();
        let mut rejected = g.connection();
        assert!(check(&mut g, &mut c, BASE, Inbound(0), 0, 0).is_ok());
        assert!(check(&mut g, &mut c, BASE, Inbound(0), 1, 5).is_ok());
        assert!(check(&mut g, &mut cooldown, BASE, Inbound(0), 0, 5).is_ok());
        assert_eq!(
            check(&mut g, &mut rejected, STRICT, Inbound(1), 0, 5),
            Err(Denial::RequestRejected)
        );
        assert_eq!(
            check(&mut g, &mut cooldown, BASE, Outbound(0), 0, 7),
            Err(Denial::Cooldown)
        );
        let mut fresh = g.connection();
        assert_eq!(
            check(&mut g, &mut fresh, BASE, Inbound(1), 0, 7),
            Err(Denial::RequestRejected)
        );
        // Both old samples count even though the shorter window expired.
        assert_eq!(
            check(&mut g, &mut c, BASE, Inbound(0), 2, 14),
            Err(Denial::KeyUpdateLimit)
        );
        assert_eq!(g.held_floor, STRICT);
        let mut fresh = g.connection();
        for (epoch, now) in [(0, 14), (1, 17), (2, 29)] {
            assert!(check(&mut g, &mut fresh, BASE, Inbound(0), epoch, now).is_ok());
        }
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_time_cannot_poison_state() {
        let (mut g, mut c) = setup();
        let held = Policy {
            allowed_inbound: ALLOW_REQUESTED,
            ..BASE
        };
        assert!(check(&mut g, &mut c, held, Inbound(1), 0, 5).is_ok());
        // Independently valid, but the intersection has no inbound octet.
        assert_eq!(STRICT.validate(), Ok(STRICT));
        assert_eq!(
            check(&mut g, &mut c, STRICT, Outbound(0), 0, 5000),
            Err(Denial::InvalidPolicy)
        );
        for policy in [
            INVALID,
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..BASE
            },
            Policy {
                max_key_updates: 0,
                ..BASE
            },
            Policy {
                max_key_updates: MAX_KEY_UPDATES + 1,
                ..BASE
            },
            Policy {
                min_cooldown_secs: -1,
                ..BASE
            },
            Policy {
                min_cooldown_secs: MAX_WINDOW_SECS + 1,
                ..BASE
            },
            Policy {
                allowed_inbound: 0,
                ..BASE
            },
            Policy {
                allowed_inbound: 0xff,
                ..BASE
            },
        ] {
            assert!(matches!(
                Guard::new(LOCAL, TestHost, policy),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(
                check(&mut g, &mut c, policy, Outbound(0), 0, 5000),
                Err(Denial::InvalidPolicy)
            );
        }
        let tighter = Policy {
            allowed_inbound: BOTH,
            ..STRICT
        };
        for now in [i64::MIN, -1, 4, i64::MAX - STRICT.window_secs + 1, i64::MAX] {
            assert_eq!(
                check(&mut g, &mut c, tighter, Outbound(0), 0, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!((g.held_floor, g.last_now), (held, 5));
        assert_eq!(
            (c.read_epoch, c.write_epoch, c.pending),
            (1, 0, Reply::UpdateNotRequested)
        );
        assert_eq!(c.updates, [5]);
        assert!(check(&mut g, &mut c, BASE, Outbound(0), 0, 5).is_ok());
    }

    #[test]
    fn bounded_history_reclaims_expired_samples_without_resetting_epochs() {
        let (mut g, mut c) = setup();
        for epoch in 0..100 {
            assert!(check(&mut g, &mut c, BASE, Inbound(0), epoch, 5 * epoch as i64).is_ok());
            assert!(c.updates.len() <= BASE.max_key_updates);
        }
        let now = 495 + MAX_WINDOW_SECS;
        assert!(check(&mut g, &mut c, BASE, Inbound(0), 100, now).is_ok());
        assert_eq!(c.updates, [now]);
        assert_eq!(c.read_epoch, 101);
    }
}
