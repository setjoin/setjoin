//! Process-local RFC 2177 admission. Share one Budget and ConnectionBudget
//! across listeners with the same policy. Keep one Guard per binding across
//! commands and connections, including between watches. Serialize host
//! observations, dispatch and cancellation, using one monotonic seconds clock.
//!
//! Acquire before subscribing or sending the continuation. Arm an absolute
//! timer, checkpoint before each push and on policy changes, and stop the
//! transport on failure or timeout. Finish with DONE or drop on disconnect.
//! Renewal requires a new IDLE command with fresh authority and a new digest.
#![forbid(unsafe_code)]

use crate::connection_budget::{ConnectionId, MAX_CONNECTIONS};
pub use crate::imap_search_cost_budget_guard::{Authority, Binding, Terminal};
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;

pub const MAX_IDLE_SECS: i64 = crate::idle_session_cap_guard::MAX_DWELL_MS / 1000;
type Digest = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Families {
    Both,
    V4,
    V6,
}

impl Families {
    fn allows(self, peer: IpAddr) -> bool {
        match self {
            Self::Both => true,
            Self::V4 => peer.is_ipv4(),
            Self::V6 => peer.is_ipv6(),
        }
    }
}

/// Listener-wide policy. User counts span mailboxes and generations within
/// a tenant. Peer counts span all users, including across tenants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_idle_secs: i64,
    pub max_per_user: usize,
    pub max_per_ip: usize,
    pub families: Families,
}

impl Policy {
    pub const MAX: Self = Self {
        max_idle_secs: MAX_IDLE_SECS,
        max_per_user: MAX_CONNECTIONS,
        max_per_ip: MAX_CONNECTIONS,
        families: Families::Both,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_idle_secs).contains(&self.max_idle_secs)
            || !(1..=ceiling.max_per_user).contains(&self.max_per_user)
            || !(1..=ceiling.max_per_ip).contains(&self.max_per_ip)
            || (ceiling.families != Families::Both && self.families != ceiling.families)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let families = match (self.families, live.families) {
            (Families::Both, f) | (f, Families::Both) => f,
            (a, b) if a == b => a,
            _ => return Err(Denial::InvalidPolicy),
        };
        Ok(Self {
            max_idle_secs: self.max_idle_secs.min(live.max_idle_secs),
            max_per_user: self.max_per_user.min(live.max_per_user),
            max_per_ip: self.max_per_ip.min(live.max_per_ip),
            families,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub eligible: bool,
    /// Current effective rights after negative ACLs.
    pub grant: Grant<'a>,
    pub policy: Policy,
}

/// Supply the accepted socket's address and listener-issued connection ID.
/// The command digest identifies one server-issued attempt across retries.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub connection: ConnectionId,
    pub peer: IpAddr,
    pub command_digest: [u8; 32],
}

/// Internal reasons only. Use a generic failure on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Terminal(Terminal),
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidPeer,
    InvalidDigest,
    AlreadyIdle,
    Replay,
    UserLimit,
    IpLimit,
    Capacity,
    Closed,
    TimedOut,
}

fn require_direct_user(authority: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    let Authority { user, mailbox, .. } = authority;
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

// PERM_CLASSES is private to admin-identity. The parity test checks all
// entries, including permissions shared across classes.
fn permission_classes(permission: &str) -> &'static [&'static str] {
    match permission {
        "users.read" | "exchange.assessment.read" => &["system", "security", "audit"],
        "compliance.read" => &["security", "audit"],
        "users.create"
        | "users.delete"
        | "domains.read"
        | "domains.write"
        | "queue.read"
        | "queue.write"
        | "backup.read"
        | "backup.write"
        | "system.config"
        | "system.upgrade"
        | "mail.pipeline"
        | "mail.offline_policy"
        | "reports.read"
        | "exchange.assessment.run"
        | "exchange.assessment.delete" => &["system"],
        "users.suspend"
        | "users.password_reset"
        | "roles.manage"
        | "security.write"
        | "mail.security"
        | "identity.write"
        | "mam.write"
        | "compliance.write"
        | "scope_sets.manage"
        | "approvals.view"
        | "approvals.manage"
        | "sharing.read"
        | "sharing.manage"
        | "access.policy_read"
        | "access.policy_write"
        | "exchange.assessment.decide"
        | "exchange.assessment.publish" => &["security"],
        "audit.read"
        | "audit.export"
        | "mam.read"
        | "exchange.assessment.attest"
        | "exchange.assessment.audit" => &["audit"],
        _ => &[],
    }
}

struct AdminFacts<'a> {
    actor: i64,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod_enforced: bool,
    classes: &'a BTreeSet<String>,
    permissions: &'a BTreeSet<String>,
}

impl AdminFacts<'_> {
    fn verify(&self, binding: Binding, forbidden: impl Fn(&str) -> bool) -> Result<(), Denial> {
        if self.actor != binding.user_id
            || self.generation != binding.generation
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || !self.sod_enforced
            || self.classes.len() != 1
            || !(1..=MAX_SCOPES).contains(&self.permissions.len())
            || self.permissions.iter().any(|key| {
                key.len() > MAX_SCOPE_BYTES
                    || key == "users.impersonate"
                    || forbidden(key)
                    || !permission_classes(key)
                        .iter()
                        .any(|class| self.classes.contains(*class))
            })
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

fn authorize(authority: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    require_direct_user(authority, binding)?;
    let Some(admin) = authority.admin else {
        return Ok(());
    };
    AdminFacts {
        actor: admin.actor().get(),
        generation: admin.generation(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        sod_enforced: admin.sod_enforced(),
        classes: admin.active_sod_classes(),
        permissions: admin.permissions(),
    }
    .verify(binding, |key| {
        admin.global_any(&[key]) || admin.refused_for_scope(&[key])
    })
}

pub struct Budget {
    ceiling: Policy,
    ledger: Mutex<Ledger>,
}

struct Ledger {
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry>,
}

// DONE and cancellation discard the socket details immediately. Retain
// only replay evidence through the maximum possible command lifetime.
struct Entry {
    binding: Binding,
    digest: Digest,
    start: i64,
    expires: i64,
    active: Option<Socket>,
}

#[derive(Clone, Copy)]
struct Socket {
    connection: ConnectionId,
    peer: IpAddr,
}

impl Ledger {
    fn advance(&mut self, live: Policy, now: i64) -> Result<i64, Denial> {
        let floor = self.held_floor.intersect(live)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now
            .checked_add(MAX_IDLE_SECS)
            .filter(|end| *end < i64::MAX)
            .ok_or(Denial::InvalidTime)?;

        // Commit valid evidence even when the ensuing admission is denied.
        // Re-evaluate every absolute deadline from its original start.
        let reduced = floor.max_per_user < self.held_floor.max_per_user
            || floor.max_per_ip < self.held_floor.max_per_ip;
        self.held_floor = floor;
        self.last_now = now;
        self.entries.retain_mut(|entry| {
            if entry.expires <= now {
                return false;
            }
            if let Some(socket) = entry.active {
                if !floor.families.allows(socket.peer)
                    || entry
                        .start
                        .checked_add(floor.max_idle_secs)
                        .is_none_or(|end| now >= end)
                {
                    entry.active = None;
                }
            }
            true
        });
        if reduced {
            self.enforce_caps()?;
        }
        Ok(expires)
    }

    // On a reduction, retain the oldest commands that fit both limits.
    // Temporary counters exist only during this pass. If we cannot count
    // safely, keep the tighter floor and close every active command.
    fn enforce_caps(&mut self) -> Result<(), Denial> {
        let active = self.entries.iter().filter(|e| e.active.is_some()).count();
        let mut users = HashMap::new();
        let mut peers = HashMap::new();
        if users.try_reserve(active).is_err() || peers.try_reserve(active).is_err() {
            for entry in &mut self.entries {
                entry.active = None;
            }
            return Err(Denial::Capacity);
        }
        for entry in &mut self.entries {
            let Some(socket) = entry.active else { continue };
            let key = (entry.binding.tenant_id, entry.binding.user_id);
            let user = users.entry(key).or_insert(0usize);
            let peer = peers.entry(socket.peer).or_insert(0usize);
            if *user >= self.held_floor.max_per_user || *peer >= self.held_floor.max_per_ip {
                entry.active = None;
                continue;
            }
            *user = user.checked_add(1).ok_or(Denial::Capacity)?;
            *peer = peer.checked_add(1).ok_or(Denial::Capacity)?;
        }
        Ok(())
    }

    fn capacity(&self, binding: Binding, socket: Socket) -> Result<(), Denial> {
        let mut users = 0usize;
        let mut peers = 0usize;
        for entry in &self.entries {
            let Some(other) = entry.active else { continue };
            if other.connection == socket.connection {
                return Err(Denial::AlreadyIdle);
            }
            if entry.binding.tenant_id == binding.tenant_id
                && entry.binding.user_id == binding.user_id
            {
                users = users.checked_add(1).ok_or(Denial::Capacity)?;
            }
            if other.peer == socket.peer {
                peers = peers.checked_add(1).ok_or(Denial::Capacity)?;
            }
        }
        if users >= self.held_floor.max_per_user {
            return Err(Denial::UserLimit);
        }
        if peers >= self.held_floor.max_per_ip {
            return Err(Denial::IpLimit);
        }
        Ok(())
    }
}

impl Budget {
    pub fn new(ceiling: Policy) -> Result<Self, Denial> {
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            ceiling,
            ledger: Mutex::new(Ledger {
                held_floor: ceiling,
                last_now: 0,
                entries: Vec::new(),
            }),
        })
    }

    pub fn bind(&self, binding: Binding, authority: &Authority<'_>) -> Result<Guard<'_>, Denial> {
        authorize(authority, binding)?;
        self.bind_verified(binding)
    }

    fn bind_verified(&self, binding: Binding) -> Result<Guard<'_>, Denial> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::AccessDenied);
        }
        Ok(Guard {
            budget: self,
            binding,
            terminal: None,
        })
    }
}

pub struct Guard<'a> {
    budget: &'a Budget,
    binding: Binding,
    terminal: Option<Terminal>,
}

#[must_use = "hold until DONE, timeout or disconnect"]
pub struct Lease<'a> {
    budget: &'a Budget,
    binding: Binding,
    digest: Digest,
    start: i64,
    deadline: i64,
}

impl Lease<'_> {
    /// Exclusive deadline in monotonic seconds. Rearm after each checkpoint.
    pub fn deadline(&self) -> i64 {
        self.deadline
    }

    fn matches(&self, entry: &Entry) -> bool {
        entry.binding == self.binding && entry.start == self.start && entry.digest == self.digest
    }

    /// Consume the unique command handle. Cleanup needs no clock or grant.
    pub fn done(self) {
        drop(self);
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Ok(mut ledger) = self.budget.ledger.lock() {
            if let Some(entry) = ledger.entries.iter_mut().find(|e| self.matches(e)) {
                entry.active = None;
            }
        }
    }
}

impl<'a> Guard<'a> {
    /// Trusted lifecycle input, including between IDLE commands. A matching
    /// terminal observation can only escalate and cancels all matching slots.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        let reason = if live.legal_hold {
            Some(Terminal::LegalHold)
        } else if live.immutable {
            Some(Terminal::Immutable)
        } else if live.locked {
            Some(Terminal::Locked)
        } else if live.compromised {
            Some(Terminal::Compromised)
        } else if live.revoked || matches!(live.grant, Grant::Revoked) {
            Some(Terminal::Revoked)
        } else {
            live.disabled.then_some(Terminal::Disabled)
        };
        self.terminal = self.terminal.max(reason);
        if let Some(why) = self.terminal {
            if let Ok(mut ledger) = self.budget.ledger.lock() {
                for entry in ledger
                    .entries
                    .iter_mut()
                    .filter(|e| e.binding == self.binding)
                {
                    entry.active = None;
                }
            }
            return Err(Denial::Terminal(why));
        }
        Ok(())
    }

    fn check(
        &mut self,
        binding: Binding,
        live: Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(std::sync::MutexGuard<'a, Ledger>, i64), Denial> {
        if binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        let Grant::Active(rights) = live.grant else {
            return Err(Denial::AccessDenied);
        };
        if !live.eligible
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
        {
            return Err(Denial::AccessDenied);
        }
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.budget.ceiling)?;
        let mut ledger = self.budget.ledger.lock().map_err(|_| Denial::Capacity)?;
        let expires = ledger.advance(live.policy, now)?;
        Ok((ledger, expires))
    }

    pub fn admit(
        &mut self,
        authority: &Authority<'_>,
        live: Snapshot<'_>,
        request: Request,
        now: i64,
    ) -> Result<Lease<'a>, Denial> {
        self.start(live, request, now, || authorize(authority, request.binding))
    }

    fn start(
        &mut self,
        live: Snapshot<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Lease<'a>, Denial> {
        let (mut ledger, expires) = self.check(request.binding, live, now, authorize)?;
        let peer = request.peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
            || !ledger.held_floor.families.allows(peer)
        {
            return Err(Denial::InvalidPeer);
        }
        let digest = Digest::new(request.command_digest.into());
        if digest == Digest::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if ledger
            .entries
            .iter()
            .any(|e| e.binding == self.binding && e.digest == digest)
        {
            return Err(Denial::Replay);
        }
        let socket = Socket {
            connection: request.connection,
            peer,
        };
        ledger.capacity(self.binding, socket)?;
        if ledger.entries.len() >= MAX_CONNECTIONS {
            return Err(Denial::Capacity);
        }
        let deadline = now
            .checked_add(ledger.held_floor.max_idle_secs)
            .ok_or(Denial::InvalidTime)?;
        ledger
            .entries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        ledger.entries.push(Entry {
            binding: self.binding,
            digest: digest.clone(),
            start: now,
            expires,
            active: Some(socket),
        });
        Ok(Lease {
            budget: self.budget,
            binding: self.binding,
            digest,
            start: now,
            deadline,
        })
    }

    pub fn checkpoint(
        &mut self,
        authority: &Authority<'_>,
        live: Snapshot<'_>,
        lease: &mut Lease<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.resume(live, lease, now, || authorize(authority, live.binding))
    }

    fn resume(
        &mut self,
        live: Snapshot<'_>,
        lease: &mut Lease<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !std::ptr::eq(self.budget, lease.budget) {
            return Err(Denial::AccessDenied);
        }
        let (ledger, _) = self.check(lease.binding, live, now, authorize)?;
        let entry = ledger
            .entries
            .iter()
            .find(|e| lease.matches(e))
            .ok_or(Denial::TimedOut)?;
        lease.deadline = entry
            .start
            .checked_add(ledger.held_floor.max_idle_secs)
            .ok_or(Denial::InvalidTime)?;
        if now >= lease.deadline {
            return Err(Denial::TimedOut);
        }
        entry.active.ok_or(Denial::Closed)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_budget::{self, ConnectionBudget};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_idle_secs: 60,
        max_per_user: 2,
        max_per_ip: 2,
        families: Families::Both,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        quarantined: false,
        eligible: true,
        grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
        policy: POLICY,
    };
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    fn requests() -> [Request; 3] {
        let mut connections = ConnectionBudget::new(connection_budget::Policy {
            max_connections: 3,
            max_per_user: 3,
            max_per_ip: 3,
            command_burst: 1,
            commands_per_second: 1,
            max_literal_bytes: 1,
            max_session_literal_bytes: 1,
            unauthenticated_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(60),
        })
        .unwrap();
        [1, 2, 3].map(|key| Request {
            binding: BINDING,
            connection: connections.open(PEER.into(), Duration::ZERO).unwrap(),
            peer: PEER.into(),
            command_digest: [key; 32],
        })
    }

    fn allow() -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn refuses_invalid_binding_and_foreign_observations_before_latches() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                mailbox_id: -1,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                budget.bind_verified(invalid).err(),
                Some(Denial::AccessDenied)
            );
        }
        let [request, ..] = requests();
        let held = Snapshot {
            legal_hold: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                mailbox_id: 9,
                ..BINDING
            },
            Binding {
                user_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut guard = budget.bind_verified(BINDING)?;
            let foreign = Request { binding, ..request };
            assert_eq!(
                guard.start(held, foreign, 0, allow).err(),
                Some(Denial::AccessDenied)
            );
            assert_eq!(
                guard.observe(Snapshot { binding, ..held }),
                Err(Denial::AccessDenied)
            );
            guard.observe(LIVE)?;
            let quarantined = Snapshot {
                quarantined: true,
                ..LIVE
            };
            assert_eq!(
                guard.start(quarantined, foreign, 0, allow).err(),
                Some(Denial::AccessDenied)
            );
            assert_eq!(
                guard.observe(held),
                Err(Denial::Terminal(Terminal::LegalHold))
            );
            assert_eq!(
                guard.start(LIVE, foreign, 0, allow).err(),
                Some(Denial::AccessDenied)
            );
            assert_eq!(
                guard.observe(Snapshot { binding, ..LIVE }),
                Err(Denial::AccessDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_terminal_evidence_escalates_and_cancels_only_its_binding() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let [a, b, ..] = requests();
        let mut guard = budget.bind_verified(BINDING)?;
        let binding = Binding {
            user_id: 8,
            ..BINDING
        };
        let mut other = budget.bind_verified(binding)?;
        let live = Snapshot { binding, ..LIVE };
        let _first = guard.start(LIVE, a, 1, allow)?;
        let mut second = other.start(live, Request { binding, ..b }, 1, allow)?;
        for (snapshot, why) in [
            (
                Snapshot {
                    disabled: true,
                    ..LIVE
                },
                Terminal::Disabled,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Terminal::Revoked,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..LIVE
                },
                Terminal::Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..LIVE
                },
                Terminal::Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..LIVE
                },
                Terminal::Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    revoked: true,
                    ..LIVE
                },
                Terminal::LegalHold,
            ),
        ] {
            let bad = Snapshot {
                policy: Policy {
                    max_idle_secs: 0,
                    ..POLICY
                },
                ..snapshot
            };
            assert_eq!(
                guard
                    .start(bad, a, i64::MAX, || Err(Denial::AccessDenied))
                    .err(),
                Some(Denial::Terminal(why))
            );
            assert_eq!(guard.observe(LIVE), Err(Denial::Terminal(why)));
        }
        other.resume(live, &mut second, 2, allow)?;
        let ledger = budget.ledger.lock().unwrap();
        assert_eq!(
            ledger.entries.iter().filter(|e| e.active.is_some()).count(),
            1
        );
        Ok(())
    }

    #[test]
    fn authority_precedes_quarantine_policy_time_and_replay() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let mut guard = budget.bind_verified(BINDING)?;
        let [a, ..] = requests();
        let mut lease = guard.start(LIVE, a, 0, allow)?;
        let quarantine = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for live in [
            LIVE,
            quarantine,
            Snapshot {
                policy: Policy {
                    max_per_ip: 0,
                    ..POLICY
                },
                ..LIVE
            },
        ] {
            for now in [0, -1, i64::MAX] {
                let deny = || Err(Denial::AccessDenied);
                assert_eq!(
                    guard.start(live, a, now, deny).err(),
                    Some(Denial::AccessDenied)
                );
                assert_eq!(
                    guard.resume(live, &mut lease, now, deny),
                    Err(Denial::AccessDenied)
                );
            }
        }
        for live in [
            Snapshot {
                eligible: false,
                ..quarantine
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read]),
                ..quarantine
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Lookup]),
                ..quarantine
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read; 12]),
                ..quarantine
            },
        ] {
            assert_eq!(
                guard.start(live, a, 1, allow).err(),
                Some(Denial::AccessDenied)
            );
        }
        assert_eq!(
            guard.resume(quarantine, &mut lease, 1, allow),
            Err(Denial::Quarantined)
        );
        guard.resume(LIVE, &mut lease, 1, allow)
    }

    #[test]
    fn tightened_limits_survive_denied_admission_and_stale_snapshots() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let [a, b, c] = requests();
        let mut guard = budget.bind_verified(BINDING)?;
        let mut lease = guard.start(LIVE, a, 10, allow)?;
        assert_eq!(lease.deadline(), 70);
        let tight = Policy {
            max_per_user: 1,
            max_per_ip: 1,
            max_idle_secs: 5,
            families: Families::V4,
        };
        assert_eq!(
            guard
                .start(
                    Snapshot {
                        policy: tight,
                        ..LIVE
                    },
                    b,
                    11,
                    allow
                )
                .err(),
            Some(Denial::UserLimit)
        );
        guard.resume(LIVE, &mut lease, 12, allow)?;
        assert_eq!(lease.deadline(), 15);
        let binding = Binding {
            mailbox_id: 9,
            generation: Generation(5),
            ..BINDING
        };
        let mut mailbox = budget.bind_verified(binding)?;
        assert_eq!(
            mailbox
                .start(
                    Snapshot { binding, ..LIVE },
                    Request {
                        binding,
                        peer: OTHER.into(),
                        ..b
                    },
                    12,
                    allow
                )
                .err(),
            Some(Denial::UserLimit)
        );

        let binding = Binding {
            user_id: 9,
            tenant_id: 8,
            ..BINDING
        };
        let mut other = budget.bind_verified(binding)?;
        let mapped = Request {
            binding,
            peer: PEER.to_ipv6_mapped().into(),
            ..c
        };
        let live = Snapshot { binding, ..LIVE };
        assert_eq!(
            other.start(live, mapped, 13, allow).err(),
            Some(Denial::IpLimit)
        );
        assert_eq!(
            other
                .start(
                    live,
                    Request {
                        peer: Ipv6Addr::LOCALHOST.into(),
                        ..mapped
                    },
                    13,
                    allow
                )
                .err(),
            Some(Denial::InvalidPeer)
        );
        let replacement = other.start(live, mapped, 15, allow)?;
        assert_eq!(replacement.deadline(), 20);
        assert_eq!(
            guard.resume(LIVE, &mut lease, 15, allow),
            Err(Denial::TimedOut)
        );
        assert_eq!(budget.ledger.lock().unwrap().held_floor, tight);
        Ok(())
    }

    #[test]
    fn tightening_retires_excess_watches_without_resurrecting_them() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let [a, b, c] = requests();
        let mut guard = budget.bind_verified(BINDING)?;
        let mut oldest = guard.start(LIVE, a, 0, allow)?;
        let mut same_user = guard.start(
            LIVE,
            Request {
                peer: OTHER.into(),
                ..b
            },
            1,
            allow,
        )?;
        let binding = Binding {
            user_id: 8,
            ..BINDING
        };
        let mut other = budget.bind_verified(binding)?;
        let live = Snapshot { binding, ..LIVE };
        let mut same_peer = other.start(live, Request { binding, ..c }, 2, allow)?;
        let policy = Policy {
            max_per_user: 1,
            max_per_ip: 1,
            ..POLICY
        };
        guard.resume(Snapshot { policy, ..LIVE }, &mut oldest, 3, allow)?;
        oldest.done();
        assert_eq!(
            guard.resume(LIVE, &mut same_user, 4, allow),
            Err(Denial::Closed)
        );
        assert_eq!(
            other.resume(live, &mut same_peer, 4, allow),
            Err(Denial::Closed)
        );
        assert_eq!(guard.start(LIVE, b, 4, allow).err(), Some(Denial::Replay));
        Ok(())
    }

    #[test]
    fn disjoint_or_invalid_updates_never_advance_time_sweep_or_tighten() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let mut guard = budget.bind_verified(BINDING)?;
        let [a, b, ..] = requests();
        let v4 = Policy {
            families: Families::V4,
            ..POLICY
        };
        let mut lease = guard.start(Snapshot { policy: v4, ..LIVE }, a, 10, allow)?;
        let tight = Policy {
            max_per_ip: 1,
            max_idle_secs: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                families: Families::V6,
                ..tight
            },
            Policy {
                max_per_user: 0,
                ..tight
            },
            Policy {
                max_per_ip: 0,
                ..tight
            },
            Policy {
                max_idle_secs: 0,
                ..tight
            },
            Policy {
                max_per_user: 3,
                ..tight
            },
            Policy {
                max_per_ip: usize::MAX,
                ..tight
            },
            Policy {
                max_idle_secs: i64::MAX,
                ..tight
            },
        ] {
            assert_eq!(
                guard
                    .start(Snapshot { policy, ..LIVE }, b, 5000, allow)
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX - MAX_IDLE_SECS, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                guard
                    .start(
                        Snapshot {
                            policy: tight,
                            ..LIVE
                        },
                        b,
                        now,
                        allow
                    )
                    .err(),
                Some(Denial::InvalidTime)
            );
        }
        {
            let ledger = budget.ledger.lock().unwrap();
            assert_eq!(
                (ledger.held_floor, ledger.last_now, ledger.entries.len()),
                (v4, 10, 1)
            );
        }
        guard.resume(LIVE, &mut lease, 11, allow)?;
        assert_eq!(guard.start(LIVE, a, 11, allow).err(), Some(Denial::Replay));
        guard.start(LIVE, b, 11, allow)?.done();
        Ok(())
    }

    #[test]
    fn done_and_disconnect_release_both_slots_but_cannot_replay_or_extend() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let mut guard = budget.bind_verified(BINDING)?;
        let [a, b, c] = requests();
        let mut lease = guard.start(LIVE, a, 0, allow)?;
        let renewal = Request {
            connection: a.connection,
            ..b
        };
        assert_eq!(
            guard.start(LIVE, renewal, 1, allow).err(),
            Some(Denial::AlreadyIdle)
        );
        guard.resume(LIVE, &mut lease, 59, allow)?;
        assert_eq!(lease.deadline(), 60);
        lease.done();
        assert_eq!(guard.start(LIVE, a, 59, allow).err(), Some(Denial::Replay));
        let renewed = guard.start(LIVE, renewal, 59, allow)?;
        assert_eq!(renewed.deadline(), 119);
        let peer = guard.start(LIVE, c, 59, allow)?;
        let fresh = Request {
            command_digest: [4; 32],
            ..b
        };
        assert_eq!(
            guard.start(LIVE, fresh, 59, allow).err(),
            Some(Denial::UserLimit)
        );
        drop(peer);
        guard.start(LIVE, fresh, 59, allow)?.done();
        renewed.done();
        assert!(budget
            .ledger
            .lock()
            .unwrap()
            .entries
            .iter()
            .all(|e| e.active.is_none()));
        Ok(())
    }

    #[test]
    fn replay_is_scoped_and_late_cleanup_cannot_release_a_replacement() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let mut guard = budget.bind_verified(BINDING)?;
        let [a, b, ..] = requests();
        let stale = guard.start(LIVE, a, 0, allow)?;
        let binding = Binding {
            user_id: 9,
            ..BINDING
        };
        let mut other = budget.bind_verified(binding)?;
        let copy = Request {
            binding,
            command_digest: a.command_digest,
            ..b
        };
        let live = Snapshot { binding, ..LIVE };
        other.start(live, copy, 0, allow)?.done();
        assert_eq!(
            guard.start(LIVE, a, MAX_IDLE_SECS - 1, allow).err(),
            Some(Denial::Replay)
        );
        let mut fresh = guard.start(LIVE, a, MAX_IDLE_SECS, allow)?;
        drop(stale);
        guard.resume(LIVE, &mut fresh, MAX_IDLE_SECS, allow)?;
        assert_eq!(budget.ledger.lock().unwrap().entries.len(), 1);
        Ok(())
    }

    #[test]
    fn rejects_invalid_peers_and_zero_digests_without_spending_slots() -> Result<(), Denial> {
        let budget = Budget::new(POLICY)?;
        let mut guard = budget.bind_verified(BINDING)?;
        let [a, ..] = requests();
        for peer in [
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv4Addr::BROADCAST.to_ipv6_mapped().into(),
            Ipv4Addr::new(224, 0, 0, 1).into(),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).into(),
        ] {
            let denied = guard.start(LIVE, Request { peer, ..a }, 0, allow).err();
            assert_eq!(format!("{denied:?}"), "Some(InvalidPeer)");
        }
        let zero = Request {
            command_digest: [0; 32],
            ..a
        };
        assert_eq!(
            guard.start(LIVE, zero, 0, allow).err(),
            Some(Denial::InvalidDigest)
        );
        assert!(budget.ledger.lock().unwrap().entries.is_empty());
        guard.start(LIVE, a, 0, allow)?.done();
        Ok(())
    }

    #[test]
    fn admin_must_have_one_unconfined_tenant_role_and_exact_sod() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let permissions = BTreeSet::from(["users.read".to_owned(), "users.suspend".to_owned()]);
        let admin = AdminFacts {
            actor: BINDING.user_id,
            generation: BINDING.generation,
            admin_scope: Some(BINDING.tenant_id),
            roles: 1,
            unconfined: true,
            sod_enforced: true,
            classes: &classes,
            permissions: &permissions,
        };
        assert_eq!(admin.verify(BINDING, |_| false), Ok(()));
        assert_eq!(
            admin.verify(BINDING, |key| key == "users.suspend"),
            Err(Denial::AccessDenied)
        );
        for invalid in [
            AdminFacts { actor: 9, ..admin },
            AdminFacts {
                generation: Generation(9),
                ..admin
            },
            AdminFacts {
                admin_scope: None,
                ..admin
            },
            AdminFacts {
                admin_scope: Some(9),
                ..admin
            },
            AdminFacts { roles: 0, ..admin },
            AdminFacts { roles: 2, ..admin },
            AdminFacts {
                unconfined: false,
                ..admin
            },
            AdminFacts {
                sod_enforced: false,
                ..admin
            },
            AdminFacts {
                classes: &mixed,
                ..admin
            },
        ] {
            assert_eq!(
                invalid.verify(BINDING, |_| false),
                Err(Denial::AccessDenied)
            );
        }
        for key in [
            "users.impersonate",
            "users.create",
            "users.read.more",
            "Users.read",
            "",
        ] {
            let permissions = BTreeSet::from([key.to_owned()]);
            let invalid = AdminFacts {
                permissions: &permissions,
                ..admin
            };
            assert_eq!(
                invalid.verify(BINDING, |_| false),
                Err(Denial::AccessDenied)
            );
        }
    }

    #[test]
    fn permission_classes_match_the_canonical_catalog() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let mut checked = 0;
        for line in table.lines().filter(|l| l.trim_start().starts_with("(\"")) {
            let (key, classes) = line.split_once(", &[").unwrap();
            let key = key.split('"').nth(1).unwrap();
            let classes: Vec<_> = classes.split('"').skip(1).step_by(2).collect();
            assert_eq!(permission_classes(key), classes);
            checked += 1;
        }
        assert_eq!(checked, 40);
    }
}
