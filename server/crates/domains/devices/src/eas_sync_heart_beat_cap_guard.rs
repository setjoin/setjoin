//! Admission for decoded ActiveSync Ping and long-poll Sync requests. Serialize
//! both commands across connections on one guard per authoritative binding.
//! Resolve omitted subscription fields and folder grants on the server. Bound
//! decoding separately. The host owns provisioning, cancellation on access
//! changes or timeout, and fresh authorization before delivering any data.
//! On restart, restore the effective floor and replay committed stops. If
//! replay history was lost, wait out the maximum heartbeat before reopening.
#![forbid(unsafe_code)]

pub use crate::eas_settings_dev_info_guard::{Binding, Device};
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS};
use sha2::{digest::CtOutput, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

// Match the Ping handler, FolderHierarchy IDs and the Ping wait budget.
const MAX_FOLDERS: usize = 100;
const MAX_ID_BYTES: usize = 256;
const MAX_POLLS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// A disconnect callback can outlive the guard that opened its wait.
static NEXT_POLL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Command {
    Ping,
    Sync,
}

/// Fixed diagnostic codes only. Never log requests, grants or operation keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidClock,
    InvalidHeartbeat,
    EmptySubscription,
    TooManyFolders,
    InvalidFolder,
    DuplicateFolder,
    InvalidOperation,
    Replay,
    ConcurrentLimit,
    Capacity,
}

/// Committed facts resolved independently of the client and its session.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub device: Device,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
}

/// Inclusive heartbeat bounds in seconds and shared limits for both commands.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_hb: u32,
    pub max_hb: u32,
    pub max_folders: usize,
    pub max_concurrent: usize,
}

impl Policy {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        // Validate the incoming policy itself before the floor can mask a
        // malformed ceiling. The two valid intervals must also overlap.
        if live.tenant_id != self.tenant_id
            || live.min_hb < MIN_HEARTBEAT_SECONDS
            || live.max_hb > MAX_HEARTBEAT_SECONDS
            || live.min_hb > live.max_hb
            || !(1..=MAX_FOLDERS).contains(&live.max_folders)
            || !(1..=MAX_POLLS).contains(&live.max_concurrent)
        {
            return Err(Denial::InvalidPolicy);
        }
        let min_hb = self.min_hb.max(live.min_hb);
        let max_hb = self.max_hb.min(live.max_hb);
        if min_hb > max_hb {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            min_hb,
            max_hb,
            max_folders: self.max_folders.min(live.max_folders),
            max_concurrent: self.max_concurrent.min(live.max_concurrent),
        })
    }
}

/// Fresh owner grant for this command. Project the authorized mailbox
/// inventory to at most 100 candidates before calling the guard.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding,
    pub command: Command,
    pub folder_ids: &'a [&'a str],
}

pub struct Access<'a> {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    direct: bool,
    admin: Option<&'a AdminPrincipal>,
    grant: Option<Grant<'a>>,
}

impl<'a> Access<'a> {
    /// Supply the live admin principal for administrative sessions. It can
    /// only restrict the direct owner's access. Missing grants fail closed.
    pub fn for_user(
        user: &UserPrincipal,
        admin: Option<&'a AdminPrincipal>,
        grant: Option<Grant<'a>>,
    ) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin,
            grant,
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, command: Command) -> Result<Grant<'a>, Denial> {
        self.require_direct_user(binding)?;
        if let Some(admin) = self.admin {
            // PERM_CLASSES maps mam.read exclusively to audit. A union of
            // roles cannot prove that this permission has tenant-wide reach.
            let classes = admin.active_sod_classes();
            if admin.actor() != self.actor
                || admin.generation() != self.generation
                || admin.enforced_domain_scope() != Some(binding.tenant_id)
                || admin.role_group_ids().len() != 1
                || !admin.is_unconfined()
                || !admin.has_permission("mam.read")
                || admin.global_any(&crate::MAM_READ)
                || admin.has_permission("users.impersonate")
                || !admin.sod_enforced()
                || classes.len() != 1
                || !classes.contains("audit")
            {
                return Err(Denial::Forbidden);
            }
        }
        self.grant
            .filter(|grant| grant.binding == binding && grant.command == command)
            .ok_or(Denial::Forbidden)
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub evidence: Evidence,
    pub policy: Policy,
    /// Nonzero server-issued operation digest, stable across retries.
    pub operation_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub command: Command,
    pub heartbeat_seconds: u32,
    /// All decoded IDs in wire order, before deduplication.
    pub folder_ids: &'a [&'a str],
}

// Opaque, case-sensitive FolderHierarchy IDs. Reject the synthetic root,
// whitespace, controls, format characters, fillers and variation selectors.
fn valid_folder(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id != "0" && !id.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

impl Request<'_> {
    fn validate(self, policy: Policy, grant: Grant<'_>) -> Result<(), Denial> {
        if !(policy.min_hb..=policy.max_hb).contains(&self.heartbeat_seconds) {
            return Err(Denial::InvalidHeartbeat);
        }
        if self.folder_ids.is_empty() {
            return Err(Denial::EmptySubscription);
        }
        if self.folder_ids.len() > policy.max_folders {
            return Err(Denial::TooManyFolders);
        }
        if self.folder_ids.len() > grant.folder_ids.len() || grant.folder_ids.len() > MAX_FOLDERS {
            return Err(Denial::Forbidden);
        }
        // One bounded table checks both membership and duplicate watches.
        let mut allowed = HashMap::new();
        allowed
            .try_reserve(grant.folder_ids.len())
            .map_err(|_| Denial::Capacity)?;
        for &id in grant.folder_ids {
            if !valid_folder(id) || allowed.insert(id, false).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        for &id in self.folder_ids {
            if !valid_folder(id) {
                return Err(Denial::InvalidFolder);
            }
            let seen = allowed.get_mut(id).ok_or(Denial::Forbidden)?;
            if *seen {
                return Err(Denial::DuplicateFolder);
            }
            *seen = true;
        }
        Ok(())
    }
}

/// Opaque server handle. Release only after the wait actually stops.
#[must_use]
pub struct Poll {
    binding: Binding,
    id: u64,
    deadline: i64,
}

impl Poll {
    pub fn deadline(&self) -> i64 {
        self.deadline
    }
}

struct Reservation {
    key: CtOutput<Sha256>,
    deadline: i64,
    active_id: Option<u64>,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    reservations: Vec<Reservation>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            held_floor: Policy {
                tenant_id: binding.tenant_id,
                min_hb: MIN_HEARTBEAT_SECONDS,
                max_hb: MAX_HEARTBEAT_SECONDS,
                max_folders: MAX_FOLDERS,
                max_concurrent: MAX_POLLS,
            },
            last_now: 0,
            reservations: Vec::new(),
        })
    }

    /// Feed committed events even without a clock or principal. Success only
    /// indicates absence of a permanent stop. Quarantine remains reversible.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        let device = evidence.device;
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        for (reason, present) in [
            (Denial::WipePending, wipe),
            (Denial::LegalHold, evidence.legal_hold),
            (Denial::Immutable, evidence.immutable),
            (Denial::Locked, evidence.locked),
            (Denial::Compromised, evidence.compromised),
            (Denial::Revoked, device.state == Some(State::Revoked)),
            (Denial::Disabled, evidence.disabled),
        ] {
            if present || self.closed == Some(reason) {
                self.closed = Some(reason);
                self.reservations.clear();
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Sample nondecreasing server Unix seconds under the same lock. A valid
    /// tighter floor persists even when the request exceeds the new limits.
    pub fn admit(
        &mut self,
        access: Access<'_>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Poll, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        let grant = access.authorize(self.binding, request.command)?;
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let policy = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let deadline = now
            .checked_add(i64::from(request.heartbeat_seconds))
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = policy;
        request.validate(policy, grant)?;
        let key = CtOutput::<Sha256>::new(live.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        self.reserve(key, now, deadline)
    }

    fn reserve(&mut self, key: CtOutput<Sha256>, now: i64, deadline: i64) -> Result<Poll, Denial> {
        // Released polls retain their replay keys until the original deadline.
        // A denied future sample must never evict a still-live key.
        let mut active = 0usize;
        let mut replay = false;
        let mut expired = false;
        for entry in &self.reservations {
            if entry.deadline <= now {
                expired = true;
                continue;
            }
            replay |= entry.key == key;
            if entry.active_id.is_some() {
                active = active.checked_add(1).ok_or(Denial::Capacity)?;
            }
        }
        if replay {
            return Err(Denial::Replay);
        }
        if active >= self.held_floor.max_concurrent {
            return Err(Denial::ConcurrentLimit);
        }
        if !expired {
            if self.reservations.len() >= MAX_POLLS {
                return Err(Denial::Capacity);
            }
            self.reservations
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
        }
        let id = NEXT_POLL_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Denial::Capacity)?;
        self.reservations.retain(|entry| entry.deadline > now);
        self.reservations.push(Reservation {
            key,
            deadline,
            active_id: Some(id),
        });
        self.last_now = now;
        Ok(Poll {
            binding: self.binding,
            id,
            deadline,
        })
    }

    /// Server-only cleanup for completion or disconnect. This grants no data
    /// access. A late callback cannot release a replacement poll.
    pub fn release(&mut self, poll: Poll) {
        if poll.binding == self.binding {
            if let Some(entry) = self
                .reservations
                .iter_mut()
                .find(|r| r.active_id == Some(poll.id))
            {
                entry.active_id = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        min_hb: 120,
        max_hb: 600,
        max_folders: 3,
        max_concurrent: 2,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            generation: Generation(5),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn live(key: u8) -> Live {
        Live {
            policy: POLICY,
            operation_sha256: [key; 32],
            evidence: Evidence {
                device: Device {
                    binding: binding(),
                    state: Some(State::Allowed),
                    remote_wipe: RemoteWipe::None,
                },
                legal_hold: false,
                immutable: false,
                locked: false,
                compromised: false,
                disabled: false,
            },
        }
    }

    fn request(command: Command) -> Request<'static> {
        Request {
            binding: binding(),
            command,
            heartbeat_seconds: 120,
            folder_ids: &["A"],
        }
    }

    fn access(command: Command) -> Access<'static> {
        let b = binding();
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            direct: true,
            admin: None,
            grant: Some(Grant {
                binding: b,
                command,
                folder_ids: &["A", "a", "B"],
            }),
        }
    }

    fn start(g: &mut Guard, facts: Live, req: Request<'_>, now: i64) -> Result<Poll, Denial> {
        g.admit(access(req.command), facts, req, now)
    }

    #[test]
    fn foreign_requests_and_evidence_neither_install_nor_disclose_stops() {
        let b = binding();
        assert_eq!(
            Guard::new(Binding {
                generation: Generation(0),
                ..b
            })
            .err(),
            Some(BindingMismatch)
        );
        assert_eq!(
            Guard::new(Binding { tenant_id: 0, ..b }).err(),
            Some(BindingMismatch)
        );
        let ping = request(Command::Ping);
        let mut wipe = live(1);
        wipe.evidence.device.remote_wipe = RemoteWipe::Pending;
        let mut quarantined = live(1);
        quarantined.evidence.device.state = Some(State::Quarantined);
        for foreign in [
            Binding { tenant_id: 9, ..b },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 9, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 3, 9).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(ActorId::new(9).unwrap(), 3, 4).unwrap(),
                ..b
            },
        ] {
            let mut g = guard();
            let req = Request {
                binding: foreign,
                ..ping
            };
            let mut other = wipe;
            other.evidence.device.binding = foreign;
            for facts in [wipe, quarantined] {
                assert_eq!(start(&mut g, facts, req, -1).err(), Some(BindingMismatch));
            }
            assert_eq!(start(&mut g, other, ping, -1).err(), Some(BindingMismatch));
            assert_eq!(g.observe(live(1).evidence), Ok(()));
            assert_eq!(g.observe(wipe.evidence), Err(WipePending));
            assert_eq!(g.observe(other.evidence), Err(BindingMismatch));
            assert_eq!(start(&mut g, live(1), req, 0).err(), Some(BindingMismatch));
        }
    }

    #[test]
    fn terminal_evidence_precedes_authority_and_only_upgrades() {
        let mut g = guard();
        let mut facts = live(0);
        facts.policy.max_concurrent = 0;
        let mut denied = access(Command::Sync);
        denied.direct = false;
        facts.evidence.disabled = true;
        assert_eq!(
            g.admit(denied, facts, request(Command::Ping), i64::MAX)
                .err(),
            Some(Disabled)
        );
        let mut e = facts.evidence;
        e.device.state = Some(State::Revoked);
        assert_eq!(g.observe(e), Err(Revoked));
        e.compromised = true;
        assert_eq!(g.observe(e), Err(Compromised));
        e.locked = true;
        assert_eq!(g.observe(e), Err(Locked));
        e.immutable = true;
        assert_eq!(g.observe(e), Err(Immutable));
        e.legal_hold = true;
        assert_eq!(g.observe(e), Err(LegalHold));
        assert_eq!(g.observe(live(1).evidence), Err(LegalHold));
        e.device.remote_wipe = RemoteWipe::Pending;
        assert_eq!(g.observe(e), Err(WipePending));
        assert_eq!(g.observe(facts.evidence), Err(WipePending));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn every_wipe_stage_supersedes_revocation_and_stops_waits() {
        for (state, remote_wipe) in [
            (State::Revoked, RemoteWipe::Pending),
            (State::Allowed, RemoteWipe::Acked),
            (State::Blocked, RemoteWipe::Wiped),
            (State::WipeRequested(None), RemoteWipe::None),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
            ),
            (State::WipeExecuted(WipeLevel::Device), RemoteWipe::None),
        ] {
            let mut g = guard();
            let req = request(Command::Sync);
            let _poll = start(&mut g, live(1), req, 3).unwrap();
            let mut e = live(2).evidence;
            e.device.state = Some(State::Revoked);
            assert_eq!(g.observe(e), Err(Revoked));
            assert!(g.reservations.is_empty());
            e.device.state = Some(state);
            e.device.remote_wipe = remote_wipe;
            assert_eq!(g.observe(e), Err(WipePending));
            assert_eq!(start(&mut g, live(2), req, -1).err(), Some(WipePending));
        }
    }

    #[test]
    fn direct_grant_required_before_quarantine_clock_policy_or_inventory() {
        let mut g = guard();
        let req = request(Command::Ping);
        let a = || access(Command::Ping);
        let mut facts = live(0);
        facts.policy.max_folders = 0;
        let mut wrong = a().grant.unwrap();
        wrong.binding.tenant_id = 7;
        for state in [State::Allowed, State::Quarantined] {
            facts.evidence.device.state = Some(state);
            for bad in [
                Access {
                    direct: false,
                    ..a()
                },
                Access {
                    domain_id: None,
                    ..a()
                },
                Access {
                    domain_id: Some(2),
                    ..a()
                },
                Access {
                    actor: ActorId::new(7).unwrap(),
                    ..a()
                },
                Access {
                    generation: Generation(0),
                    ..a()
                },
                Access {
                    generation: Generation(6),
                    ..a()
                },
                Access { grant: None, ..a() },
                Access {
                    grant: Some(wrong),
                    ..a()
                },
                access(Command::Sync),
            ] {
                assert_eq!(g.admit(bad, facts, req, -1).err(), Some(Forbidden));
            }
        }
        assert_eq!(start(&mut g, facts, req, -1).err(), Some(Quarantined));
        for state in [None, Some(State::Blocked)] {
            facts.evidence.device.state = state;
            assert_eq!(start(&mut g, facts, req, -1).err(), Some(DeviceNotAllowed));
        }
        assert!(start(&mut g, live(1), req, 0).is_ok());
    }

    #[test]
    fn both_commands_enforce_inclusive_wire_and_tenant_bounds() {
        for command in [Command::Ping, Command::Sync] {
            let mut g = guard();
            for heartbeat_seconds in [0, 119, 601, u32::MAX] {
                let req = Request {
                    heartbeat_seconds,
                    ..request(command)
                };
                assert_eq!(
                    start(&mut g, live(1), req, 10).err(),
                    Some(InvalidHeartbeat)
                );
            }
            for (key, heartbeat_seconds) in [(1, 120), (2, 600)] {
                let req = Request {
                    heartbeat_seconds,
                    ..request(command)
                };
                let poll = start(&mut g, live(key), req, 0).unwrap();
                assert_eq!(poll.deadline(), i64::from(heartbeat_seconds));
            }
            let mut g = guard();
            for (key, heartbeat_seconds) in [(1, MIN_HEARTBEAT_SECONDS), (2, MAX_HEARTBEAT_SECONDS)]
            {
                let req = Request {
                    heartbeat_seconds,
                    ..request(command)
                };
                let facts = Live {
                    policy: g.held_floor,
                    ..live(key)
                };
                assert!(start(&mut g, facts, req, 0).is_ok());
            }
        }
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening_even_after_denial() {
        let mut g = guard();
        let ping = request(Command::Ping);
        let tight = Policy {
            min_hb: 180,
            max_hb: 300,
            max_folders: 1,
            max_concurrent: 1,
            ..POLICY
        };
        let facts = Live {
            policy: tight,
            ..live(1)
        };
        assert_eq!(start(&mut g, facts, ping, 0).err(), Some(InvalidHeartbeat));
        let sync = Request {
            heartbeat_seconds: 180,
            ..request(Command::Sync)
        };
        for heartbeat_seconds in [179, 301] {
            let req = Request {
                heartbeat_seconds,
                ..sync
            };
            assert_eq!(start(&mut g, live(1), req, 0).err(), Some(InvalidHeartbeat));
        }
        let many = Request {
            folder_ids: &["A", "B"],
            ..sync
        };
        assert_eq!(start(&mut g, live(1), many, 0).err(), Some(TooManyFolders));
        let _poll = start(&mut g, live(1), sync, 0).unwrap();
        let second = Request {
            heartbeat_seconds: 300,
            ..ping
        };
        assert_eq!(
            start(&mut g, live(2), second, 1).err(),
            Some(ConcurrentLimit)
        );
        assert!(g.held_floor == tight);
        assert!(start(&mut g, live(2), second, 180).is_ok());
    }

    #[test]
    fn disjoint_intervals_are_atomic_and_touching_intervals_admit_one_value() {
        let mut g = guard();
        let req = request(Command::Ping);
        let _poll = start(&mut g, live(1), req, 3).unwrap();
        for (min_hb, max_hb) in [(60, 119), (601, 700)] {
            let policy = Policy {
                min_hb,
                max_hb,
                max_concurrent: 1,
                max_folders: 1,
                ..POLICY
            };
            let facts = Live { policy, ..live(2) };
            assert_eq!(start(&mut g, facts, req, 200).err(), Some(InvalidPolicy));
            assert!(g.held_floor == POLICY);
            assert_eq!(g.last_now, 3);
            assert_eq!(start(&mut g, live(1), req, 4).err(), Some(Replay));
        }
        let policy = Policy {
            min_hb: 60,
            max_hb: 120,
            ..POLICY
        };
        assert!(start(&mut g, Live { policy, ..live(2) }, req, 4).is_ok());
        assert_eq!((g.held_floor.min_hb, g.held_floor.max_hb), (120, 120));
    }

    #[test]
    fn malformed_live_limits_and_clock_faults_cannot_poison_state() {
        let mut g = guard();
        let req = request(Command::Sync);
        let _poll = start(&mut g, live(1), req, 7).unwrap();
        for policy in [
            Policy {
                tenant_id: 7,
                ..POLICY
            },
            Policy {
                min_hb: MIN_HEARTBEAT_SECONDS - 1,
                ..POLICY
            },
            Policy {
                max_hb: MAX_HEARTBEAT_SECONDS + 1,
                ..POLICY
            },
            Policy {
                min_hb: 601,
                ..POLICY
            },
            Policy {
                max_folders: 0,
                ..POLICY
            },
            Policy {
                max_folders: MAX_FOLDERS + 1,
                ..POLICY
            },
            Policy {
                max_concurrent: 0,
                ..POLICY
            },
            Policy {
                max_concurrent: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                start(&mut g, Live { policy, ..live(2) }, req, 900).err(),
                Some(InvalidPolicy)
            );
        }
        let mut facts = live(2);
        facts.policy.max_concurrent = 1;
        for now in [-1, 6, MAX_UNIX_SECONDS - 119, i64::MAX] {
            assert_eq!(start(&mut g, facts, req, now).err(), Some(InvalidClock));
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 7);
        assert_eq!(start(&mut g, live(1), req, 7).err(), Some(Replay));
        assert!(start(&mut g, live(2), req, 7).is_ok());
    }

    #[test]
    fn raw_folders_must_be_an_exact_unique_subset_of_the_grant() {
        let req = request(Command::Ping);
        let mut g = guard();
        for (folder_ids, denial) in [
            (&[][..], EmptySubscription),
            (&["A", "A"], DuplicateFolder),
            (&["A"; MAX_FOLDERS + 1], TooManyFolders),
            (&["A", "C"], Forbidden),
            (&["0"], InvalidFolder),
            (&[""], InvalidFolder),
        ] {
            assert_eq!(
                start(&mut g, live(1), Request { folder_ids, ..req }, 1).err(),
                Some(denial)
            );
        }
        for folder_ids in [&["A", "A"][..], &["A"; MAX_FOLDERS + 1], &["A", "0"], &[]] {
            let mut a = access(Command::Ping);
            a.grant.as_mut().unwrap().folder_ids = folder_ids;
            assert_eq!(g.admit(a, live(1), req, 1).err(), Some(Forbidden));
        }
        let all = Request {
            folder_ids: &["B", "a", "A"],
            ..req
        };
        assert!(start(&mut g, live(1), all, 0).is_ok());
    }

    #[test]
    fn folder_bytes_and_invisible_characters_are_checked_before_hashing() {
        assert!(valid_folder(&"é".repeat(128)));
        assert!(!valid_folder(&"a".repeat(MAX_ID_BYTES + 1)));
        for c in [
            ' ',
            '\t',
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202f}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let id = format!("private{c}folder");
            let req = Request {
                folder_ids: &[&id],
                ..request(Command::Sync)
            };
            let denial = start(&mut guard(), live(1), req, 0).err().unwrap();
            assert_eq!(format!("{denial:?}"), "InvalidFolder");
        }
    }

    #[test]
    fn ping_and_sync_share_slots_and_release_preserves_per_key_replay() {
        let mut g = guard();
        let ping = request(Command::Ping);
        let sync = request(Command::Sync);
        assert_eq!(
            start(&mut g, live(0), ping, 1).err(),
            Some(InvalidOperation)
        );
        let first = start(&mut g, live(1), ping, 1).unwrap();
        let second = start(&mut g, live(2), sync, 2).unwrap();
        assert_eq!(start(&mut g, live(3), sync, 2).err(), Some(ConcurrentLimit));
        g.release(second);
        assert_eq!(start(&mut g, live(2), ping, 2).err(), Some(Replay));
        let _third = start(&mut g, live(3), sync, 2).unwrap();
        assert_eq!(start(&mut g, live(1), sync, 120).err(), Some(Replay));
        let _replacement = start(&mut g, live(1), sync, 121).unwrap();
        g.release(first);
        assert_eq!(
            start(&mut g, live(4), ping, 121).err(),
            Some(ConcurrentLimit)
        );
        assert!(start(&mut g, live(2), ping, 122).is_ok());
        assert_eq!(g.reservations.len(), 2);
    }

    #[test]
    fn full_replay_cache_reuses_only_expired_slots() {
        use sha2::Digest;

        let mut g = guard();
        let req = request(Command::Ping);
        // A shorter wait can expire behind a longer one.
        for n in 1..=MAX_POLLS {
            g.reservations.push(Reservation {
                key: CtOutput::new(Sha256::digest(n.to_be_bytes())),
                deadline: if n == MAX_POLLS { 120 } else { 600 },
                active_id: None,
            });
        }
        assert_eq!(start(&mut g, live(1), req, 119).err(), Some(Capacity));
        assert_eq!(g.last_now, 0);
        let _poll = start(&mut g, live(1), req, 120).unwrap();
        assert_eq!(g.reservations.len(), MAX_POLLS);
        assert_eq!(start(&mut g, live(1), req, 120).err(), Some(Replay));
        assert_eq!(start(&mut g, live(2), req, 120).err(), Some(Capacity));
    }

    #[test]
    fn denied_future_sample_cannot_forget_a_shorter_poll() {
        let mut g = guard();
        let req = request(Command::Sync);
        let long = Request {
            heartbeat_seconds: 600,
            ..req
        };
        let _long = start(&mut g, live(1), long, 0).unwrap();
        let _short = start(&mut g, live(2), req, 0).unwrap();
        assert_eq!(start(&mut g, live(1), req, 200).err(), Some(Replay));
        assert_eq!(start(&mut g, live(2), req, 1).err(), Some(Replay));
        assert_eq!(g.last_now, 0);
    }
}
