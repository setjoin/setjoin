//! Final admission for a complete outgoing ActiveSync Calendar meeting request.
//! Serialize one guard per device binding with grant changes, committed device
//! events and enqueue of exactly the checked recipients. Resolve aliases and
//! expand groups first. Never submit a prefix or refund an uncertain enqueue.
//! Restore the effective policy and terminal stops on restart. Restore replay
//! history or wait out the replay window before admitting another request.
#![forbid(unsafe_code)]

pub use crate::eas_calendar_sync_cap::MAX_ATTENDEES;
pub use crate::eas_sync_heart_beat_cap_guard::{Binding, Device, Evidence};
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::{eas_meeting_response::MAX_ID_BYTES, eas_sync::RemoteWipe};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const BASIS_POINTS: usize = 10_000;
const MAX_REPLAYS: usize = 4096;
pub const REPLAY_SECONDS: i64 = 300;

/// The three Calendar AttendeeType values. Reject unknown codes at decode time.
#[derive(Clone, Copy)]
pub enum Role {
    Required,
    Optional,
    Resource,
}

impl Role {
    /// Policy bits are independent of the wire codes.
    pub const fn bit(self) -> u8 {
        match self {
            Self::Required => 1,
            Self::Optional => 2,
            Self::Resource => 4,
        }
    }
}

pub const ALL_ROLES: u8 = Role::Required.bit() | Role::Optional.bit() | Role::Resource.bit();

/// Inclusive limits. A different DNS domain, including a subdomain of the
/// organizer's domain, counts as external. One percent is 100 basis points.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_attendees: usize,
    pub max_external_bps: usize,
    pub allow_external: bool,
    pub allowed_roles: u8,
}

impl Policy {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let allowed_roles = self.allowed_roles & live.allowed_roles;
        if live.tenant_id != self.tenant_id
            || !(1..=MAX_ATTENDEES).contains(&live.max_attendees)
            || live.max_external_bps > BASIS_POINTS
            || live.allowed_roles & !ALL_ROLES != 0
            || allowed_roles == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            max_attendees: self.max_attendees.min(live.max_attendees),
            max_external_bps: self.max_external_bps.min(live.max_external_bps),
            allow_external: self.allow_external && live.allow_external,
            allowed_roles,
        })
    }
}

/// Only fixed reason codes may appear in diagnostics.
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
    InvalidMeeting,
    InvalidAddress,
    OrganizerMismatch,
    EmptyAttendees,
    TooManyAttendees,
    RoleDenied,
    DuplicateAttendee,
    CalendarLoop,
    ExternalLimit,
    InvalidOperation,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub evidence: Evidence,
    pub policy: Policy,
}

/// Server authorization for the direct actor to originate this meeting on
/// this device. Supply the stored primary organizer and independently resolved
/// permitted mailboxes. Never issue a grant for a received invitation or reply.
/// The server's meeting revision digest must survive retries, changes of
/// session, reordered recipients and changes of client-supplied identifiers.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding,
    pub actor: ActorId,
    pub organizer: &'a str,
    pub meeting_id: &'a str,
    pub operation_sha256: [u8; 32],
    pub permitted_attendees: &'a [&'a str],
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test guards against drift.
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

/// Fresh sealed principals and a separate scheduling grant are required on
/// every attempt. Device administration alone confers no send authority.
pub struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain_id: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_write: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    grant: Option<Grant<'a>>,
}

impl<'a> Access<'a> {
    pub fn for_admin(
        user: &UserPrincipal,
        admin: &'a AdminPrincipal,
        grant: Option<Grant<'a>>,
    ) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            domain_id: user.domain_id(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global_write: admin.global_any(&crate::MAM_WRITE),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            grant,
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        // The caller's session and the target device have independent epochs.
        if !self.direct
            || self.domain_id != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<Grant<'a>, Denial> {
        let tenant = binding.tenant_id;
        self.require_direct_user(tenant)?;
        let [write] = crate::MAM_WRITE;
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_write
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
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
        self.grant
            .filter(|grant| grant.binding == binding && grant.actor == self.user.0)
            .ok_or(Denial::Forbidden)
    }
}

#[derive(Clone, Copy)]
pub struct Attendee<'a> {
    pub address: &'a str,
    pub role: Role,
}

/// Include every final delivery, before deduplication.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub meeting_id: &'a str,
    pub organizer: &'a str,
    pub attendees: &'a [Attendee<'a>],
}

// Restrict opaque meeting IDs to visible ASCII. This also excludes bidi
// controls, fillers, variation selectors and every kind of whitespace.
fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

// Bare ASCII dot-atoms and DNS names only. The authz HTTPS validator uses
// the special-host grammar of url::Host::parse, but also admits public IPs.
// Exclude literals, mapped addresses and numeric URL aliases first.
fn mailbox(address: &str) -> Result<String, Denial> {
    if address.len() > 254 || address.contains("=?") {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}".contains(&b))
        })
        || domain
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_ipv4())
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return Err(Denial::InvalidAddress);
    }
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidAddress)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidAddress);
    }
    let url_len = "https://"
        .len()
        .checked_add(domain.len())
        .ok_or(Denial::Capacity)?;
    let mut folded = String::new();
    folded
        .try_reserve_exact(url_len.max(address.len()))
        .map_err(|_| Denial::Capacity)?;
    folded.push_str("https://");
    folded.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&folded) {
        return Err(Denial::InvalidAddress);
    }
    folded.clear();
    folded.push_str(address);
    folded.make_ascii_lowercase();
    Ok(folded)
}

impl Request<'_> {
    fn validate(self, grant: Grant<'_>, policy: Policy) -> Result<(), Denial> {
        if !valid_id(self.meeting_id) || self.meeting_id != grant.meeting_id {
            return Err(Denial::InvalidMeeting);
        }
        let organizer = mailbox(grant.organizer)?;
        if !organizer.eq_ignore_ascii_case(self.organizer) {
            return Err(Denial::OrganizerMismatch);
        }
        let (_, internal) = organizer.split_once('@').ok_or(Denial::InvalidAddress)?;
        let count = self.attendees.len();
        if count == 0 {
            return Err(Denial::EmptyAttendees);
        }
        if count > policy.max_attendees {
            return Err(Denial::TooManyAttendees);
        }
        let inventory = grant.permitted_attendees;
        if count > inventory.len() || inventory.len() > MAX_ATTENDEES {
            return Err(Denial::Forbidden);
        }
        let mut permitted = HashMap::new();
        permitted
            .try_reserve(inventory.len())
            .map_err(|_| Denial::Capacity)?;
        for &address in inventory {
            if permitted.insert(mailbox(address)?, false).is_some() {
                return Err(Denial::Forbidden);
            }
        }

        let mut external = 0usize;
        for attendee in self.attendees {
            if attendee.role.bit() & policy.allowed_roles == 0 {
                return Err(Denial::RoleDenied);
            }
            let address = mailbox(attendee.address)?;
            if address == organizer {
                return Err(Denial::CalendarLoop);
            }
            let seen = permitted.get_mut(&address).ok_or(Denial::Forbidden)?;
            if *seen {
                return Err(Denial::DuplicateAttendee);
            }
            *seen = true;
            let (_, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
            if domain != internal {
                external = external.checked_add(1).ok_or(Denial::Capacity)?;
            }
        }
        // Cross-multiply using only distinct requested recipients. Unused
        // inventory entries cannot dilute the ratio, and no fraction rounds down.
        let used = external.checked_mul(BASIS_POINTS).ok_or(Denial::Capacity)?;
        let limit = count
            .checked_mul(policy.max_external_bps)
            .ok_or(Denial::Capacity)?;
        if (external != 0 && !policy.allow_external) || used > limit {
            return Err(Denial::ExternalLimit);
        }
        Ok(())
    }
}

struct ReplayEntry {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<ReplayEntry>,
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
                max_attendees: MAX_ATTENDEES,
                max_external_bps: BASIS_POINTS,
                allow_external: true,
                allowed_roles: ALL_ROLES,
            },
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Apply committed terminal evidence even without a clock or session.
    /// Success means only that there is no permanent stop.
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
                self.replays.clear();
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use nondecreasing server Unix seconds. Valid tightening survives
    /// rejected requests. Only admission advances time or consumes a key.
    pub fn admit(
        &mut self,
        access: Access<'_>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        let grant = access.authorize(self.binding)?;
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let policy = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = policy;
        request.validate(grant, policy)?;
        let key = CtOutput::<Sha256>::new(grant.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        self.reserve(key, now, expires_at)
    }

    fn reserve(&mut self, key: CtOutput<Sha256>, now: i64, expires_at: i64) -> Result<(), Denial> {
        // Scan all live keys. Never evict one based on a denied future sample.
        let mut expired = false;
        let mut replay = false;
        for entry in &self.replays {
            if entry.expires_at <= now {
                expired = true;
            } else {
                replay |= entry.key == key;
            }
        }
        if replay {
            return Err(Denial::Replay);
        }
        if !expired {
            if self.replays.len() >= MAX_REPLAYS {
                return Err(Denial::Capacity);
            }
            self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.replays.retain(|entry| entry.expires_at > now);
        self.replays.push(ReplayEntry { key, expires_at });
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_attendees: 3,
        max_external_bps: 5000,
        allow_external: true,
        allowed_roles: ALL_ROLES,
    };
    const LOCAL: Attendee<'static> = Attendee {
        address: "one@EXAMPLE.test",
        role: Role::Required,
    };
    const OUTSIDE: Attendee<'static> = Attendee {
        address: "two@sub.example.test",
        role: Role::Optional,
    };
    const ROOM: Attendee<'static> = Attendee {
        address: "room@example.test",
        role: Role::Resource,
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

    fn live() -> Live {
        Live {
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
            policy: POLICY,
        }
    }

    fn request<'a>(attendees: &'a [Attendee<'a>]) -> Request<'a> {
        Request {
            binding: binding(),
            meeting_id: "event-1",
            organizer: "Host@EXAMPLE.test",
            attendees,
        }
    }

    struct Session {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn session() -> Session {
        Session {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mam.write".into()]),
        }
    }

    impl Session {
        fn access(&self, key: u8) -> Access<'_> {
            let actor = ActorId::new(9).unwrap();
            let identity = (actor, Generation(10));
            Access {
                user: identity,
                admin: identity,
                domain_id: Some(1),
                direct: true,
                admin_scope: Some(1),
                roles: 1,
                unconfined: true,
                global_write: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
                grant: Some(Grant {
                    binding: binding(),
                    actor,
                    meeting_id: "event-1",
                    organizer: "host@example.test",
                    permitted_attendees: &["ONE@example.test", OUTSIDE.address, ROOM.address],
                    operation_sha256: [key; 32],
                }),
            }
        }
    }

    #[test]
    fn binding_precedes_observation_and_never_discloses_stops() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(BindingMismatch));
        }
        let mut g = guard();
        let mut wipe = live();
        wipe.evidence.device.remote_wipe = RemoteWipe::Pending;
        let s = session();
        let req = request(&[LOCAL]);
        for foreign in [
            Binding { tenant_id: 2, ..b },
            Binding {
                generation: Generation(6),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 8, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 3, 5).unwrap(),
                ..b
            },
        ] {
            let mut other = wipe;
            other.evidence.device.binding = foreign;
            let wrong = Request {
                binding: foreign,
                ..req
            };
            assert_eq!(g.admit(s.access(1), wipe, wrong, 0), Err(BindingMismatch));
            assert_eq!(g.observe(other.evidence), Err(BindingMismatch));
            assert!(g.closed.is_none());
            let mut stopped = guard();
            assert_eq!(stopped.observe(wipe.evidence), Err(WipePending));
            assert_eq!(stopped.observe(other.evidence), Err(BindingMismatch));
            assert_eq!(
                stopped.admit(s.access(1), live(), wrong, 0),
                Err(BindingMismatch)
            );
            let mut transient = live();
            transient.evidence.device.state = Some(State::Quarantined);
            assert_eq!(
                g.admit(s.access(1), transient, wrong, 0),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_observation_is_clockless_and_only_upgrades() {
        let mut g = guard();
        let mut facts = live();
        facts.evidence.disabled = true;
        let mut denied = session();
        denied.permissions.clear();
        assert_eq!(
            g.admit(denied.access(0), facts, request(&[]), -1),
            Err(Disabled)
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
        assert_eq!(g.observe(facts.evidence), Err(LegalHold));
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
            let mut e = live().evidence;
            e.device.state = Some(State::Revoked);
            assert_eq!(g.observe(e), Err(Revoked));
            e.device.state = Some(state);
            e.device.remote_wipe = remote_wipe;
            assert_eq!(g.observe(e), Err(WipePending));
            assert_eq!(g.observe(live().evidence), Err(WipePending));
        }
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
    }

    #[test]
    fn sealed_session_and_unspliced_authority_precede_transient_state_and_inputs() {
        let s = session();
        let mut g = guard();
        let mut bad = live();
        bad.policy.max_attendees = 0;
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let impersonate = BTreeSet::from(["mam.write".into(), "users.impersonate".into()]);
        let wrong_class = BTreeSet::from(["mam.write".into(), "mam.read".into()]);
        let unknown = BTreeSet::from(["mam.write".into(), "mam.write.extra".into()]);
        let missing = BTreeSet::from(["users.read".into()]);
        for state in [State::Quarantined, State::Allowed] {
            bad.evidence.device.state = Some(state);
            for case in 0..20 {
                let mut a = s.access(0);
                match case {
                    0 => a.direct = false,
                    1 => a.domain_id = None,
                    2 => a.domain_id = Some(2),
                    3 => a.admin.0 = binding().enrollment.owner,
                    4 => a.admin.1 = binding().generation,
                    5 => {
                        a.user.1 = Generation(0);
                        a.admin = a.user;
                    }
                    6 => a.admin_scope = None,
                    7 => a.admin_scope = Some(2),
                    8 => a.roles = 2,
                    9 => a.unconfined = false,
                    10 => a.global_write = true,
                    11 => a.classes = None,
                    12 => a.classes = Some(&mixed),
                    13 => a.permissions = &impersonate,
                    14 => a.permissions = &wrong_class,
                    15 => a.permissions = &missing,
                    16 => a.permissions = &unknown,
                    17 => a.grant = None,
                    18 => a.grant.as_mut().unwrap().binding.generation = Generation(7),
                    _ => a.grant.as_mut().unwrap().actor = binding().enrollment.owner,
                }
                assert_eq!(g.admit(a, bad, request(&[]), i64::MAX), Err(Forbidden));
            }
        }
        bad.evidence.device.state = Some(State::Quarantined);
        assert_eq!(
            g.admit(s.access(1), bad, request(&[]), -1),
            Err(Quarantined)
        );
        for state in [None, Some(State::Blocked)] {
            bad.evidence.device.state = state;
            assert_eq!(
                g.admit(s.access(1), bad, request(&[]), -1),
                Err(DeviceNotAllowed)
            );
        }
        // Both session generations differ from the resource generation.
        assert_eq!(g.admit(s.access(1), live(), request(&[LOCAL]), 0), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_denial_and_stale_policy() {
        let s = session();
        let mut g = guard();
        let mut strict = live();
        strict.policy = Policy {
            max_attendees: 2,
            max_external_bps: 4999,
            allow_external: false,
            allowed_roles: Role::Required.bit() | Role::Optional.bit(),
            ..POLICY
        };
        assert_eq!(
            g.admit(s.access(1), strict, request(&[LOCAL, OUTSIDE, ROOM]), 9),
            Err(TooManyAttendees)
        );
        for (batch, reason) in [
            (&[LOCAL, OUTSIDE, ROOM][..], TooManyAttendees),
            (&[ROOM][..], RoleDenied),
            (&[LOCAL, OUTSIDE][..], ExternalLimit),
        ] {
            assert_eq!(g.admit(s.access(1), live(), request(batch), 1), Err(reason));
        }
        assert!(g.held_floor == strict.policy);
        assert_eq!(g.admit(s.access(1), live(), request(&[LOCAL]), 0), Ok(()));

        let mut overlap = live();
        overlap.policy.allowed_roles = Role::Required.bit() | Role::Resource.bit();
        overlap.policy.max_external_bps = 0;
        assert_eq!(g.admit(s.access(2), overlap, request(&[LOCAL]), 1), Ok(()));
        assert_eq!(g.held_floor.allowed_roles, Role::Required.bit());
        assert_eq!(g.held_floor.max_external_bps, 0);
        assert_eq!(g.held_floor.max_attendees, 2);
        assert!(!g.held_floor.allow_external);
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_clock_leave_all_progress_intact() {
        let s = session();
        let mut g = guard();
        let mut first = live();
        first.policy.allowed_roles = Role::Required.bit();
        let req = request(&[LOCAL]);
        assert_eq!(g.admit(s.access(1), first, req, 5), Ok(()));
        let tighter = Policy {
            max_attendees: 1,
            allow_external: false,
            ..POLICY
        };
        for policy in [
            Policy {
                tenant_id: 2,
                ..tighter
            },
            Policy {
                max_attendees: 0,
                ..tighter
            },
            Policy {
                max_attendees: MAX_ATTENDEES + 1,
                ..tighter
            },
            Policy {
                max_external_bps: usize::MAX,
                ..tighter
            },
            Policy {
                allowed_roles: 0,
                ..tighter
            },
            Policy {
                allowed_roles: u8::MAX,
                ..tighter
            },
            // Valid alone, disjoint with the already held required-only set.
            Policy {
                allowed_roles: Role::Optional.bit(),
                ..tighter
            },
        ] {
            assert_eq!(
                g.admit(s.access(2), Live { policy, ..live() }, req, 500),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == first.policy);
            assert_eq!(g.last_now, 5);
            assert_eq!(g.replays.len(), 1);
        }
        for now in [-1, 4, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                g.admit(
                    s.access(2),
                    Live {
                        policy: tighter,
                        ..live()
                    },
                    req,
                    now
                ),
                Err(InvalidClock)
            );
            assert!(g.held_floor == first.policy);
            assert_eq!(g.last_now, 5);
        }
        assert_eq!(g.admit(s.access(1), live(), req, 6), Err(Replay));
        assert_eq!(g.admit(s.access(2), live(), req, 6), Ok(()));
    }

    #[test]
    fn exact_ratio_counts_subdomains_and_uses_the_request_denominator() {
        let s = session();
        let mut facts = live();
        for (bps, expected) in [(3333, Err(ExternalLimit)), (3334, Ok(()))] {
            facts.policy.max_external_bps = bps;
            let mut g = guard();
            let req = request(&[LOCAL, ROOM, OUTSIDE]);
            assert_eq!(g.admit(s.access(1), facts, req, 0), expected);
            assert_eq!(g.admit(s.access(2), live(), req, 1), expected);
        }
        let pair = request(&[LOCAL, OUTSIDE]);
        assert_eq!(guard().admit(s.access(1), live(), pair, 0), Ok(()));
        let mut g = guard();
        facts.policy.max_external_bps = BASIS_POINTS;
        facts.policy.allow_external = false;
        assert_eq!(g.admit(s.access(1), facts, pair, 0), Err(ExternalLimit));
        assert_eq!(g.admit(s.access(1), live(), pair, 0), Err(ExternalLimit));
        assert_eq!(
            guard().admit(s.access(1), live(), request(&[OUTSIDE]), 0),
            Err(ExternalLimit)
        );
    }

    #[test]
    fn inventory_and_fanout_are_bounded_before_allocation() {
        let s = session();
        let addresses: Vec<_> = (0..MAX_ATTENDEES)
            .map(|i| format!("a{i}@example.test"))
            .collect();
        let mut inventory: Vec<_> = addresses.iter().map(String::as_str).collect();
        let mut batch: Vec<_> = inventory
            .iter()
            .map(|address| Attendee { address, ..LOCAL })
            .collect();
        let mut facts = live();
        facts.policy.max_attendees = MAX_ATTENDEES;
        let mut a = s.access(1);
        a.grant.as_mut().unwrap().permitted_attendees = &inventory;
        assert_eq!(guard().admit(a, facts, request(&batch), 0), Ok(()));
        batch.push(LOCAL);
        assert_eq!(
            guard().admit(s.access(1), facts, request(&batch), 0),
            Err(TooManyAttendees)
        );
        inventory.push(LOCAL.address);
        for permitted in [&inventory[..], &[LOCAL.address, "ONE@example.test"], &[]] {
            let mut a = s.access(1);
            a.grant.as_mut().unwrap().permitted_attendees = permitted;
            assert_eq!(
                guard().admit(a, facts, request(&[LOCAL]), 0),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn mismatches_duplicates_and_loops_never_reserve_a_prefix() {
        let s = session();
        let mut g = guard();
        let req = request(&[LOCAL]);
        let duplicate = Attendee {
            address: "ONE@example.test",
            ..ROOM
        };
        let organizer = Attendee {
            address: "HOST@example.test",
            ..LOCAL
        };
        let other = Attendee {
            address: "other@example.test",
            ..LOCAL
        };
        for (req, reason) in [
            (
                Request {
                    organizer: "other@example.test",
                    ..req
                },
                OrganizerMismatch,
            ),
            (
                Request {
                    meeting_id: "event-2",
                    ..req
                },
                InvalidMeeting,
            ),
            (request(&[]), EmptyAttendees),
            (request(&[LOCAL, duplicate]), DuplicateAttendee),
            (request(&[LOCAL, organizer]), CalendarLoop),
            (request(&[LOCAL, other]), Forbidden),
        ] {
            assert_eq!(g.admit(s.access(1), live(), req, 50), Err(reason));
        }
        assert!(g.replays.is_empty());
        assert_eq!(g.admit(s.access(1), live(), req, 0), Ok(()));
        assert_eq!(
            g.admit(s.access(1), live(), request(&[ROOM]), 1),
            Err(Replay)
        );
    }

    #[test]
    fn reject_invisible_and_ambiguous_fields_with_fixed_diagnostics() {
        let s = session();
        let mut g = guard();
        for c in [
            '\x0c',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let address = format!("o{c}ne@example.test");
            let first = Attendee {
                address: &address,
                ..LOCAL
            };
            assert_eq!(
                g.admit(s.access(1), live(), request(&[first]), 0),
                Err(InvalidAddress)
            );
            let mut req = request(&[LOCAL]);
            req.organizer = &address;
            assert_eq!(g.admit(s.access(1), live(), req, 0), Err(OrganizerMismatch));
            let mut a = s.access(1);
            a.grant.as_mut().unwrap().meeting_id = &address;
            let req = Request {
                meeting_id: &address,
                ..request(&[LOCAL])
            };
            assert_eq!(g.admit(a, live(), req, 0), Err(InvalidMeeting));
        }
        for bad in [
            "a@127.1",
            "a@0x7f.0x1",
            "a@[::ffff:127.0.0.1]",
            "a@bad..test",
            "a@xn--.test",
            "a..b@example.test",
            "a@b.test,b@c.test",
            "a@b.test\r\n",
            "a@@example.test",
            "a@localhost",
            &"a".repeat(255),
        ] {
            assert_eq!(mailbox(bad).err(), Some(InvalidAddress));
        }
        assert!(!valid_id(&"a".repeat(MAX_ID_BYTES + 1)));
        assert_eq!(format!("{OrganizerMismatch:?}"), "OrganizerMismatch");
        assert!(g.replays.is_empty());
    }

    #[test]
    fn independent_replays_expire_only_on_successful_progress() {
        let s = session();
        let mut g = guard();
        let req = request(&[LOCAL]);
        assert_eq!(g.admit(s.access(0), live(), req, 5), Err(InvalidOperation));
        assert_eq!(g.admit(s.access(1), live(), req, 0), Ok(()));
        assert_eq!(g.admit(s.access(2), live(), req, 1), Ok(()));
        assert_eq!(
            g.admit(s.access(2), live(), req, REPLAY_SECONDS),
            Err(Replay)
        );
        assert_eq!(g.admit(s.access(1), live(), req, 1), Err(Replay));
        assert_eq!(g.admit(s.access(1), live(), req, REPLAY_SECONDS), Ok(()));
        assert_eq!(
            g.admit(s.access(2), live(), req, REPLAY_SECONDS),
            Err(Replay)
        );
        assert_eq!(
            g.admit(s.access(2), live(), req, REPLAY_SECONDS + 1),
            Ok(())
        );
        assert_eq!(g.replays.len(), 2);
    }

    #[test]
    fn full_replay_cache_never_evicts_live_keys_and_reuses_expired_space() {
        use sha2::Digest;
        let s = session();
        let mut g = guard();
        let req = request(&[LOCAL]);
        for n in 0..MAX_REPLAYS {
            g.replays.push(ReplayEntry {
                key: CtOutput::new(Sha256::digest(n.to_be_bytes())),
                expires_at: if n == 0 { 1 } else { 2 },
            });
        }
        assert_eq!(g.admit(s.access(1), live(), req, 0), Err(Capacity));
        assert_eq!(g.admit(s.access(1), live(), req, 1), Ok(()));
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(g.admit(s.access(1), live(), req, 2), Err(Replay));
        assert_eq!(g.admit(s.access(2), live(), req, 2), Ok(()));
        assert_eq!(g.replays.len(), 2);
    }
}
