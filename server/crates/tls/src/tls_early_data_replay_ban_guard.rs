//! Opt-in TLS 1.3 single-use early data (RFC 8446 §§4.2.11, 8). Keep one
//! serialized guard across reloads for all acceptors of a listener generation.
//! On state loss, invalidate outstanding tickets and retire the generation.
//! This does not enable 0-RTT on any listener.
//!
//! The host supplies the listener operator's sealed principals, trusted Unix
//! milliseconds and authenticated ticket metadata. Verify the first PSK binder,
//! negotiated parameters and application context before admission. Dispatch
//! exactly one complete request only on success. Give peers a uniform refusal
//! on error and require a fresh request over 1-RTT.
#![forbid(unsafe_code)]

use crate::cipher_suite_floor_guard::MAX_TICKET_LIFETIME_SECS;
pub use crate::client_reneg_block_guard::TLS13;
use crate::session_resume_cap_guard::{
    MAX_CLOCK_SKEW_MS, MAX_EARLY_DATA_BYTES, MAX_TICKETS_PER_TENANT,
};
use crate::tls13_zero_rtt_replay_guard::MAX_WINDOW_MS;
pub use crate::tls_compress_crime_ban_guard::{Access, Evidence, Host as Operator, State};
pub use crate::tls_early_data_replay_guard::{
    Binding, EarlyData, Generation, Operation, Psk, Ticket,
};

/// Use [`crate::tls_early_data_replay_ban_host!`] in the trusted host. Fix
/// the adapter at installation, independently of the connection.
pub trait Host: Operator {
    type Digest: Eq;
    fn ct_output(bytes: [u8; 32]) -> Self::Digest;
}

/// Reuse the sealed operator projection, including `user.domain_id()`,
/// `admin.sod_enforced()` and the check for any global permission. Expand
/// where setjoin-authz and sha2 0.10 with digest's mac feature are available.
#[macro_export]
macro_rules! tls_early_data_replay_ban_host {
    ($vis:vis $name:ident) => {
        $crate::tls_compress_crime_ban_host!($vis $name);

        impl $crate::tls_early_data_replay_ban_guard::Host for $name {
            type Digest = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn ct_output(bytes: [u8; 32]) -> Self::Digest {
                Self::Digest::new(bytes.into())
            }
        }
    };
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
    // Match both actor and session generation independently of ticket issuance.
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
    // Permission and unrestricted OU reach must come from the same tenant role.
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || !access
            .classes
            .is_some_and(|c| c.len() == 1 && c.contains("security"))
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

pub const ALLOW_GET: u8 = 1;
pub const ALLOW_HEAD: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// False closes early data for the rest of this listener generation.
    pub enabled: bool,
    /// Nonempty combination of ALLOW_GET and ALLOW_HEAD.
    pub allowed_methods: u8,
    /// Exclusive for both elapsed and deobfuscated ages, at most 60 seconds.
    pub max_ticket_age_ms: u32,
    /// Exclusive absolute difference. One millisecond requires exact agreement.
    pub skew_window_ms: u32,
    /// Inclusive limit on all early plaintext, including framing (1 to 16,384).
    pub max_early_data_bytes: u32,
    /// Budget this listener's share of the tenant's replay inventory.
    pub max_entries: usize,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.allowed_methods == 0
            || self.allowed_methods & !(ALLOW_GET | ALLOW_HEAD) != 0
            || !(1..=MAX_WINDOW_MS).contains(&self.max_ticket_age_ms)
            || !(1..=MAX_CLOCK_SKEW_MS.min(self.max_ticket_age_ms)).contains(&self.skew_window_ms)
            || !(1..=MAX_EARLY_DATA_BYTES).contains(&self.max_early_data_bytes)
            || !(1..=MAX_TICKETS_PER_TENANT).contains(&self.max_entries)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            enabled: self.enabled && live.enabled,
            allowed_methods: self.allowed_methods & live.allowed_methods,
            max_ticket_age_ms: self.max_ticket_age_ms.min(live.max_ticket_age_ms),
            skew_window_ms: self.skew_window_ms.min(live.skew_window_ms),
            max_early_data_bytes: self.max_early_data_bytes.min(live.max_early_data_bytes),
            max_entries: self.max_entries.min(live.max_entries),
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
pub struct Request<'a> {
    /// Resolve locally, independently of the authenticated ticket binding.
    pub binding: Binding,
    pub data: EarlyData<'a>,
}

/// Internal codes only. Never log the presentation or replay inventory.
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
    VersionRejected,
    Unverified,
    UnsafeRequest,
    EarlyDataLimit,
    InvalidTicket,
    Expired,
    AgeSkew,
    Replayed,
    Capacity,
}

struct Entry<D> {
    ticket: D,
    binder: D,
    issued_ms: i64,
    expires_ms: i64,
}

pub struct Guard<H: Host> {
    host: H,
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry<H::Digest>>,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, initial: Policy, host: H) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        let held_floor = initial.validate()?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(held_floor.max_entries)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            host,
            binding,
            terminal: None,
            held_floor,
            last_now: 0,
            entries,
        })
    }

    /// Only authenticated lifecycle evidence. Success never grants admission.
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

    /// Consume before dispatch. Application failure never releases a ticket.
    pub fn check(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || request.data.ticket.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.evidence)?;
        authorize(self.host.access(user, admin), self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Unknown),
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now || now.checked_add(i64::from(MAX_WINDOW_MS)).is_none() {
            return Err(Denial::InvalidClock);
        }
        // Commit both watermarks before reclamation. Tightening the capacity
        // never evicts live strikes, even when already over the new limit.
        self.held_floor = floor;
        self.last_now = now;
        self.entries.retain(|e| {
            now < e.expires_ms && now.abs_diff(e.issued_ms) < u64::from(floor.max_ticket_age_ms)
        });
        let data = request.data;
        validate_request(&data, floor)?;
        let expires_ms = validate_age(&data, floor, now)?;
        let ticket = H::ct_output(data.ticket.ticket_sha256);
        let binder = H::ct_output(data.ticket.binder_sha256);
        let zero = H::ct_output([0; 32]);
        if (ticket == zero) | (binder == zero) {
            return Err(Denial::InvalidTicket);
        }
        // Scan every live slot. A new binder cannot reset ticket identity.
        let mut seen = false;
        for entry in &self.entries {
            seen |= (entry.ticket == ticket) | (entry.binder == binder);
        }
        if seen {
            return Err(Denial::Replayed);
        }
        if self.entries.len() >= floor.max_entries {
            return Err(Denial::Capacity);
        }
        self.entries.push(Entry {
            ticket,
            binder,
            issued_ms: data.ticket.issued_ms,
            expires_ms,
        });
        Ok(())
    }
}

fn validate_request(data: &EarlyData<'_>, floor: Policy) -> Result<(), Denial> {
    if !floor.enabled {
        return Err(Denial::Disabled);
    }
    if data.version != TLS13 {
        return Err(Denial::VersionRejected);
    }
    if data.psk != Psk::VerifiedTls13Dhe {
        return Err(Denial::Unverified);
    }
    let bit = match data.operation {
        Operation::Http {
            method: "GET",
            route_replay_safe: true,
        } => ALLOW_GET,
        Operation::Http {
            method: "HEAD",
            route_replay_safe: true,
        } => ALLOW_HEAD,
        _ => return Err(Denial::UnsafeRequest),
    };
    if floor.allowed_methods & bit == 0 {
        return Err(Denial::UnsafeRequest);
    }
    let bytes = u32::try_from(data.bytes).map_err(|_| Denial::EarlyDataLimit)?;
    if bytes == 0
        || data.ticket.max_early_data_size > MAX_EARLY_DATA_BYTES
        || bytes > data.ticket.max_early_data_size
        || bytes > floor.max_early_data_bytes
    {
        return Err(Denial::EarlyDataLimit);
    }
    Ok(())
}

fn validate_age(data: &EarlyData<'_>, floor: Policy, now: i64) -> Result<i64, Denial> {
    let ticket = &data.ticket;
    if ticket.issued_ms < 0
        || ticket.issued_ms > now
        || !(1..=MAX_TICKET_LIFETIME_SECS).contains(&ticket.lifetime_secs)
    {
        return Err(Denial::InvalidTicket);
    }
    let lifetime = ticket
        .lifetime_secs
        .checked_mul(1000)
        .ok_or(Denial::InvalidTicket)?;
    let expires_ms = ticket
        .issued_ms
        .checked_add(i64::from(lifetime))
        .ok_or(Denial::InvalidTicket)?;
    // RFC 8446 §4.2.11.1 specifies subtraction modulo 2^32 on the wire.
    let reported = data
        .obfuscated_ticket_age
        .wrapping_sub(ticket.ticket_age_add);
    let elapsed = now.abs_diff(ticket.issued_ms);
    let limit = lifetime.min(floor.max_ticket_age_ms);
    if elapsed >= u64::from(limit) || reported >= limit {
        return Err(Denial::Expired);
    }
    if elapsed.abs_diff(u64::from(reported)) >= u64::from(floor.skew_window_ms) {
        return Err(Denial::AgeSkew);
    }
    Ok(expires_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, sync::LazyLock};
    use Denial::*;

    const LOCAL: Binding = Binding {
        tenant_id: 17,
        listener_id: 3,
        generation: Generation(7),
    };
    const POLICY: Policy = Policy {
        enabled: true,
        allowed_methods: ALLOW_GET | ALLOW_HEAD,
        max_ticket_age_ms: 2000,
        skew_window_ms: 10,
        max_early_data_bytes: 128,
        max_entries: 3,
    };
    const STRICT: Policy = Policy {
        allowed_methods: ALLOW_GET,
        max_ticket_age_ms: 500,
        skew_window_ms: 2,
        max_early_data_bytes: 64,
        max_entries: 1,
        ..POLICY
    };
    const ADD: u32 = u32::MAX - 50;

    struct TestHost;

    impl Operator for TestHost {
        type User = ();
        type Admin = Access<'static>;

        fn access<'a>(&self, _: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }
    }

    impl Host for TestHost {
        type Digest = [u8; 32];

        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    fn admin() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security"]));
        static GRANTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (1, 42),
            admin: (1, 42),
            domain: Some(17),
            direct: true,
            admin_scope: Some(17),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&CLASSES),
            permissions: &GRANTS,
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

    fn http(method: &str) -> Operation<'_> {
        Operation::Http {
            method,
            route_replay_safe: true,
        }
    }

    fn request(id: u8) -> Request<'static> {
        Request {
            binding: LOCAL,
            data: EarlyData {
                ticket: Ticket {
                    binding: LOCAL,
                    issued_ms: 0,
                    lifetime_secs: 3,
                    ticket_age_add: ADD,
                    max_early_data_size: 256,
                    ticket_sha256: [id; 32],
                    binder_sha256: [!id; 32],
                },
                version: TLS13,
                psk: Psk::VerifiedTls13Dhe,
                obfuscated_ticket_age: ADD.wrapping_add(100),
                bytes: 64,
                operation: http("GET"),
            },
        }
    }

    fn guard() -> Guard<TestHost> {
        Guard::new(LOCAL, POLICY, TestHost).unwrap()
    }

    fn check(
        g: &mut Guard<TestHost>,
        policy: Policy,
        req: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check(&(), &admin(), live(policy), req, now)
    }

    #[test]
    fn every_binding_precedes_observation_and_disclosure() {
        for binding in [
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
                Guard::new(binding, POLICY, TestHost),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard();
        let mut bad = live(POLICY);
        bad.evidence.compromised = true;
        bad.state = State::Quarantined;
        for foreign in [
            Binding {
                tenant_id: 18,
                ..LOCAL
            },
            Binding {
                listener_id: 4,
                ..LOCAL
            },
            Binding {
                generation: Generation(8),
                ..LOCAL
            },
        ] {
            let mut wrong_ticket = request(1);
            wrong_ticket.data.ticket.binding = foreign;
            for (snapshot, req) in [
                (
                    bad,
                    Request {
                        binding: foreign,
                        ..request(1)
                    },
                ),
                (bad, wrong_ticket),
                (
                    Live {
                        binding: foreign,
                        ..bad
                    },
                    request(1),
                ),
            ] {
                assert_eq!(
                    g.check(&(), &admin(), snapshot, req, -1),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(g.observe(foreign, bad.evidence), Err(BindingMismatch));
            assert!(g.terminal.is_none());
        }
        let denied = Access {
            roles: 2,
            ..admin()
        };
        assert_eq!(g.check(&(), &denied, bad, request(1), -1), Err(Compromised));
        let foreign = Binding {
            generation: Generation(0),
            ..LOCAL
        };
        let req = Request {
            binding: foreign,
            ..request(1)
        };
        assert_eq!(check(&mut g, POLICY, req, 100), Err(BindingMismatch));
        assert_eq!(
            g.observe(foreign, Evidence::default()),
            Err(BindingMismatch)
        );
        assert_eq!(check(&mut g, POLICY, request(1), 100), Err(Compromised));
    }

    #[test]
    fn clockless_observations_only_escalate() {
        let mut g = guard();
        let mut e = Evidence {
            disabled: true,
            ..Evidence::default()
        };
        assert_eq!(g.observe(LOCAL, e), Err(Disabled));
        e.revoked = true;
        assert_eq!(g.observe(LOCAL, e), Err(Revoked));
        e.compromised = true;
        assert_eq!(g.observe(LOCAL, e), Err(Compromised));
        e.compromised = false;
        assert_eq!(g.observe(LOCAL, e), Err(Compromised));
        e.locked = true;
        assert_eq!(g.observe(LOCAL, e), Err(Locked));
        e.immutable = true;
        assert_eq!(g.observe(LOCAL, e), Err(Immutable));
        e.legal_hold = true;
        assert_eq!(g.observe(LOCAL, e), Err(LegalHold));
        assert_eq!(g.observe(LOCAL, Evidence::default()), Err(LegalHold));
    }

    #[test]
    fn exact_security_subset_and_single_direct_tenant_grant() {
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
        let good = admin();
        assert_eq!(
            authorize(
                Access {
                    permissions: &security,
                    ..good
                },
                17
            ),
            Ok(())
        );
        for bad in [
            Access {
                direct: false,
                ..good
            },
            Access {
                domain: None,
                ..good
            },
            Access {
                domain: Some(18),
                ..good
            },
            Access {
                user: (0, 42),
                admin: (0, 42),
                ..good
            },
            Access {
                user: (1, 0),
                admin: (1, 0),
                ..good
            },
            Access {
                admin: (2, 42),
                ..good
            },
            Access {
                admin: (1, 7),
                ..good
            },
            Access {
                admin_scope: None,
                ..good
            },
            Access {
                admin_scope: Some(18),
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
            Access {
                classes: Some(&names(&["audit"])),
                ..good
            },
            Access {
                classes: Some(&names(&["security", "audit"])),
                ..good
            },
            Access {
                permissions: &names(&["users.read"]),
                ..good
            },
            Access {
                permissions: &names(&["security.write", "users.impersonate"]),
                ..good
            },
            Access {
                permissions: &names(&["security.write", "system.config"]),
                ..good
            },
        ] {
            assert_eq!(authorize(bad, 17), Err(Forbidden));
        }
    }

    #[test]
    fn authorization_precedes_transient_state_clock_policy_and_replay() {
        let mut g = guard();
        let denied = Access {
            roles: 2,
            ..admin()
        };
        assert_eq!(check(&mut g, POLICY, request(1), 100), Ok(()));
        let mut invalid = live(STRICT);
        invalid.policy.max_entries = 0;
        for state in [State::Active, State::Unknown, State::Quarantined] {
            invalid.state = state;
            assert_eq!(
                g.check(&(), &denied, invalid, request(0), -1),
                Err(Forbidden)
            );
            let snapshot = Live {
                state,
                ..live(STRICT)
            };
            assert_eq!(
                g.check(&(), &denied, snapshot, request(1), 101),
                Err(Forbidden)
            );
        }
        for (state, reason) in [(State::Unknown, Unknown), (State::Quarantined, Quarantined)] {
            let snapshot = Live {
                state,
                ..live(STRICT)
            };
            assert_eq!(
                g.check(&(), &admin(), snapshot, request(2), 101),
                Err(reason)
            );
        }
        assert_eq!(g.held_floor, POLICY);
        assert_eq!(check(&mut g, POLICY, request(2), 100), Ok(()));
    }

    #[test]
    fn disjoint_or_malformed_policy_and_bad_clock_are_atomic() {
        let mut g = guard();
        let get = Policy {
            allowed_methods: ALLOW_GET,
            ..POLICY
        };
        assert_eq!(check(&mut g, get, request(1), 100), Ok(()));
        let disjoint = Policy {
            allowed_methods: ALLOW_HEAD,
            enabled: false,
            ..STRICT
        };
        assert!(disjoint.validate().is_ok());
        for bad in [
            disjoint,
            Policy {
                allowed_methods: 0,
                ..STRICT
            },
            Policy {
                allowed_methods: 5,
                ..STRICT
            },
            Policy {
                max_ticket_age_ms: 0,
                ..STRICT
            },
            Policy {
                max_ticket_age_ms: MAX_WINDOW_MS + 1,
                ..STRICT
            },
            Policy {
                skew_window_ms: 0,
                ..STRICT
            },
            Policy {
                skew_window_ms: 501,
                ..STRICT
            },
            Policy {
                skew_window_ms: MAX_CLOCK_SKEW_MS + 1,
                max_ticket_age_ms: MAX_WINDOW_MS,
                ..STRICT
            },
            Policy {
                max_early_data_bytes: 0,
                ..STRICT
            },
            Policy {
                max_early_data_bytes: MAX_EARLY_DATA_BYTES + 1,
                ..STRICT
            },
            Policy {
                max_entries: 0,
                ..STRICT
            },
            Policy {
                max_entries: usize::MAX,
                ..STRICT
            },
        ] {
            assert_eq!(check(&mut g, bad, request(2), 5000), Err(InvalidPolicy));
        }
        for now in [-1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(check(&mut g, STRICT, request(2), now), Err(InvalidClock));
        }
        assert_eq!(g.held_floor, get);
        assert_eq!(g.last_now, 100);
        assert_eq!(g.entries.len(), 1);
        assert_eq!(check(&mut g, POLICY, request(1), 100), Err(Replayed));
        assert_eq!(check(&mut g, POLICY, request(2), 100), Ok(()));
    }

    #[test]
    fn stale_looser_policy_cannot_reopen_any_limit_even_after_rejection() {
        let mut g = guard();
        let mut req = request(1);
        req.data.operation = http("HEAD");
        assert_eq!(check(&mut g, STRICT, req, 100), Err(UnsafeRequest));
        assert_eq!(check(&mut g, POLICY, req, 100), Err(UnsafeRequest));
        req = request(1);
        req.data.bytes = 65;
        assert_eq!(check(&mut g, POLICY, req, 100), Err(EarlyDataLimit));
        req = request(1);
        req.data.obfuscated_ticket_age = ADD.wrapping_add(102);
        assert_eq!(check(&mut g, POLICY, req, 100), Err(AgeSkew));
        assert_eq!(check(&mut g, POLICY, request(1), 100), Ok(()));
        assert_eq!(check(&mut g, POLICY, request(2), 100), Err(Capacity));
        req.data.obfuscated_ticket_age = ADD.wrapping_add(500);
        assert_eq!(check(&mut g, POLICY, req, 500), Err(Expired));
        assert_eq!(g.held_floor, STRICT);
        let off = Policy {
            enabled: false,
            ..POLICY
        };
        req = request(3);
        req.data.ticket.issued_ms = 400;
        assert_eq!(check(&mut g, off, req, 500), Err(Disabled));
        assert_eq!(check(&mut g, POLICY, req, 500), Err(Disabled));
        assert!(!g.held_floor.enabled);
    }

    #[test]
    fn only_exact_replay_safe_reads_qualify() {
        let mut g = guard();
        let mut req = request(1);
        for method in [
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
            "DATA",
            "OPTIONS",
            "get",
            "GET ",
            "GET\r\n",
            "GET\u{c}",
            "GET\u{a0}",
            "GET\u{115f}",
            "GET\u{1160}",
            "GET\u{3164}",
            "GET\u{ffa0}",
            "GET\u{fe00}",
            "GET\u{fe0f}",
            "HEAD\u{e0100}",
            "HEAD\u{e01ef}",
        ] {
            req.data.operation = http(method);
            assert_eq!(check(&mut g, POLICY, req, 100), Err(UnsafeRequest));
        }
        for op in [
            Operation::SmtpData,
            Operation::ImapAppend,
            Operation::Other,
            Operation::Http {
                method: "GET",
                route_replay_safe: false,
            },
        ] {
            req.data.operation = op;
            assert_eq!(check(&mut g, POLICY, req, 100), Err(UnsafeRequest));
        }
        req.data.operation = http("HEAD");
        assert_eq!(check(&mut g, POLICY, req, 100), Ok(()));
        assert_eq!(check(&mut g, POLICY, request(2), 100), Ok(()));
    }

    #[test]
    fn tls13_verified_psk_and_both_plaintext_limits_are_mandatory() {
        let mut g = guard();
        let mut req = request(1);
        req.data.version = 0x0303;
        assert_eq!(check(&mut g, POLICY, req, 100), Err(VersionRejected));
        req = request(1);
        for psk in [Psk::Unknown, Psk::Downgraded] {
            req.data.psk = psk;
            assert_eq!(check(&mut g, POLICY, req, 100), Err(Unverified));
        }
        req = request(1);
        for bytes in [0, 129, usize::MAX] {
            req.data.bytes = bytes;
            assert_eq!(check(&mut g, POLICY, req, 100), Err(EarlyDataLimit));
        }
        req.data.bytes = 128;
        for cap in [0, 127, MAX_EARLY_DATA_BYTES + 1] {
            req.data.ticket.max_early_data_size = cap;
            assert_eq!(check(&mut g, POLICY, req, 100), Err(EarlyDataLimit));
        }
        req.data.ticket.max_early_data_size = 128;
        assert_eq!(check(&mut g, POLICY, req, 100), Ok(()));
    }

    #[test]
    fn checked_issuance_and_both_age_bounds_after_wire_wraparound() {
        let mut req = request(1);
        for issued in [-1, 101, i64::MAX] {
            req.data.ticket.issued_ms = issued;
            assert_eq!(check(&mut guard(), POLICY, req, 100), Err(InvalidTicket));
        }
        let near_end = i64::MAX - i64::from(MAX_WINDOW_MS);
        req.data.ticket.issued_ms = near_end;
        req.data.ticket.lifetime_secs = MAX_TICKET_LIFETIME_SECS;
        assert_eq!(
            check(&mut guard(), POLICY, req, near_end),
            Err(InvalidTicket)
        );
        req = request(1);
        for lifetime in [0, MAX_TICKET_LIFETIME_SECS + 1, u32::MAX] {
            req.data.ticket.lifetime_secs = lifetime;
            assert_eq!(check(&mut guard(), POLICY, req, 100), Err(InvalidTicket));
        }
        for (elapsed, reported, lifetime, expected) in [
            (0, 0, 1, Ok(())),
            (100, 91, 3, Ok(())),
            (100, 90, 3, Err(AgeSkew)),
            (100, 110, 3, Err(AgeSkew)),
            (100, u32::MAX, 3, Err(Expired)),
            (999, 1000, 1, Err(Expired)),
            (1000, 999, 1, Err(Expired)),
            (1999, 1999, 3, Ok(())),
            (1999, 2000, 3, Err(Expired)),
            (2000, 1999, 3, Err(Expired)),
        ] {
            req.data.ticket.lifetime_secs = lifetime;
            req.data.obfuscated_ticket_age = ADD.wrapping_add(reported);
            assert_eq!(check(&mut guard(), POLICY, req, elapsed), expected);
        }
    }

    #[test]
    fn reject_zero_or_reused_digest_independently_without_poisoning_other_tickets() {
        let mut g = guard();
        for id in [0, 255] {
            assert_eq!(check(&mut g, POLICY, request(id), 100), Err(InvalidTicket));
        }
        assert_eq!(check(&mut g, POLICY, request(1), 100), Ok(()));
        let mut altered = request(1);
        altered.data.operation = http("HEAD");
        altered.data.ticket.binder_sha256 = [88; 32];
        altered.data.obfuscated_ticket_age = ADD.wrapping_add(101);
        assert_eq!(check(&mut g, POLICY, altered, 101), Err(Replayed));
        let mut other = request(2);
        other.data.ticket.binder_sha256 = request(1).data.ticket.binder_sha256;
        assert_eq!(check(&mut g, POLICY, other, 101), Err(Replayed));
        assert_eq!(check(&mut g, POLICY, request(2), 101), Ok(()));
        assert_eq!(check(&mut g, POLICY, request(1), 101), Err(Replayed));
        assert_eq!(g.entries.len(), 2);
    }

    #[test]
    fn capacity_shrink_preserves_live_strikes_and_expiry_never_reopens_them() {
        let mut g = guard();
        let mut first = request(1);
        first.data.ticket.lifetime_secs = 1;
        assert_eq!(check(&mut g, POLICY, first, 100), Ok(()));
        assert_eq!(check(&mut g, POLICY, request(2), 100), Ok(()));
        let one = Policy {
            max_entries: 1,
            ..POLICY
        };
        assert_eq!(check(&mut g, one, request(3), 100), Err(Capacity));
        assert_eq!(check(&mut g, POLICY, first, 100), Err(Replayed));
        assert_eq!(check(&mut g, POLICY, request(2), 100), Err(Replayed));
        let mut fresh = request(3);
        fresh.data.ticket.issued_ms = 900;
        assert_eq!(check(&mut g, POLICY, fresh, 1000), Err(Capacity));
        assert_eq!(g.entries.len(), 1);
        assert_eq!(check(&mut g, POLICY, first, 1000), Err(Expired));
        assert_eq!(check(&mut g, POLICY, first, 100), Err(InvalidClock));
        // A tighter age cap also expires the remaining strike.
        assert_eq!(check(&mut g, STRICT, fresh, 1000), Ok(()));
        assert_eq!(check(&mut g, POLICY, request(2), 1000), Err(Expired));
        assert_eq!(check(&mut g, POLICY, fresh, 1000), Err(Replayed));
    }
}
