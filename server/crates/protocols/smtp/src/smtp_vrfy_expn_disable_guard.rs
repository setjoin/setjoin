//! RFC 5321 sections 3.5 and 7.3. Intercept both commands before any lookup,
//! including after AUTH. Share one guard across all sockets and reconnects of
//! a listener generation. Restore its authoritative floor and lifecycle fences
//! on restart. The rolling peer history is process-local.
//!
//! Serialize calls and sample monotonic seconds under the lock. Release it
//! before delaying the reply and further reads. Only the fixed reply goes on
//! the wire. No result authorizes directory dispatch or list expansion.
#![forbid(unsafe_code)]

use crate::receive_connector::MAX_TARPIT_INTERVAL;
pub use crate::smtp_auth_mech_floor_guard::{Binding, Evidence, MAX_PER_IP, MAX_WINDOW_SECS};
use crate::smtp_etrn_reject_audit_guard::Command as Legacy;
pub use crate::smtp_etrn_reject_audit_guard::{EXPN, VRFY};
pub use crate::smtp_vrfy_expn_block_guard::Command;
pub use crate::vrfy_expn_disable_guard::MAX_EVENTS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

pub const ALL_VERBS: u8 = VRFY | EXPN;
const MAX_ARGUMENT_BYTES: usize = 512 - b"VRFY \r\n".len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty subset of ALL_VERBS. Only affects audit emission.
    pub audit_verbs: u8,
    /// Both commands, including malformed arguments, share this rolling cap.
    pub max_per_ip: u32,
    pub window_secs: i64,
    pub tarpit_delay: Duration,
    /// Delay even the first probe. Excess probes are always delayed.
    pub tarpit_all: bool,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.audit_verbs == 0
            || self.audit_verbs & !ALL_VERBS != 0
            || !(1..=MAX_PER_IP).contains(&self.max_per_ip)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || self.tarpit_delay.is_zero()
            || self.tarpit_delay > MAX_TARPIT_INTERVAL
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            audit_verbs: self.audit_verbs & live.audit_verbs,
            max_per_ip: self.max_per_ip.min(live.max_per_ip),
            window_secs: self.window_secs.max(live.window_secs),
            tarpit_delay: self.tarpit_delay.max(live.tarpit_delay),
            tarpit_all: self.tarpit_all || live.tarpit_all,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Actual socket address, never derived from SMTP text.
    pub peer: IpAddr,
    pub command: Command,
    /// Untrimmed text after the first SMTP space, excluding framing CRLF.
    pub argument: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidPeer,
    Capacity,
    OutsideMask,
    RateLimit,
}

/// Redacted events only. A saturated peer generates at most one tarpit event
/// until another probe fits its budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audit {
    Rejected(Command),
    InvalidArgument(Command),
    Tarpitted(Command),
}

#[must_use = "honor delay and disconnect, send only reply and emit only admitted audit events"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub reply: &'static str,
    pub delay: Duration,
    pub disconnect: bool,
    /// Internal only. Never log individual suppressed events.
    pub audit: Result<Audit, Denial>,
}

// Exact security column (including shared reads) of admin-identity's private
// PERM_CLASSES. The catalog parity test detects additions and removals.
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

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // One assignment must supply both tenant scope and unrestricted OU reach.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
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

type Key = [u8; 32];

fn peer_key(peer: IpAddr) -> Result<Key, Denial> {
    let peer = peer.to_canonical();
    if peer.is_unspecified()
        || peer.is_multicast()
        || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(Denial::InvalidPeer);
    }
    let digest = CtOutput::<Sha256>::new(match peer {
        IpAddr::V4(ip) => Sha256::digest(ip.octets()),
        IpAddr::V6(ip) => Sha256::digest(ip.octets()),
    });
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidPeer);
    }
    Ok(digest.into_bytes().into())
}

// A disabled command needs no address parser. Printable ASCII excludes all
// controls, bidi formatting, non-ASCII whitespace, fillers and selectors.
fn valid_argument(text: &str) -> bool {
    (1..=MAX_ARGUMENT_BYTES).contains(&text.len())
        && !text.starts_with([' ', '@'])
        && !text.ends_with(' ')
        && text
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b':' | b','))
}

struct Bucket {
    used: u32,
    reported: bool,
}

pub struct SmtpVrfyExpnDisableGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    buckets: HashMap<Key, Bucket>,
    // One timestamp per charged probe, including those outside the audit mask.
    charges: VecDeque<(i64, Key)>,
}

impl SmtpVrfyExpnDisableGuard {
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: initial.validate()?,
            last_now: 0,
            buckets: HashMap::new(),
            charges: VecDeque::new(),
        })
    }

    /// Feed listener-wide terminal evidence even between commands. A socket
    /// disconnect alone is never a listener abort. Stronger evidence wins.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
            (evidence.aborted, Denial::Aborted),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// The sealed principals belong to the listener policy administrator,
    /// independent of the peer's SMTP AUTH state and the listener generation.
    pub fn reject(
        &mut self,
        live: Live,
        request: Request<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Decision {
        self.decide(live, request, || Access::from_principals(user, admin), now)
    }

    fn decide<'a>(
        &mut self,
        live: Live,
        request: Request<'_>,
        access: impl FnOnce() -> Access<'a>,
        now: i64,
    ) -> Decision {
        let verb = match request.command {
            Command::Vrfy => Legacy::Vrfy,
            Command::Expn => Legacy::Expn,
        };
        let key = match self.check(live, request, access, now) {
            Ok(key) => key,
            Err(reason) => {
                return Decision {
                    reply: verb.reply(),
                    delay: Duration::ZERO,
                    disconnect: true,
                    audit: Err(reason),
                };
            }
        };
        let floor = self.held_floor;
        let eligible = floor.audit_verbs & verb as u8 != 0;
        let audit = self.charge(key, now, request, eligible);
        let limited = matches!(
            audit,
            Ok(Audit::Tarpitted(_)) | Err(Denial::RateLimit | Denial::Capacity)
        );
        Decision {
            reply: verb.reply(),
            delay: if limited || floor.tarpit_all {
                floor.tarpit_delay
            } else {
                Duration::ZERO
            },
            disconnect: audit == Err(Denial::Capacity),
            audit,
        }
    }

    fn check<'a>(
        &mut self,
        live: Live,
        request: Request<'_>,
        access: impl FnOnce() -> Access<'a>,
        now: i64,
    ) -> Result<Key, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        access().authorize(self.binding.tenant_id)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if now < 0 || now < self.last_now || now.checked_add(MAX_WINDOW_SECS).is_none() {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.window_secs)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = floor;
        self.last_now = now;
        self.expire(cutoff)?;
        peer_key(request.peer)
    }

    // Compute expiry from the current floor so widening the window protects
    // outstanding charges. Reclaim the peer and its audit latch together.
    fn expire(&mut self, cutoff: i64) -> Result<(), Denial> {
        while let Some(&(at, key)) = self.charges.front() {
            if at > cutoff {
                break;
            }
            let bucket = self.buckets.get_mut(&key).ok_or(Denial::Capacity)?;
            bucket.used = bucket.used.checked_sub(1).ok_or(Denial::Capacity)?;
            if bucket.used == 0 {
                self.buckets.remove(&key);
            }
            self.charges.pop_front();
        }
        Ok(())
    }

    fn charge(
        &mut self,
        key: Key,
        now: i64,
        request: Request<'_>,
        eligible: bool,
    ) -> Result<Audit, Denial> {
        let mut existing = self.buckets.get_mut(&key);
        if let Some(bucket) = &mut existing {
            if bucket.used >= self.held_floor.max_per_ip {
                if eligible && !bucket.reported {
                    bucket.reported = true;
                    return Ok(Audit::Tarpitted(request.command));
                }
                return Err(Denial::RateLimit);
            }
        }
        if self.charges.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if let Some(bucket) = existing {
            bucket.used = bucket.used.checked_add(1).ok_or(Denial::Capacity)?;
            bucket.reported = false;
        } else {
            self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.buckets.insert(
                key,
                Bucket {
                    used: 1,
                    reported: false,
                },
            );
        }
        self.charges.push_back((now, key));
        if !eligible {
            return Err(Denial::OutsideMask);
        }
        if valid_argument(request.argument) {
            Ok(Audit::Rejected(request.command))
        } else {
            Ok(Audit::InvalidArgument(request.command))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Command::{Expn, Vrfy};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 987_654_321,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        audit_verbs: ALL_VERBS,
        max_per_ip: 2,
        window_secs: 10,
        tarpit_delay: Duration::from_secs(2),
        tarpit_all: false,
    };
    const TIGHT: Policy = Policy {
        audit_verbs: VRFY,
        max_per_ip: 1,
        window_secs: 20,
        tarpit_delay: Duration::from_secs(5),
        tarpit_all: true,
    };
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        peer: IpAddr::V4(PEER),
        command: Vrfy,
        argument: "private@example.test",
    };
    const LIST: Request<'static> = Request {
        command: Expn,
        argument: "private-list",
        ..REQUEST
    };

    fn guard() -> SmtpVrfyExpnDisableGuard {
        SmtpVrfyExpnDisableGuard::new(BINDING, POLICY).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            policy: POLICY,
        }
    }

    struct Fixture {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                classes: BTreeSet::from(["security".into()]),
                permissions: BTreeSet::from(["mail.security".into()]),
            }
        }

        fn access(&self) -> Access<'_> {
            let identity = (ActorId::new(9).unwrap(), Generation(2));
            Access {
                user: identity,
                admin: identity,
                domain: Some(BINDING.tenant_id),
                direct: true,
                admin_scope: Some(BINDING.tenant_id),
                roles: 1,
                unconfined: true,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn run(
            &self,
            g: &mut SmtpVrfyExpnDisableGuard,
            snapshot: Live,
            request: Request<'_>,
            now: i64,
        ) -> Result<Audit, Denial> {
            g.decide(snapshot, request, || self.access(), now).audit
        }
    }

    #[test]
    fn no_probe_or_failure_changes_the_wire_reply_or_discloses_input() {
        let f = Fixture::new();
        for (token, request, reply) in [
            (
                "vRfY",
                REQUEST,
                "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            ),
            ("ExPn", LIST, "502 5.5.1 Command not implemented\r\n"),
        ] {
            let cmd = request.command;
            assert_eq!(Command::from_verb(token), Some(cmd));
            let mut g = guard();
            for (argument, audit, delay) in [
                (request.argument, Ok(Audit::Rejected(cmd)), Duration::ZERO),
                ("missing", Ok(Audit::Rejected(cmd)), Duration::ZERO),
                ("bad\r\n", Ok(Audit::Tarpitted(cmd)), POLICY.tarpit_delay),
                (request.argument, Err(RateLimit), POLICY.tarpit_delay),
            ] {
                let d = g.decide(
                    live(),
                    Request {
                        argument,
                        ..request
                    },
                    || f.access(),
                    0,
                );
                assert_eq!(
                    d,
                    Decision {
                        reply,
                        delay,
                        disconnect: false,
                        audit
                    }
                );
                let diagnostic = format!("{d:?}");
                assert!(!diagnostic.contains(argument));
                assert!(!diagnostic.contains(&PEER.to_string()));
                assert!(!diagnostic.contains(&BINDING.listener_id.to_string()));
            }
            let mut denied = live();
            denied.evidence.revoked = true;
            let d = g.decide(denied, request, || unreachable!(), -1);
            assert_eq!(d.reply, reply);
            assert!(d.disconnect);
            assert_eq!(d.audit, Err(Revoked));
        }
    }

    #[test]
    fn malformed_probes_are_charged_before_argument_validation() {
        let f = Fixture::new();
        for bad in [
            "",
            " leading",
            "trailing ",
            "@relay:target",
            "a,b",
            "x\r\nNOOP",
            &"x".repeat(MAX_ARGUMENT_BYTES + 1),
        ] {
            let mut g = guard();
            for request in [REQUEST, LIST] {
                let d = g.decide(
                    live(),
                    Request {
                        argument: bad,
                        ..request
                    },
                    || f.access(),
                    0,
                );
                assert_eq!(d.audit, Ok(Audit::InvalidArgument(request.command)));
                assert_eq!(d.delay, Duration::ZERO);
                assert!(!d.disconnect);
            }
            assert_eq!(
                f.run(&mut g, live(), REQUEST, 0),
                Ok(Audit::Tarpitted(Vrfy))
            );
        }
        assert!(valid_argument(&"x".repeat(MAX_ARGUMENT_BYTES)));
        for c in ('\0'..='\x1f')
            .chain('\x7f'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{2028}', '\u{202e}', '\u{2066}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert!(!valid_argument(&format!("a{c}b")));
            assert_eq!(Command::from_verb(&format!("EX{c}PN")), None);
        }
        for token in [" VRFY", "VRFYx", "EXPN ", "HELP", "EXPN\tlist"] {
            assert_eq!(Command::from_verb(token), None);
        }
    }

    #[test]
    fn foreign_bindings_cannot_install_or_read_latches() {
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
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SmtpVrfyExpnDisableGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard();
        let mut revoked = live();
        revoked.evidence.revoked = true;
        revoked.evidence.quarantined = true;
        for expected in [Ok(()), Err(Revoked)] {
            for binding in [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    listener_id: 2,
                    ..BINDING
                },
                Binding {
                    generation: Generation(0),
                    ..BINDING
                },
                Binding {
                    generation: Generation(5),
                    ..BINDING
                },
            ] {
                let foreign = Request { binding, ..REQUEST };
                for (snapshot, request) in
                    [(revoked, foreign), (Live { binding, ..revoked }, REQUEST)]
                {
                    assert_eq!(
                        g.decide(snapshot, request, || unreachable!(), -1).audit,
                        Err(InvalidBinding)
                    );
                }
                assert_eq!(g.observe(binding, revoked.evidence), Err(InvalidBinding));
            }
            assert_eq!(g.observe(BINDING, Evidence::default()), expected);
            assert_eq!(g.observe(BINDING, revoked.evidence), Err(Revoked));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_escalates() {
        let mut g = guard();
        let clear = Evidence::default();
        for (evidence, reason) in [
            (
                Evidence {
                    aborted: true,
                    ..clear
                },
                Aborted,
            ),
            (
                Evidence {
                    disabled: true,
                    ..clear
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    aborted: true,
                    ..clear
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    ..clear
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..clear
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..clear
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..clear
                },
                LegalHold,
            ),
        ] {
            let mut snapshot = live();
            snapshot.evidence = evidence;
            snapshot.policy.window_secs = 0;
            assert_eq!(
                g.decide(snapshot, REQUEST, || unreachable!(), i64::MAX)
                    .audit,
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, clear), Err(reason));
            assert_eq!(
                g.observe(
                    BINDING,
                    Evidence {
                        aborted: true,
                        ..clear
                    }
                ),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_peer_inventory() {
        let f = Fixture::new();
        let a = f.access();
        let zero = (a.user.0, Generation(0));
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        let mut g = guard();
        let mut quarantined = live();
        quarantined.evidence.quarantined = true;
        let mut invalid = live();
        invalid.policy.max_per_ip = 0;
        let bad_peer = Request {
            peer: Ipv6Addr::UNSPECIFIED.into(),
            ..REQUEST
        };
        for denied in [
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access { direct: false, ..a },
            Access {
                admin: (ActorId::new(8).unwrap(), a.user.1),
                ..a
            },
            Access {
                admin: (a.user.0, Generation(3)),
                ..a
            },
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { global: true, ..a },
            Access { classes: None, ..a },
            Access {
                classes: Some(&mixed),
                ..a
            },
        ] {
            for (snapshot, request, now) in [
                (quarantined, REQUEST, 1),
                (invalid, REQUEST, 1),
                (live(), REQUEST, i64::MAX),
                (live(), bad_peer, 1),
                (live(), REQUEST, 1),
            ] {
                assert_eq!(
                    g.decide(snapshot, request, || denied, now).audit,
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(f.run(&mut g, quarantined, REQUEST, -1), Err(Quarantined));
        assert_eq!(g.last_now, 0);
        assert!(g.buckets.is_empty());
        assert!(f.run(&mut g, live(), REQUEST, 0).is_ok());
    }

    #[test]
    fn permission_subset_matches_security_column_including_shared_reads() {
        let catalog = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: BTreeSet<_> = catalog
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
        let mut f = Fixture::new();
        f.permissions = expected.into_iter().map(String::from).collect();
        assert_eq!(f.access().authorize(7), Ok(()));
        f.permissions.insert("unknown".into());
        assert_eq!(f.access().authorize(7), Err(Forbidden));
        for permissions in [
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["mail.security.extra".into()]),
            BTreeSet::from(["mail.security".into(), "users.impersonate".into()]),
            BTreeSet::from(["mail.security".into(), "mail.pipeline".into()]),
            BTreeSet::from(["mail.security".into(), "unknown".into()]),
        ] {
            f.permissions = permissions;
            assert_eq!(f.access().authorize(7), Err(Forbidden));
        }
    }

    #[test]
    fn stale_looser_policy_never_relaxes_any_field_even_after_a_refusal() {
        let f = Fixture::new();
        let mut g = guard();
        // An unreported EXPN still uses the shared quota.
        let masked = Live {
            policy: Policy {
                audit_verbs: VRFY,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(f.run(&mut g, masked, LIST, 0), Err(OutsideMask));
        let tight = Live {
            policy: TIGHT,
            ..live()
        };
        assert_eq!(f.run(&mut g, tight, LIST, 1), Err(RateLimit));
        assert_eq!(
            f.run(&mut g, live(), REQUEST, 10),
            Ok(Audit::Tarpitted(Vrfy))
        );
        assert_eq!(f.run(&mut g, live(), LIST, 19), Err(RateLimit));
        let d = g.decide(live(), LIST, || f.access(), 20);
        assert_eq!(d.audit, Err(OutsideMask));
        assert_eq!(d.delay, TIGHT.tarpit_delay);
        assert_eq!(g.held_floor, TIGHT);
    }

    #[test]
    fn invalid_and_disjoint_refreshes_and_bad_time_leave_history_intact() {
        let f = Fixture::new();
        let mut g = guard();
        let initial = Policy {
            audit_verbs: VRFY,
            ..POLICY
        };
        assert!(f
            .run(
                &mut g,
                Live {
                    policy: initial,
                    ..live()
                },
                REQUEST,
                5
            )
            .is_ok());
        let disjoint = Policy {
            audit_verbs: EXPN,
            ..TIGHT
        };
        assert!(disjoint.validate().is_ok());
        for now in [100, -1, i64::MAX] {
            assert_eq!(
                f.run(
                    &mut g,
                    Live {
                        policy: disjoint,
                        ..live()
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                audit_verbs: 0,
                ..TIGHT
            },
            Policy {
                audit_verbs: VRFY | 0x80,
                ..TIGHT
            },
            Policy {
                max_per_ip: 0,
                ..TIGHT
            },
            Policy {
                max_per_ip: MAX_PER_IP + 1,
                ..TIGHT
            },
            Policy {
                window_secs: 0,
                ..TIGHT
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..TIGHT
            },
            Policy {
                tarpit_delay: Duration::ZERO,
                ..TIGHT
            },
            Policy {
                tarpit_delay: Duration::MAX,
                ..TIGHT
            },
        ] {
            assert!(matches!(
                SmtpVrfyExpnDisableGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                f.run(&mut g, Live { policy, ..live() }, REQUEST, 100),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                f.run(
                    &mut g,
                    Live {
                        policy: TIGHT,
                        ..live()
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.held_floor, initial);
        assert_eq!(g.last_now, 5);
        assert_eq!((g.buckets.len(), g.charges.len()), (1, 1));
        assert_eq!(f.run(&mut g, live(), REQUEST, 5), Ok(Audit::Rejected(Vrfy)));
        assert_eq!(
            f.run(&mut g, live(), REQUEST, 5),
            Ok(Audit::Tarpitted(Vrfy))
        );
    }

    #[test]
    fn rolling_expiry_and_tarpit_latches_follow_canonical_peers() {
        let f = Fixture::new();
        let mut g = guard();
        let mapped = Request {
            peer: PEER.to_ipv6_mapped().into(),
            ..LIST
        };
        let other = Request {
            peer: Ipv6Addr::LOCALHOST.into(),
            ..REQUEST
        };
        for (request, now, expected) in [
            (REQUEST, 0, Ok(Audit::Rejected(Vrfy))),
            (mapped, 9, Ok(Audit::Rejected(Expn))),
            (REQUEST, 9, Ok(Audit::Tarpitted(Vrfy))),
            (mapped, 9, Err(RateLimit)),
            (other, 9, Ok(Audit::Rejected(Vrfy))),
            (other, 9, Ok(Audit::Rejected(Vrfy))),
            (other, 9, Ok(Audit::Tarpitted(Vrfy))),
            (REQUEST, 10, Ok(Audit::Rejected(Vrfy))),
            (mapped, 18, Ok(Audit::Tarpitted(Expn))),
            (other, 18, Err(RateLimit)),
            (REQUEST, 19, Ok(Audit::Rejected(Vrfy))),
        ] {
            assert_eq!(f.run(&mut g, live(), request, now), expected);
        }
        assert_eq!((g.buckets.len(), g.charges.len()), (1, 2));
        assert_eq!(f.run(&mut g, live(), other, 29), Ok(Audit::Rejected(Vrfy)));
        assert_eq!((g.buckets.len(), g.charges.len()), (1, 1));
    }

    #[test]
    fn invalid_peers_never_allocate_and_capacity_recovers_at_expiry() {
        let f = Fixture::new();
        let mut g = guard();
        for peer in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Ipv4Addr::BROADCAST.to_ipv6_mapped().into(),
            Ipv4Addr::new(224, 0, 0, 1).into(),
            Ipv6Addr::UNSPECIFIED.into(),
        ] {
            assert_eq!(
                f.run(&mut g, live(), Request { peer, ..REQUEST }, 0),
                Err(InvalidPeer)
            );
        }
        assert!(g.buckets.is_empty() && g.charges.is_empty());
        for i in 1..=MAX_EVENTS {
            let peer = Ipv6Addr::from(i as u128).into();
            assert_eq!(
                f.run(&mut g, live(), Request { peer, ..REQUEST }, 0),
                Ok(Audit::Rejected(Vrfy))
            );
        }
        let d = g.decide(live(), REQUEST, || f.access(), 9);
        assert_eq!(d.audit, Err(Capacity));
        assert_eq!(d.delay, POLICY.tarpit_delay);
        assert!(d.disconnect);
        assert_eq!(
            f.run(&mut g, live(), REQUEST, 10),
            Ok(Audit::Rejected(Vrfy))
        );
        assert_eq!((g.buckets.len(), g.charges.len()), (1, 1));
    }
}
