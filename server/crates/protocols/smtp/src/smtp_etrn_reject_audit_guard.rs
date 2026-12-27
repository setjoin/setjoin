//! Reject legacy probes before directory lookup, queue access or role reversal.
//! Share one guard across all sockets of a trusted listener generation. Discard
//! command arguments at the listener, including on authenticated connections.
//! The mask selects rejections eligible for audit. No outcome permits dispatch.
//! Restore authoritative policy and fences on restart. Rate history is local.
#![forbid(unsafe_code)]

pub use crate::smtp_auth_mech_floor_guard::{Binding, Evidence, MAX_PER_IP, MAX_WINDOW_SECS};
pub use crate::vrfy_expn_disable_guard::MAX_EVENTS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;

pub const VRFY: u8 = 1;
pub const EXPN: u8 = 1 << 1;
pub const ETRN: u8 = 1 << 2;
pub const ATRN: u8 = 1 << 3;
pub const ALL_VERBS: u8 = VRFY | EXPN | ETRN | ATRN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Command {
    Vrfy = VRFY,
    Expn = EXPN,
    Etrn = ETRN,
    Atrn = ATRN,
}

impl Command {
    /// Exact token from the SMTP space split, without trimming or decoding.
    pub fn from_verb(verb: &str) -> Option<Self> {
        if verb.len() != 4 {
            return None;
        }
        if verb.eq_ignore_ascii_case("VRFY") {
            Some(Self::Vrfy)
        } else if verb.eq_ignore_ascii_case("EXPN") {
            Some(Self::Expn)
        } else if verb.eq_ignore_ascii_case("ETRN") {
            Some(Self::Etrn)
        } else if verb.eq_ignore_ascii_case("ATRN") {
            Some(Self::Atrn)
        } else {
            None
        }
    }

    pub const fn reply(self) -> &'static str {
        match self {
            Self::Vrfy => "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            Self::Expn | Self::Etrn | Self::Atrn => "502 5.5.1 Command not implemented\r\n",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty subset of ALL_VERBS for which a rejection can emit an event.
    pub banned_verbs: u8,
    /// Shared across all four verbs and reconnects within the rolling window.
    pub max_per_ip: u32,
    pub window_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.banned_verbs == 0
            || self.banned_verbs & !ALL_VERBS != 0
            || !(1..=MAX_PER_IP).contains(&self.max_per_ip)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            banned_verbs: self.banned_verbs & live.banned_verbs,
            max_per_ip: self.max_per_ip.min(live.max_per_ip),
            window_secs: self.window_secs.max(live.window_secs),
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
pub struct Request {
    pub binding: Binding,
    pub command: Command,
    /// Actual socket peer, independent of the SMTP greeting and argument.
    pub peer: IpAddr,
}

/// Internal only. Never log a suppressed attempt as a separate event.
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
    OutsideMask,
    RateLimit,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub rejected: Command,
}

#[must_use = "send only the fixed reply and emit at most the admitted audit event"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub reply: &'static str,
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

pub struct SmtpEtrnRejectAuditGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    buckets: HashMap<Key, u32>,
    // One timestamp per emitted event bounds both collections by MAX_EVENTS.
    charges: VecDeque<(i64, Key)>,
}

impl SmtpEtrnRejectAuditGuard {
    /// Start from the trusted floor for this listener generation.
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

    /// Supply fresh sealed principals for the listener policy administrator,
    /// independent of SMTP AUTH. Sample nondecreasing seconds under the lock.
    pub fn reject(
        &mut self,
        live: Live,
        request: Request,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Decision {
        self.decide(live, request, || Access::from_principals(user, admin), now)
    }

    fn decide<'a>(
        &mut self,
        live: Live,
        request: Request,
        access: impl FnOnce() -> Access<'a>,
        now: i64,
    ) -> Decision {
        Decision {
            reply: request.command.reply(),
            audit: self.audit(live, request, access, now),
        }
    }

    fn audit<'a>(
        &mut self,
        live: Live,
        request: Request,
        access: impl FnOnce() -> Access<'a>,
        now: i64,
    ) -> Result<Audit, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        access().authorize(self.binding.tenant_id)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if now < 0 || now < self.last_now || now.checked_add(floor.window_secs).is_none() {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.window_secs)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = floor;
        self.last_now = now;
        self.expire(cutoff)?;

        if floor.banned_verbs & request.command as u8 == 0 {
            return Err(Denial::OutsideMask);
        }
        self.charge(peer_key(request.peer)?, now)?;
        Ok(Audit {
            rejected: request.command,
        })
    }

    // Store charge times so window increases also protect outstanding charges.
    fn expire(&mut self, cutoff: i64) -> Result<(), Denial> {
        while let Some(&(at, key)) = self.charges.front() {
            if at > cutoff {
                break;
            }
            let count = self.buckets.get_mut(&key).ok_or(Denial::Capacity)?;
            *count = count.checked_sub(1).ok_or(Denial::Capacity)?;
            if *count == 0 {
                self.buckets.remove(&key);
            }
            self.charges.pop_front();
        }
        Ok(())
    }

    fn charge(&mut self, key: Key, now: i64) -> Result<(), Denial> {
        let used = self.buckets.get(&key).copied().unwrap_or(0);
        if used >= self.held_floor.max_per_ip {
            return Err(Denial::RateLimit);
        }
        if self.charges.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }
        let next = used.checked_add(1).ok_or(Denial::Capacity)?;
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if used == 0 {
            self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.buckets.insert(key, next);
        self.charges.push_back((now, key));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Command::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 981_723_654,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        banned_verbs: ALL_VERBS,
        max_per_ip: 2,
        window_secs: 10,
    };
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const REQUEST: Request = Request {
        binding: BINDING,
        command: Vrfy,
        peer: IpAddr::V4(PEER),
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            policy: POLICY,
        }
    }

    fn guard() -> SmtpEtrnRejectAuditGuard {
        SmtpEtrnRejectAuditGuard::new(BINDING, POLICY).unwrap()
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
            g: &mut SmtpEtrnRejectAuditGuard,
            snapshot: Live,
            request: Request,
            now: i64,
        ) -> Result<Audit, Denial> {
            g.decide(snapshot, request, || self.access(), now).audit
        }
    }

    #[test]
    fn only_exact_legacy_tokens_reach_the_guard() {
        for bad in [
            "",
            "HELP",
            "TURN",
            "VRFYx",
            " EXPN",
            "ETRN ",
            "ATRN\t",
            "VRFY\r\n",
            "EXPN list",
        ] {
            assert_eq!(Command::from_verb(bad), None);
        }
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(Command::from_verb(&format!("VR{c}FY")), None);
        }
    }

    #[test]
    fn reply_and_audit_never_expose_input_or_allow_dispatch() {
        let f = Fixture::new();
        let unavailable = "502 5.5.1 Command not implemented\r\n";
        for (token, command, reply) in [
            (
                "vRfY",
                Vrfy,
                "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            ),
            ("ExPn", Expn, unavailable),
            ("eTRn", Etrn, unavailable),
            ("AtRN", Atrn, unavailable),
        ] {
            assert_eq!(Command::from_verb(token), Some(command));
            let mut g = guard();
            let request = Request { command, ..REQUEST };
            let event = Ok(Audit { rejected: command });
            for expected in [event, event, Err(RateLimit)] {
                let decision = g.decide(live(), request, || f.access(), 0);
                assert_eq!(
                    decision,
                    Decision {
                        reply,
                        audit: expected
                    }
                );
                let diagnostic = format!("{decision:?}");
                assert!(!diagnostic.contains(&PEER.to_string()));
                assert!(!diagnostic.contains(&BINDING.listener_id.to_string()));
                assert!(!diagnostic.contains('@'));
            }
            let mut revoked = live();
            revoked.evidence.revoked = true;
            assert_eq!(
                g.decide(revoked, request, || unreachable!(), -1),
                Decision {
                    reply,
                    audit: Err(Revoked)
                }
            );
        }
    }

    #[test]
    fn both_bindings_precede_terminal_state_and_authorization() {
        let mut g = guard();
        let mut revoked = live();
        revoked.evidence.revoked = true;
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
                SmtpEtrnRejectAuditGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ];
        for expected in [Ok(()), Err(Revoked)] {
            for binding in foreign {
                let bad = Request { binding, ..REQUEST };
                assert_eq!(
                    g.decide(revoked, bad, || unreachable!(), -1).audit,
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.decide(Live { binding, ..revoked }, REQUEST, || unreachable!(), -1)
                        .audit,
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(binding, revoked.evidence), Err(InvalidBinding));
            }
            assert_eq!(g.observe(BINDING, Evidence::default()), expected);
            assert_eq!(g.observe(BINDING, revoked.evidence), Err(Revoked));
        }
    }

    #[test]
    fn terminal_fences_only_upgrade_even_without_valid_policy_or_time() {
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
                    revoked: true,
                    aborted: true,
                    ..clear
                },
                Revoked,
            ),
            (
                Evidence {
                    disabled: true,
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
            snapshot.policy.banned_verbs = 0;
            assert_eq!(
                g.decide(snapshot, REQUEST, || unreachable!(), i64::MAX)
                    .audit,
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, clear), Err(reason));
        }
        assert_eq!(
            guard().observe(
                BINDING,
                Evidence {
                    disabled: true,
                    ..clear
                }
            ),
            Err(Disabled)
        );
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
    fn stale_snapshots_cannot_restore_verbs_raise_caps_or_shorten_windows() {
        let f = Fixture::new();
        let mut g = guard();
        let mut tight = live();
        tight.policy = Policy {
            banned_verbs: VRFY | EXPN,
            max_per_ip: 1,
            window_secs: 20,
        };
        let etrn = Request {
            command: Etrn,
            ..REQUEST
        };
        assert!(f.run(&mut g, live(), REQUEST, 0).is_ok());
        // Tightening applies to existing history and survives a refused audit.
        assert_eq!(f.run(&mut g, tight, REQUEST, 1), Err(RateLimit));
        assert_eq!(f.run(&mut g, live(), etrn, 2), Err(OutsideMask));
        assert_eq!(f.run(&mut g, live(), REQUEST, 2), Err(RateLimit));
        assert_eq!(f.run(&mut g, live(), REQUEST, 19), Err(RateLimit));
        assert_eq!(g.held_floor, tight.policy);
        assert!(f.run(&mut g, live(), REQUEST, 20).is_ok());
        let mut overlap = live();
        overlap.policy.banned_verbs = EXPN | ATRN;
        assert_eq!(f.run(&mut g, overlap, REQUEST, 21), Err(OutsideMask));
        assert_eq!(
            g.held_floor,
            Policy {
                banned_verbs: EXPN,
                ..tight.policy
            }
        );
        assert_eq!(f.run(&mut g, live(), REQUEST, 40), Err(OutsideMask));
    }

    #[test]
    fn disjoint_intersection_is_atomic_before_expiry_and_clock() {
        let f = Fixture::new();
        let mut g = guard();
        let mut first = live();
        first.policy.banned_verbs = VRFY | EXPN;
        assert!(f.run(&mut g, first, REQUEST, 5).is_ok());
        let mut disjoint = live();
        disjoint.policy = Policy {
            banned_verbs: ETRN | ATRN,
            max_per_ip: 1,
            window_secs: 30,
        };
        assert!(disjoint.policy.validate().is_ok());
        for now in [100, -1, i64::MAX] {
            assert_eq!(f.run(&mut g, disjoint, REQUEST, now), Err(InvalidPolicy));
            assert_eq!(g.held_floor, first.policy);
            assert_eq!(g.last_now, 5);
            assert_eq!((g.buckets.len(), g.charges.len()), (1, 1));
        }
        assert!(f.run(&mut g, live(), REQUEST, 5).is_ok());
        assert_eq!(f.run(&mut g, live(), REQUEST, 5), Err(RateLimit));
    }

    #[test]
    fn invalid_policy_and_time_cannot_poison_floor_or_spend_or_expire_charges() {
        let f = Fixture::new();
        let mut g = guard();
        assert!(f.run(&mut g, live(), REQUEST, 5).is_ok());
        let tight = Policy {
            banned_verbs: EXPN,
            max_per_ip: 1,
            window_secs: 11,
        };
        for policy in [
            Policy {
                banned_verbs: 0,
                ..tight
            },
            Policy {
                banned_verbs: 0x80 | VRFY,
                ..tight
            },
            Policy {
                max_per_ip: 0,
                ..tight
            },
            Policy {
                max_per_ip: MAX_PER_IP + 1,
                ..tight
            },
            Policy {
                window_secs: 0,
                ..tight
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..tight
            },
        ] {
            assert!(matches!(
                SmtpEtrnRejectAuditGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                f.run(&mut g, Live { policy, ..live() }, REQUEST, 100),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX - 10, i64::MAX] {
            assert_eq!(
                f.run(
                    &mut g,
                    Live {
                        policy: tight,
                        ..live()
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.held_floor, POLICY);
        assert_eq!(g.last_now, 5);
        assert!(f.run(&mut g, live(), REQUEST, 5).is_ok());
        assert_eq!(f.run(&mut g, live(), REQUEST, 5), Err(RateLimit));
    }

    #[test]
    fn rolling_charges_follow_canonical_peers_across_verbs_only_until_expiry() {
        let f = Fixture::new();
        let mut g = guard();
        let mapped = Request {
            command: Atrn,
            peer: PEER.to_ipv6_mapped().into(),
            ..REQUEST
        };
        let other = Request {
            command: Etrn,
            peer: Ipv6Addr::LOCALHOST.into(),
            ..REQUEST
        };
        assert!(f.run(&mut g, live(), REQUEST, 0).is_ok());
        assert!(f.run(&mut g, live(), mapped, 9).is_ok());
        assert_eq!(f.run(&mut g, live(), REQUEST, 9), Err(RateLimit));
        assert!(f.run(&mut g, live(), other, 9).is_ok());
        assert_eq!(g.buckets.len(), 2);
        assert!(f.run(&mut g, live(), REQUEST, 10).is_ok());
        assert_eq!(f.run(&mut g, live(), mapped, 18), Err(RateLimit));
        assert!(f.run(&mut g, live(), mapped, 19).is_ok());
        assert_eq!((g.buckets.len(), g.charges.len()), (1, 2));
    }

    #[test]
    fn invalid_peers_never_allocate() {
        let f = Fixture::new();
        let mut g = guard();
        for peer in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Ipv4Addr::BROADCAST.to_ipv6_mapped().into(),
            Ipv4Addr::new(224, 0, 0, 1).to_ipv6_mapped().into(),
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::from(0xff00_u128 << 112).into(),
        ] {
            assert_eq!(
                f.run(&mut g, live(), Request { peer, ..REQUEST }, 0),
                Err(InvalidPeer)
            );
        }
        assert!(g.buckets.is_empty() && g.charges.is_empty());
    }

    #[test]
    fn full_inventory_never_evicts_a_live_peer_and_reclaims_idle_keys() {
        let f = Fixture::new();
        let mut g = guard();
        for n in 1..=MAX_EVENTS {
            let peer = Ipv6Addr::from(n as u128).into();
            assert!(f
                .run(&mut g, live(), Request { peer, ..REQUEST }, 0)
                .is_ok());
        }
        assert_eq!(f.run(&mut g, live(), REQUEST, 9), Err(Capacity));
        assert_eq!((g.buckets.len(), g.charges.len()), (MAX_EVENTS, MAX_EVENTS));
        assert!(f.run(&mut g, live(), REQUEST, 10).is_ok());
        assert_eq!((g.buckets.len(), g.charges.len()), (1, 1));
    }
}
