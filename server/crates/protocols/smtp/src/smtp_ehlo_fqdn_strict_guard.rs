//! RFC 5321 greeting admission for a single tenant listener generation.
//! Serialize checks across sockets. Supply the complete trusted self-domain
//! inventory on first use and restore it, the floor and fences after restart.
//! Each command has its own server-issued attempt digest, stable on retry.
//! Only accepted commands consume keys. Replay history is process-local.
//! A successful greeting confers no authentication or relay permission.
#![forbid(unsafe_code)]

pub use crate::ehlo_helo_syntax_guard::{Identity, MAX_ARGUMENT_OCTETS};
pub use crate::smtp_auth_mech_floor_guard::{Binding, Evidence, MAX_WINDOW_SECS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const EHLO: u8 = 1;
pub const HELO: u8 = 2;
pub const ALL_VERBS: u8 = EHLO | HELO;
pub const MAX_SELF_DOMAINS: usize = 64;
const MAX_REPLAYS: usize = 4096;
const MAX_DNS_OCTETS: usize = 253;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub allowed_verbs: u8,
    pub require_fqdn: bool,
    /// EHLO only. A literal must always match the canonical socket peer.
    pub allow_address_literals: bool,
    pub max_argument_octets: usize,
    pub replay_window_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        let minimum = if self.require_fqdn { 3 } else { 1 };
        if self.allowed_verbs == 0
            || self.allowed_verbs & !ALL_VERBS != 0
            || !(minimum..=MAX_ARGUMENT_OCTETS).contains(&self.max_argument_octets)
            || !(1..=MAX_WINDOW_SECS).contains(&self.replay_window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            allowed_verbs: self.allowed_verbs & live.allowed_verbs,
            require_fqdn: self.require_fqdn || live.require_fqdn,
            allow_address_literals: self.allow_address_literals && live.allow_address_literals,
            max_argument_octets: self.max_argument_octets.min(live.max_argument_octets),
            replay_window_secs: self.replay_window_secs.max(live.replay_window_secs),
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy,
    /// Nonempty ASCII FQDNs. Protection includes subdomains and can only
    /// grow within this generation, even if an older snapshot is replayed.
    pub self_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Split at the first SMTP space. Preserve every argument octet after it.
    pub verb: &'a str,
    pub argument: &'a str,
    pub peer: IpAddr,
    /// Current SMTP AUTH principal from this connection, cleared on STARTTLS.
    pub peer_user: Option<&'a UserPrincipal>,
    pub attempt_digest: [u8; 32],
}

/// Internal reasons only. Send a fixed refusal without disclosing inventory.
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
    InvalidInventory,
    InvalidPeer,
    InvalidDigest,
    Replay,
    InvalidVerb,
    InvalidArgument,
    InvalidDomain,
    InvalidLiteral,
    SelfImpersonation,
    Capacity,
}

// Exact security column of admin-identity's private PERM_CLASSES. Shared
// reads are valid with the security class. See the catalog parity test.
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
struct User {
    actor: ActorId,
    generation: Generation,
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for User {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            actor: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl User {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct || self.generation == Generation(0) || self.domain != Some(tenant) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: User,
    actor: ActorId,
    generation: Generation,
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
            user: user.into(),
            actor: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.user.require_direct_user(tenant)?;
        // Bind the two session principals to each other. The listener has
        // its own lifecycle. One role must confer both scope and OU reach.
        if self.user.actor != self.actor
            || self.user.generation != self.generation
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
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

type Key = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Key, Denial> {
    let key = Key::new(bytes.into());
    if key == Key::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(key)
}

fn domain_key(canonical: &str) -> Result<Key, Denial> {
    nonzero(Sha256::digest(canonical.as_bytes()).into())
}

pub struct SmtpEhloFqdnStrictGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    protected: Vec<Key>,
    replays: Vec<(Key, i64)>,
}

impl SmtpEhloFqdnStrictGuard {
    /// Start with the trusted policy floor for this listener generation.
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
            protected: Vec::new(),
            replays: Vec::new(),
        })
    }

    /// Clockless listener evidence. Never promote a socket abort to a
    /// listener abort. Quarantine is transient and requires authorization.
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

    /// Check before accepting a greeting. Supply fresh sealed listener admin
    /// principals independently of SMTP AUTH, and nondecreasing Unix seconds.
    pub fn admit(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Result<Identity, Denial> {
        self.check(live, request, || Access::from_principals(user, admin), now)
    }

    fn check<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        access: impl FnOnce() -> Access<'a>,
        now: i64,
    ) -> Result<Identity, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        access().authorize(self.binding.tenant_id)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.tighten(live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(floor.replay_window_secs)
            .ok_or(Denial::InvalidClock)?;
        let peer = request.peer.to_canonical();
        let protected = self.inventory(live.self_domains)?;

        // Commit only a completely valid snapshot, even on a bad greeting.
        // Store admission times so longer windows also cover outstanding keys.
        self.held_floor = floor;
        self.protected = protected;
        self.last_now = now;
        self.replays.retain(|(_, at)| *at > cutoff);

        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Denial::InvalidPeer);
        }
        let key = nonzero(request.attempt_digest)?;
        if self.replays.iter().any(|(seen, _)| *seen == key) {
            return Err(Denial::Replay);
        }
        let identity = self.classify(
            request.verb,
            request.argument,
            peer,
            request.peer_user.map(User::from),
        )?;
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, now));
        Ok(identity)
    }

    fn inventory(&self, names: &[&str]) -> Result<Vec<Key>, Denial> {
        if !(1..=MAX_SELF_DOMAINS).contains(&names.len()) {
            return Err(Denial::InvalidInventory);
        }
        let mut keys = Vec::new();
        keys.try_reserve(MAX_SELF_DOMAINS)
            .map_err(|_| Denial::Capacity)?;
        for name in names {
            let key = domain_key(&domain(name, true, Denial::InvalidInventory)?)?;
            if keys.contains(&key) {
                return Err(Denial::InvalidInventory);
            }
            keys.push(key);
        }
        for key in &self.protected {
            if !keys.contains(key) {
                if keys.len() >= MAX_SELF_DOMAINS {
                    return Err(Denial::InvalidInventory);
                }
                keys.push(key.clone());
            }
        }
        Ok(keys)
    }

    fn classify(
        &self,
        verb: &str,
        argument: &str,
        peer: IpAddr,
        peer_user: Option<User>,
    ) -> Result<Identity, Denial> {
        if let Some(user) = peer_user {
            user.require_direct_user(self.binding.tenant_id)?;
        }
        let command = if verb.eq_ignore_ascii_case("EHLO") {
            EHLO
        } else if verb.eq_ignore_ascii_case("HELO") {
            HELO
        } else {
            return Err(Denial::InvalidVerb);
        };
        let floor = self.held_floor;
        if floor.allowed_verbs & command == 0 {
            return Err(Denial::InvalidVerb);
        }
        if argument.is_empty()
            || argument.len() > floor.max_argument_octets
            || !argument.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Denial::InvalidArgument);
        }
        if argument.starts_with('[') {
            if command != EHLO || !floor.allow_address_literals {
                return Err(Denial::InvalidLiteral);
            }
            return literal(argument, peer);
        }
        let name = domain(argument, floor.require_fqdn, Denial::InvalidDomain)?;
        if peer_user.is_none() {
            let mut suffix = name.as_str();
            while let Some((_, rest)) = suffix.split_once('.') {
                if self.protected.contains(&domain_key(suffix)?) {
                    return Err(Denial::SelfImpersonation);
                }
                suffix = rest;
            }
        }
        Ok(Identity::Domain)
    }
}

// reqwest re-exports url::Url. HTTPS runs the same special-host parser as
// url::Host::parse. Only pass bounded LDH names or canonical IPs, and refuse
// any spelling change beyond ASCII case folding. No DNS or network access.
fn parse_host(
    host: std::fmt::Arguments<'_>,
    select: fn(&reqwest::Url) -> Option<&str>,
    invalid: Denial,
) -> Result<String, Denial> {
    const PREFIX: &str = "https://";
    let mut input = String::new();
    input
        .try_reserve(PREFIX.len() + MAX_DNS_OCTETS)
        .map_err(|_| Denial::Capacity)?;
    input.push_str(PREFIX);
    input.write_fmt(host).map_err(|_| Denial::Capacity)?;
    let url = reqwest::Url::parse(&input).map_err(|_| invalid)?;
    let original = input.strip_prefix(PREFIX).ok_or(invalid)?;
    let canonical = select(&url)
        .filter(|s| s.eq_ignore_ascii_case(original))
        .ok_or(invalid)?;
    input.clear();
    input.push_str(canonical);
    Ok(input)
}

fn domain(name: &str, strict: bool, invalid: Denial) -> Result<String, Denial> {
    if name.len() > MAX_DNS_OCTETS
        || (strict && !name.contains('.'))
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid);
    }
    parse_host(format_args!("{name}"), reqwest::Url::domain, invalid)
}

fn literal(argument: &str, peer: IpAddr) -> Result<Identity, Denial> {
    let body = argument
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(Denial::InvalidLiteral)?;
    let ip = match body.split_once(':') {
        None => body.parse::<Ipv4Addr>().map(IpAddr::V4),
        Some((tag, text)) if tag.eq_ignore_ascii_case("IPv6") => {
            // RFC 5321 section 4.1.3 requires :: to replace at least two
            // groups. A dotted tail occupies two groups but one field.
            let limit = if text.contains('.') { 5 } else { 6 };
            if text.contains("::") && text.split(':').filter(|s| !s.is_empty()).count() > limit {
                return Err(Denial::InvalidLiteral);
            }
            text.parse::<Ipv6Addr>().map(IpAddr::V6)
        }
        Some(_) => return Err(Denial::InvalidLiteral),
    }
    .map_err(|_| Denial::InvalidLiteral)?
    .to_canonical();
    if ip != peer {
        return Err(Denial::InvalidLiteral);
    }
    match ip {
        IpAddr::V4(v4) => {
            parse_host(
                format_args!("{v4}"),
                reqwest::Url::host_str,
                Denial::InvalidLiteral,
            )?;
            Ok(Identity::Ipv4Literal)
        }
        IpAddr::V6(v6) => {
            parse_host(
                format_args!("[{v6}]"),
                reqwest::Url::host_str,
                Denial::InvalidLiteral,
            )?;
            Ok(Identity::Ipv6Literal)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 3,
        generation: Generation(8),
    };
    const POLICY: Policy = Policy {
        allowed_verbs: ALL_VERBS,
        require_fqdn: false,
        allow_address_literals: true,
        max_argument_octets: MAX_ARGUMENT_OCTETS,
        replay_window_secs: 10,
    };
    const STRICT: Policy = Policy {
        require_fqdn: true,
        ..POLICY
    };
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        verb: "eHlO",
        argument: "mx.example.test",
        peer: IpAddr::V4(PEER),
        peer_user: None,
        attempt_digest: [1; 32],
    };

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            policy: POLICY,
            self_domains: &["Local.Test"],
        }
    }

    fn guard() -> SmtpEhloFqdnStrictGuard {
        SmtpEhloFqdnStrictGuard::new(BINDING, POLICY).unwrap()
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
            let user = User {
                actor: ActorId::new(1).unwrap(),
                generation: Generation(2),
                domain: Some(BINDING.tenant_id),
                direct: true,
            };
            Access {
                user,
                actor: user.actor,
                generation: user.generation,
                admin_scope: user.domain,
                roles: 1,
                unconfined: true,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }
    }

    fn run(
        guard: &mut SmtpEhloFqdnStrictGuard,
        snapshot: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Identity, Denial> {
        let f = Fixture::new();
        guard.check(snapshot, request, || f.access(), now)
    }

    #[test]
    fn binding_precedes_both_observation_and_disclosure() {
        for bad in [
            Binding {
                tenant_id: 0,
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
            assert_eq!(
                SmtpEhloFqdnStrictGuard::new(bad, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut snapshot = live();
            snapshot.evidence.quarantined = true;
            let request = Request {
                binding: foreign,
                ..REQUEST
            };
            assert_eq!(run(&mut g, snapshot, request, 0), Err(InvalidBinding));
            snapshot.evidence.revoked = true;
            assert_eq!(run(&mut g, snapshot, request, 0), Err(InvalidBinding));
            assert_eq!(g.observe(foreign, snapshot.evidence), Err(InvalidBinding));
            assert_eq!(run(&mut g, live(), REQUEST, 0), Ok(Identity::Domain));
            assert_eq!(g.observe(BINDING, snapshot.evidence), Err(Revoked));
            assert_eq!(run(&mut g, live(), request, 0), Err(InvalidBinding));
            snapshot.binding = foreign;
            assert_eq!(run(&mut g, snapshot, REQUEST, 0), Err(InvalidBinding));
            assert_eq!(g.observe(foreign, Evidence::default()), Err(InvalidBinding));
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_can_only_increase() {
        let mut g = guard();
        let mut snapshot = live();
        snapshot.policy.allowed_verbs = 0;
        snapshot.evidence.aborted = true;
        assert_eq!(
            g.check(snapshot, REQUEST, || unreachable!(), -1),
            Err(Aborted)
        );
        snapshot.evidence.revoked = true;
        assert_eq!(
            g.check(snapshot, REQUEST, || unreachable!(), i64::MAX),
            Err(Revoked)
        );
        let none = Evidence::default();
        for (evidence, denial) in [
            (
                Evidence {
                    disabled: true,
                    ..none
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    ..none
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..none
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..none
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..none
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, evidence), Err(denial));
            assert_eq!(g.observe(BINDING, none), Err(denial));
        }
        let mut fresh = guard();
        assert_eq!(
            fresh.observe(
                BINDING,
                Evidence {
                    disabled: true,
                    aborted: true,
                    ..none
                }
            ),
            Err(Disabled)
        );
    }

    #[test]
    fn tenant_role_and_session_authorization_precede_all_transient_checks() {
        let f = Fixture::new();
        let a = f.access();
        assert_ne!(a.generation, BINDING.generation);
        assert_eq!(a.authorize(7), Ok(()));
        let wrong = BTreeSet::from(["system".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let mut snapshot = live();
        snapshot.policy.max_argument_octets = 0;
        snapshot.self_domains = &[];
        let mut g = guard();
        for denied in [
            Access {
                user: User {
                    direct: false,
                    ..a.user
                },
                ..a
            },
            Access {
                user: User {
                    domain: None,
                    ..a.user
                },
                ..a
            },
            Access {
                user: User {
                    domain: Some(8),
                    ..a.user
                },
                ..a
            },
            Access {
                user: User {
                    generation: Generation(0),
                    ..a.user
                },
                generation: Generation(0),
                ..a
            },
            Access {
                generation: BINDING.generation,
                ..a
            },
            Access {
                actor: ActorId::new(2).unwrap(),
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
                classes: Some(&wrong),
                ..a
            },
            Access {
                classes: Some(&mixed),
                ..a
            },
        ] {
            for quarantine in [false, true] {
                snapshot.evidence.quarantined = quarantine;
                assert_eq!(g.check(snapshot, REQUEST, || denied, -1), Err(Forbidden));
            }
        }
        assert_eq!(run(&mut g, snapshot, REQUEST, -1), Err(Quarantined));
        assert_eq!(run(&mut g, live(), REQUEST, 0), Ok(Identity::Domain));
    }

    #[test]
    fn security_subset_matches_the_permission_catalog_including_shared_reads() {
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
            BTreeSet::from(["mail.security".into(), "users.impersonate".into()]),
            BTreeSet::from(["mail.security".into(), "mail.pipeline".into()]),
            BTreeSet::from(["mail.security".into(), "unknown".into()]),
        ] {
            f.permissions = permissions;
            assert_eq!(f.access().authorize(7), Err(Forbidden));
        }
    }

    #[test]
    fn stale_policies_cannot_restore_any_limit_or_remove_self_domains() {
        let mut g = guard();
        assert_eq!(run(&mut g, live(), REQUEST, 0), Ok(Identity::Domain));
        let tight = Policy {
            allowed_verbs: EHLO,
            require_fqdn: true,
            allow_address_literals: false,
            max_argument_octets: 16,
            replay_window_secs: 20,
        };
        let snapshot = Live {
            policy: tight,
            self_domains: &["new.test"],
            ..live()
        };
        let next = Request {
            attempt_digest: [2; 32],
            ..REQUEST
        };
        assert_eq!(
            run(
                &mut g,
                snapshot,
                Request {
                    argument: "mx",
                    ..next
                },
                1
            ),
            Err(InvalidDomain)
        );
        for (verb, argument, denial) in [
            ("EHLO", "mx", InvalidDomain),
            ("HELO", "mx.test", InvalidVerb),
            ("EHLO", "[192.0.2.9]", InvalidLiteral),
            ("EHLO", "toolongname.example", InvalidArgument),
            ("EHLO", "a.NEW.test", SelfImpersonation),
            ("EHLO", "local.test", SelfImpersonation),
        ] {
            assert_eq!(
                run(
                    &mut g,
                    live(),
                    Request {
                        verb,
                        argument,
                        ..next
                    },
                    10
                ),
                Err(denial)
            );
        }
        assert_eq!(g.held_floor, tight);
        assert_eq!(run(&mut g, live(), REQUEST, 19), Err(Replay));
        assert_eq!(run(&mut g, live(), REQUEST, 20), Ok(Identity::Domain));
    }

    #[test]
    fn disjoint_or_malformed_policy_and_bad_clocks_leave_all_state_intact() {
        let mut g = guard();
        let held = Policy {
            allowed_verbs: HELO,
            ..POLICY
        };
        let request = Request {
            verb: "HELO",
            ..REQUEST
        };
        assert!(run(
            &mut g,
            Live {
                policy: held,
                ..live()
            },
            request,
            5
        )
        .is_ok());
        for policy in [
            Policy {
                allowed_verbs: EHLO,
                ..STRICT
            },
            Policy {
                allowed_verbs: 0,
                ..STRICT
            },
            Policy {
                allowed_verbs: 7,
                ..STRICT
            },
            Policy {
                replay_window_secs: 0,
                ..STRICT
            },
            Policy {
                replay_window_secs: i64::MAX,
                ..STRICT
            },
            Policy {
                max_argument_octets: usize::MAX,
                ..STRICT
            },
            Policy {
                max_argument_octets: 2,
                ..STRICT
            },
        ] {
            let invalid = Live {
                policy,
                self_domains: &["added.test"],
                ..live()
            };
            assert_eq!(run(&mut g, invalid, request, 100), Err(InvalidPolicy));
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: STRICT,
                        ..live()
                    },
                    request,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.held_floor, held);
        assert_eq!(g.last_now, 5);
        assert_eq!(g.protected.len(), 1);
        assert_eq!(run(&mut g, live(), request, 6), Err(Replay));
        // Disjoint even though the verb masks overlap.
        assert_eq!(
            STRICT.tighten(Policy {
                max_argument_octets: 2,
                ..POLICY
            }),
            Err(InvalidPolicy)
        );
    }

    #[test]
    fn incomplete_or_invalid_inventory_cannot_partially_commit() {
        let mut g = guard();
        let too_many = ["a.test"; MAX_SELF_DOMAINS + 1];
        for names in [
            &[][..],
            &["bare"],
            &["test.test", "TEST.test"],
            &["a.test", "b..test"],
            &["192.0.2.9"],
            &["x.test."],
            &["0x7f.1"],
            &["m\u{ffa0}x.test"],
            &too_many,
        ] {
            let snapshot = Live {
                self_domains: names,
                policy: STRICT,
                ..live()
            };
            assert_eq!(run(&mut g, snapshot, REQUEST, 20), Err(InvalidInventory));
        }
        assert!(g.protected.is_empty());
        assert_eq!(g.last_now, 0);
        assert_eq!(g.held_floor, POLICY);
        let names: Vec<_> = (0..MAX_SELF_DOMAINS)
            .map(|i| format!("x{i}.test"))
            .collect();
        let all: Vec<_> = names.iter().map(String::as_str).collect();
        let full = Live {
            self_domains: &all,
            ..live()
        };
        assert!(run(&mut g, full, REQUEST, 0).is_ok());
        assert_eq!(run(&mut g, live(), REQUEST, 20), Err(InvalidInventory));
        assert_eq!(run(&mut g, full, REQUEST, 1), Err(Replay));
    }

    #[test]
    fn replay_keys_are_nonzero_independent_and_reclaimed_at_the_boundary() {
        let mut g = guard();
        let zero = Request {
            attempt_digest: [0; 32],
            ..REQUEST
        };
        assert_eq!(run(&mut g, live(), zero, 0), Err(InvalidDigest));
        assert!(run(&mut g, live(), REQUEST, 0).is_ok());
        let other = Request {
            attempt_digest: [2; 32],
            ..REQUEST
        };
        assert!(run(&mut g, live(), other, 1).is_ok());
        assert_eq!(
            run(
                &mut g,
                live(),
                Request {
                    verb: "HELO",
                    argument: "other.test",
                    ..REQUEST
                },
                2
            ),
            Err(Replay)
        );
        g.replays
            .resize(MAX_REPLAYS, (nonzero([3; 32]).unwrap(), 0));
        let third = Request {
            attempt_digest: [4; 32],
            ..REQUEST
        };
        assert_eq!(run(&mut g, live(), third, 9), Err(Capacity));
        assert!(run(&mut g, live(), third, 10).is_ok());
        assert_eq!(g.replays.len(), 2);
        assert_eq!(run(&mut g, live(), other, 10), Err(Replay));
        assert!(run(&mut g, live(), other, 11).is_ok());
    }

    #[test]
    fn strict_names_are_dotted_ldh_and_never_repaired() {
        let snapshot = Live {
            policy: STRICT,
            ..live()
        };
        for verb in ["eHlO", "hElO"] {
            for argument in ["Mx-1.TesT", "xn--bcher-kva.test", "3com.test", "a.b"] {
                assert_eq!(
                    run(
                        &mut guard(),
                        snapshot,
                        Request {
                            verb,
                            argument,
                            ..REQUEST
                        },
                        0
                    ),
                    Ok(Identity::Domain)
                );
            }
            for argument in [
                "mx",
                "localhost",
                "mx.",
                ".test",
                "x..test",
                "m-.test",
                "-x.test",
                "_mx.test",
                "xn--a.test",
                "mx.test.",
                "a@mx.test",
                "mx%2etest",
                "mx.test:25",
                "mx.test/",
                "192.0.2.9",
                "0xc0000209",
                "-0.0",
                "127.1",
                "0x7f.1",
                "::1",
                "",
            ] {
                assert!(run(
                    &mut guard(),
                    snapshot,
                    Request {
                        verb,
                        argument,
                        ..REQUEST
                    },
                    0
                )
                .is_err());
            }
            assert_eq!(
                run(
                    &mut guard(),
                    live(),
                    Request {
                        verb,
                        argument: "mx",
                        ..REQUEST
                    },
                    0
                ),
                Ok(Identity::Domain)
            );
        }
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "z".repeat(61));
        assert_eq!(max.len(), MAX_DNS_OCTETS);
        assert!(domain(&max, true, InvalidDomain).is_ok());
        for long in [format!("{max}x"), format!("{label}x.test")] {
            assert_eq!(domain(&long, true, InvalidDomain), Err(InvalidDomain));
        }
        for verb in ["", "LHLO", " EHLO", "HELO ", "EHLO\r\n", "EHLO\0"] {
            assert_eq!(
                run(&mut guard(), live(), Request { verb, ..REQUEST }, 0),
                Err(InvalidVerb)
            );
        }
    }

    #[test]
    fn self_domain_requires_independent_tenant_authentication_at_label_boundaries() {
        let mut g = guard();
        assert!(run(&mut g, live(), REQUEST, 0).is_ok());
        let user = Fixture::new().access().user;
        for claim in ["LOCAL.test", "a.b.LoCaL.Test"] {
            assert_eq!(
                g.classify("EHLO", claim, REQUEST.peer, None),
                Err(SelfImpersonation)
            );
            assert_eq!(
                g.classify("HELO", claim, REQUEST.peer, Some(user)),
                Ok(Identity::Domain)
            );
            for invalid in [
                User {
                    direct: false,
                    ..user
                },
                User {
                    domain: Some(8),
                    ..user
                },
                User {
                    generation: Generation(0),
                    ..user
                },
            ] {
                assert_eq!(
                    g.classify("EHLO", claim, REQUEST.peer, Some(invalid)),
                    Err(Forbidden)
                );
                assert_eq!(
                    g.classify("EHLO", "[192.0.2.9]", REQUEST.peer, Some(invalid)),
                    Err(Forbidden)
                );
            }
        }
        for allowed in ["notlocal.test", "local.test.example"] {
            assert_eq!(
                g.classify("EHLO", allowed, REQUEST.peer, None),
                Ok(Identity::Domain)
            );
        }
        assert_eq!(
            g.classify("EHLO", "local.test.", REQUEST.peer, Some(user)),
            Err(InvalidDomain)
        );
    }

    #[test]
    fn literals_require_ehlo_strict_smtp_syntax_and_the_canonical_socket_address() {
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9));
        for (argument, peer, family) in [
            ("[192.0.2.9]", REQUEST.peer, Identity::Ipv4Literal),
            (
                "[192.0.2.9]",
                IpAddr::V6(PEER.to_ipv6_mapped()),
                Identity::Ipv4Literal,
            ),
            (
                "[IPv6:::ffff:c000:209]",
                REQUEST.peer,
                Identity::Ipv4Literal,
            ),
            (
                "[ipv6:::ffff:192.0.2.9]",
                REQUEST.peer,
                Identity::Ipv4Literal,
            ),
            ("[iPv6:2001:0DB8::9]", v6, Identity::Ipv6Literal),
        ] {
            let request = Request {
                argument,
                peer,
                ..REQUEST
            };
            let strict = Live {
                policy: STRICT,
                ..live()
            };
            assert_eq!(run(&mut guard(), strict, request, 0), Ok(family));
            assert_eq!(
                run(
                    &mut guard(),
                    strict,
                    Request {
                        verb: "HELO",
                        ..request
                    },
                    0
                ),
                Err(InvalidLiteral)
            );
        }
        for argument in [
            "[192.0.2.10]",
            "[192.0.2.09]",
            "[192.0.2.256]",
            "[192.0.2.9]:25",
            "[192.0.2.9",
            "[[192.0.2.9]]",
            "[0xc0000209]",
            "[IPv4:192.0.2.9]",
            "[192.521]",
            "[::ffff:c000:209]",
            "[IPv6:192.0.2.9]",
            "[IPv6:::ffff:192.0.2.9%1]",
            "[IPv6:0:0:0:0::ffff:c000:209]",
            "[IPv6:0:0:0:0::ffff:192.0.2.9]",
        ] {
            assert_eq!(
                run(
                    &mut guard(),
                    live(),
                    Request {
                        argument,
                        ..REQUEST
                    },
                    0
                ),
                Err(InvalidLiteral)
            );
        }
        for peer in [
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            assert_eq!(
                run(&mut guard(), live(), Request { peer, ..REQUEST }, 0),
                Err(InvalidPeer)
            );
        }
    }

    #[test]
    fn no_trimming_controls_or_invisible_characters() {
        let g = guard();
        for ch in ('\0'..=' ')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{2028}',
                '\u{202e}', '\u{2066}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            for text in [format!("m{ch}x.test"), format!("[192.0.2.9]{ch}")] {
                assert_eq!(
                    g.classify("EHLO", &text, REQUEST.peer, None),
                    Err(InvalidArgument)
                );
            }
        }
    }

    #[test]
    fn diagnostics_expose_only_classification_and_fixed_reasons() {
        let mut g = guard();
        let ok = run(&mut g, live(), REQUEST, 0);
        let denied = run(
            &mut g,
            live(),
            Request {
                argument: "local.test",
                attempt_digest: [2; 32],
                ..REQUEST
            },
            0,
        );
        let ip = run(
            &mut g,
            live(),
            Request {
                argument: "[192.0.2.9]",
                attempt_digest: [3; 32],
                ..REQUEST
            },
            0,
        );
        assert_eq!(
            format!("{ok:?} {denied:?} {ip:?}"),
            "Ok(Domain) Err(SelfImpersonation) Ok(Ipv4Literal)"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_0041),
            ..ProptestConfig::default()
        })]

        #[test]
        fn inserting_non_graphic_input_never_survives_parsing(
            ch in any::<char>().prop_filter("non-graphic input", |ch| !ch.is_ascii_graphic()),
            offset in 0usize..=7,
        ) {
            let mut name = "mx.test".to_owned();
            name.insert(offset, ch);
            prop_assert_eq!(guard().classify("EHLO", &name, REQUEST.peer, None), Err(InvalidArgument));
        }
    }
}
