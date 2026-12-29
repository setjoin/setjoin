//! Offline receiver policy over local RFC 7208 results. Serialize one guard
//! per receiving tenant and generation. The host owns durable history, fresh
//! authority, the socket peer, complete DNS answers and the local SPF check
//! for this exact SMTP transaction. Never use inbound Authentication-Results.
//! Any error stops admission. A pass cannot grant relay or bypass other filters.
//! Require a direct mail.security administrator in the bound generation.
//! This receiver policy requires an SPF pass even with alignment disabled.
//! Keep diagnostics internal. No address or mail identity is printable here.
#![forbid(unsafe_code)]

use std::{collections::BTreeSet, net::IpAddr};

pub const MAX_BUCKETS_PER_TENANT: usize = 1024;
pub const MAX_FAILURES: u16 = 100;
pub const WINDOW_SECONDS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_DNS_ANSWERS: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Require the same registrable domain for HELO, SPF and RFC 5322 From.
    pub require_alignment: bool,
    /// Failures from one canonical peer before quarantine, per fixed window.
    pub max_failures: u16,
}

impl Policy {
    fn validate(self, floor: Self) -> Result<(), Denial> {
        if (floor.require_alignment && !self.require_alignment)
            || !(1..=floor.max_failures).contains(&self.max_failures)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct Status {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub aborted: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub status: Status,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Identity {
    MailFrom,
    Helo,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Spf {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    TempError,
    PermError,
    Unknown,
}

/// Independent verifier evidence. For <> supply the HELO check using the
/// RFC 7208 postmaster identity. Preserve the original domain before redirects.
#[derive(Clone, Copy)]
pub struct Verification<'a> {
    pub identity: Identity,
    pub domain: &'a str,
    /// Bare mailbox and HELO supplied to SPF macro expansion.
    pub sender: &'a str,
    pub helo: &'a str,
    pub peer: IpAddr,
    pub result: Spf,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub peer: IpAddr,
    pub helo: &'a str,
    pub helo_addresses: &'a [IpAddr],
    /// Original bracketed path, without parameters. Never trim or repair it.
    pub reverse_path: &'a str,
    /// Parsed domain of the single unambiguous From mailbox.
    pub from_domain: &'a str,
    pub spf: Verification<'a>,
}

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
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidPeer,
    InvalidHelo,
    InvalidPath,
    InvalidDomain,
    InvalidEvidence,
    UnknownOrganization,
    Misaligned,
    StrictFail,
    NoPass,
    Unavailable,
    Capacity,
}

// Security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes permissions shared with other classes.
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

/// Construct only from the sealed principals in the host macro.
#[doc(hidden)]
pub struct Access<'a> {
    pub user: (i64, u64),
    pub admin: (i64, u64),
    pub direct: bool,
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub global_any: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding) -> bool {
        self.direct
            && self.user.0 > 0
            && self.user.1 == binding.generation.0
            && self.admin == self.user
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        // Only one unconfined tenant role proves this permission without
        // borrowing reach from an unrelated assignment.
        if !self.require_direct_user(binding)
            || self.admin_scope.is_none()
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_any
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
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

/// Construct in the mail-security host with url 2, sha2 0.10 (digest/mac)
/// and a trusted Public Suffix List lookup including private suffixes.
/// The lookup must return None for unknown suffixes.
#[macro_export]
macro_rules! spam_spf_helo_align_guard {
    ($binding:expr, $policy:expr, $public_suffix:expr $(,)?) => {
        $crate::spam_spf_helo_align_guard::SpfHeloAlignGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::spam_spf_helo_align_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin.global_any(&["mail.security"]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host)) if host == name)
            },
            $public_suffix,
            |bytes| {
                use ::sha2::{digest::CtOutput, Digest, Sha256};
                CtOutput::<Sha256>::new(Sha256::digest(bytes))
            },
            ::sha2::digest::CtOutput::<::sha2::Sha256>::new([0; 32].into()),
        )
    };
}

struct Bucket<D> {
    key: D,
    expires_at: i64,
    failures: u16,
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

pub struct SpfHeloAlignGuard<U, A, D> {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    buckets: Vec<Bucket<D>>,
    access: Project<U, A>,
    is_domain: fn(&str) -> bool,
    public_suffix: fn(&str) -> Option<&str>,
    digest: fn(&[u8]) -> D,
    zero: D,
}

impl<U, A, D: Eq> SpfHeloAlignGuard<U, A, D> {
    /// Trusted construction hook for the host macro. Never inject adapters
    /// from a request. Use full-width CtOutput for all digest comparisons.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        access: Project<U, A>,
        is_domain: fn(&str) -> bool,
        public_suffix: fn(&str) -> Option<&str>,
        digest: fn(&[u8]) -> D,
        zero: D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(Policy {
            require_alignment: false,
            max_failures: MAX_FAILURES,
        })?;
        Ok(Self {
            binding,
            held_floor: policy,
            terminal: None,
            last_now: 0,
            buckets: Vec::new(),
            access,
            is_domain,
            public_suffix,
            digest,
            zero,
        })
    }

    /// Feed matching terminal evidence even without an actor or clock.
    /// Stronger findings supersede weaker ones across successive observations.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let s = live.status;
        self.terminal = [
            (s.legal_hold, Denial::LegalHold),
            (s.immutable, Denial::Immutable),
            (s.locked, Denial::Locked),
            (s.compromised, Denial::Compromised),
            (s.revoked, Denial::Revoked),
            (s.disabled, Denial::Disabled),
            (s.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(active, reason)| (active || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Enforce live policy before returning a pass. Valid tightening applies
    /// even to a failed message. A downgrade requires a fresh generation.
    pub fn check(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        (self.access)(user, admin, self.binding.tenant_id).authorize(self.binding)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.held_floor)?;
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .filter(|&end| now >= self.last_now && now >= 0 && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let peer = request.peer.to_canonical();
        if !public_address(peer) {
            return Err(Denial::InvalidPeer);
        }
        let key = match peer {
            IpAddr::V4(ip) => (self.digest)(&ip.octets()),
            IpAddr::V6(ip) => (self.digest)(&ip.octets()),
        };
        if key == self.zero {
            return Err(Denial::InvalidEvidence);
        }

        self.held_floor = live.policy;
        self.last_now = now;
        self.buckets.retain(|b| b.expires_at > now);
        let bucket = self.buckets.iter_mut().find(|b| b.key == key);
        if bucket
            .as_ref()
            .is_some_and(|b| b.failures >= live.policy.max_failures)
        {
            return Err(Denial::Quarantined);
        }
        let denial = match evaluate(request, live.policy, self.is_domain, self.public_suffix) {
            Ok(()) => return Ok(()),
            // Local outages are not peer failures.
            Err(e @ (Denial::Unavailable | Denial::Capacity)) => return Err(e),
            Err(e) => e,
        };
        if let Some(b) = bucket {
            b.failures = b.failures.checked_add(1).ok_or(Denial::Capacity)?;
        } else {
            if self.buckets.len() >= MAX_BUCKETS_PER_TENANT {
                return Err(Denial::Capacity);
            }
            self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.buckets.push(Bucket {
                key,
                expires_at,
                failures: 1,
            });
        }
        Err(denial)
    }
}

fn evaluate(
    request: Request<'_>,
    policy: Policy,
    is_domain: fn(&str) -> bool,
    public_suffix: fn(&str) -> Option<&str>,
) -> Result<(), Denial> {
    if !(1..=MAX_DNS_ANSWERS).contains(&request.helo_addresses.len())
        || !request
            .helo_addresses
            .iter()
            .all(|ip| public_address(ip.to_canonical()))
    {
        return Err(Denial::InvalidHelo);
    }
    let helo = domain(request.helo, is_domain)?;
    let from = domain(request.from_domain, is_domain)?;
    let sender = reverse_sender(request.reverse_path, is_domain)?;
    let (scope, local, expected) = match &sender {
        Some((local, name)) => (Identity::MailFrom, *local, name),
        None => (Identity::Helo, "postmaster", &helo),
    };
    let spf = request.spf;
    if spf.peer.to_canonical() != request.peer.to_canonical()
        || spf.identity != scope
        || spf.helo.len() > 253
        || !spf.helo.eq_ignore_ascii_case(&helo)
        // The synthesized postmaster identity can exceed the SMTP path cap.
        || spf.sender.len() > "postmaster@".len() + 253
        || !spf.sender.split_once('@').is_some_and(|(user, name)| {
            user == local && name.eq_ignore_ascii_case(expected)
        })
        || spf.domain.len() > 253
        || !spf.domain.eq_ignore_ascii_case(expected)
    {
        return Err(Denial::InvalidEvidence);
    }
    match spf.result {
        Spf::Pass => {}
        Spf::Fail => return Err(Denial::StrictFail),
        Spf::TempError | Spf::Unknown => return Err(Denial::Unavailable),
        Spf::SoftFail | Spf::Neutral | Spf::None | Spf::PermError => return Err(Denial::NoPass),
    }
    if policy.require_alignment {
        // Comparing bounce SPF with HELO alone would always succeed.
        let org = organization(&helo, public_suffix)?;
        if organization(&from, public_suffix)? != org
            || (scope == Identity::MailFrom && organization(expected, public_suffix)? != org)
        {
            return Err(Denial::Misaligned);
        }
    }
    Ok(())
}

// Only <> selects HELO. Accept strict ASCII dot-atoms and DNS A-labels.
// Whitelisting bytes before normalization rejects C0/C1, whitespace, bidi,
// Hangul fillers, variation selectors and all other invisible characters.
fn reverse_sender(
    raw: &str,
    is_domain: fn(&str) -> bool,
) -> Result<Option<(&str, String)>, Denial> {
    if raw == "<>" {
        return Ok(None);
    }
    if raw.len() > 256 {
        return Err(Denial::InvalidPath);
    }
    let (local, name) = raw
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .and_then(|s| s.split_once('@'))
        .ok_or(Denial::InvalidPath)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Denial::InvalidPath);
    }
    Ok(Some((local, domain(name, is_domain)?)))
}

fn domain(raw: &str, is_domain: fn(&str) -> bool) -> Result<String, Denial> {
    if raw.len() > 253
        || !raw.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.eq_ignore_ascii_case("localhost")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidDomain);
    }
    let mut name = String::new();
    name.try_reserve(raw.len()).map_err(|_| Denial::Capacity)?;
    name.push_str(raw);
    name.make_ascii_lowercase();
    let (_, tld) = name.rsplit_once('.').ok_or(Denial::InvalidDomain)?;
    if tld.len() < 2
        || !(tld.starts_with("xn--") || tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || matches!(
            tld,
            "local"
                | "internal"
                | "localdomain"
                | "localnet"
                | "intra"
                | "intranet"
                | "lan"
                | "corp"
                | "home"
                | "private"
                | "svc"
                | "cluster"
                | "arpa"
                | "onion"
                | "invalid"
                | "alt"
                | "test"
                | "example"
        )
        || !is_domain(&name)
    {
        return Err(Denial::InvalidDomain);
    }
    Ok(name)
}

// Exactly one label above a known suffix. No last-two-label fallback.
fn organization(name: &str, lookup: fn(&str) -> Option<&str>) -> Result<&str, Denial> {
    let suffix = lookup(name).ok_or(Denial::UnknownOrganization)?;
    let prefix = name
        .strip_suffix(suffix)
        .and_then(|s| s.strip_suffix('.'))
        .ok_or(Denial::UnknownOrganization)?;
    match prefix.rsplit_once('.') {
        Some((parent, _)) => name
            .strip_prefix(parent)
            .and_then(|s| s.strip_prefix('.'))
            .ok_or(Denial::UnknownOrganization),
        None => Ok(name),
    }
}

// Canonical addresses only. Match the special-use and transition exclusions
// in url_shortener_risk_guard, including mapped addresses in DNS answers.
fn public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && !matches!(
                    ip.octets(),
                    [0 | 240..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 8,
        generation: Generation(2),
    };
    const POLICY: Policy = Policy {
        require_alignment: true,
        max_failures: 2,
    };
    const IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const PEER: IpAddr = IpAddr::V4(IP);
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const MAIL: Request<'static> = Request {
        binding: BINDING,
        peer: PEER,
        helo: "MX.Example.co.uk",
        helo_addresses: &[PEER],
        reverse_path: "<x.y+tag@Out.EXAMPLE.co.uk>",
        from_domain: "example.co.uk",
        spf: Verification {
            identity: Identity::MailFrom,
            domain: "out.example.co.uk",
            sender: "x.y+tag@out.example.co.uk",
            helo: "mx.example.co.uk",
            peer: PEER,
            result: Spf::Pass,
        },
    };
    const BOUNCE: Request<'static> = Request {
        reverse_path: "<>",
        spf: Verification {
            identity: Identity::Helo,
            domain: "mx.example.co.uk",
            sender: "postmaster@mx.example.co.uk",
            ..MAIL.spf
        },
        ..MAIL
    };
    const FAIL: Request<'static> = Request {
        spf: Verification {
            result: Spf::Fail,
            ..MAIL.spf
        },
        ..MAIL
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            policy: POLICY,
            status: Status::default(),
        }
    }

    struct Admin {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mail.security".into(), "users.read".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Admin, tenant: i64) -> Access<'a> {
        Access {
            user: (1, 2),
            admin: (1, 2),
            direct: *direct,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    fn suffix(name: &str) -> Option<&str> {
        ["co.uk", "github.io", "com"]
            .into_iter()
            .find(|s| name.ends_with(s))
    }

    // The host owns IDNA and hashing. Fixtures exercise exact byte equality.
    type Guard = SpfHeloAlignGuard<bool, Admin, [u8; 32]>;
    fn build(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            project,
            |s| !s.contains("xn--bad"),
            suffix,
            |bytes| {
                let mut key = [0; 32];
                for (dest, src) in key.iter_mut().zip(bytes) {
                    *dest = *src;
                }
                key
            },
            [0; 32],
        )
    }

    fn guard() -> Guard {
        build(BINDING, POLICY).unwrap()
    }

    fn check(request: Request<'_>) -> Result<(), Denial> {
        guard().check(&true, &admin(), live(), request, 0)
    }

    #[test]
    fn foreign_bindings_neither_set_nor_disclose_latches() {
        let mut guard = guard();
        let mut revoked = live();
        revoked.status.revoked = true;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(build(binding, POLICY), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let foreign = Request { binding, ..MAIL };
            let foreign_live = Live { binding, ..revoked };
            assert_eq!(
                guard.check(&false, &admin(), revoked, foreign, -1),
                Err(BindingMismatch)
            );
            assert_eq!(guard.observe(foreign_live), Err(BindingMismatch));
            assert_eq!(guard.check(&true, &admin(), live(), MAIL, 0), Ok(()));
            let mut latched = build(BINDING, POLICY).unwrap();
            assert_eq!(latched.observe(revoked), Err(Revoked));
            assert_eq!(latched.observe(foreign_live), Err(BindingMismatch));
            assert_eq!(
                latched.check(&true, &admin(), live(), foreign, 0),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_monotone() {
        let mut guard = guard();
        let mut event = live();
        event.policy.max_failures = 0;
        event.status.aborted = true;
        assert_eq!(
            guard.check(&false, &admin(), event, MAIL, i64::MAX),
            Err(Aborted)
        );
        event.status.disabled = true;
        assert_eq!(guard.observe(event), Err(Disabled));
        event.status.revoked = true;
        assert_eq!(guard.observe(event), Err(Revoked));
        event.status.compromised = true;
        assert_eq!(guard.observe(event), Err(Compromised));
        event.status.locked = true;
        assert_eq!(guard.observe(event), Err(Locked));
        event.status.immutable = true;
        assert_eq!(guard.observe(event), Err(Immutable));
        event.status.legal_hold = true;
        assert_eq!(guard.observe(event), Err(LegalHold));
        assert_eq!(guard.observe(live()), Err(LegalHold));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut guard = guard();
        let mut bad = live();
        bad.policy.max_failures = 0;
        let invalid = Request {
            helo_addresses: &[],
            ..MAIL
        };
        for quarantined in [false, true] {
            bad.status.quarantined = quarantined;
            assert_eq!(guard.observe(bad), Ok(()));
            assert_eq!(
                guard.check(&false, &admin(), bad, invalid, -1),
                Err(Forbidden)
            );
        }
        assert_eq!(
            guard.check(&true, &admin(), bad, invalid, -1),
            Err(Quarantined)
        );
        assert_eq!(guard.check(&true, &admin(), live(), MAIL, 0), Ok(()));
    }

    #[test]
    fn only_exact_security_subset_and_direct_tenant_assignment() {
        let admin = admin();
        let valid = || project(&true, &admin, BINDING.tenant_id);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        for access in [
            Access {
                user: (1, 0),
                admin: (1, 0),
                ..valid()
            },
            Access {
                user: (1, 3),
                admin: (1, 3),
                ..valid()
            },
            Access {
                admin: (2, 2),
                ..valid()
            },
            Access {
                admin: (1, 1),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(9),
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                global_any: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
        ] {
            assert_eq!(access.authorize(BINDING), Err(Forbidden));
        }
        let missing = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            Access {
                permissions: &missing,
                ..valid()
            }
            .authorize(BINDING),
            Err(Forbidden)
        );
        for p in [
            "users.impersonate",
            "audit.read",
            "system.config",
            "mail.security.extra",
        ] {
            let mut permissions = admin.permissions.clone();
            permissions.insert(p.into());
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..valid()
                }
                .authorize(BINDING),
                Err(Forbidden)
            );
        }
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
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
        let all = security.into_iter().map(String::from).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..valid()
            }
            .authorize(BINDING),
            Ok(())
        );
    }

    #[test]
    fn policy_tightens_even_on_denial_but_bad_clock_or_policy_cannot_pin() {
        let mut loose = live();
        loose.policy.require_alignment = false;
        let mut guard = build(BINDING, loose.policy).unwrap();
        let unrelated = Request {
            from_domain: "elsewhere.co.uk",
            ..BOUNCE
        };
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS] {
            assert_eq!(
                guard.check(&true, &admin(), live(), unrelated, now),
                Err(InvalidClock)
            );
        }
        for max_failures in [0, 3, u16::MAX] {
            let mut invalid = live();
            invalid.policy.max_failures = max_failures;
            assert_eq!(
                guard.check(&true, &admin(), invalid, MAIL, 100),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.check(&true, &admin(), live(), MAIL, i64::MAX),
            Err(InvalidClock)
        );
        assert_eq!(guard.check(&true, &admin(), loose, unrelated, 0), Ok(()));
        assert_eq!(
            guard.check(&true, &admin(), live(), unrelated, 2),
            Err(Misaligned)
        );
        assert_eq!(
            guard.check(&true, &admin(), loose, unrelated, 3),
            Err(InvalidPolicy)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), MAIL, 1),
            Err(InvalidClock)
        );
        assert_eq!(guard.check(&true, &admin(), live(), BOUNCE, 2), Ok(()));
    }

    #[test]
    fn spf_macro_inputs_cannot_be_substituted() {
        for (mail, sender) in [
            (MAIL, "X.y+tag@out.example.co.uk"),
            (MAIL, "x.y+tag@other.example.co.uk"),
            (BOUNCE, "other@mx.example.co.uk"),
            (BOUNCE, "<>"),
        ] {
            let spf = Verification { sender, ..mail.spf };
            assert_eq!(check(Request { spf, ..mail }), Err(InvalidEvidence));
        }
        assert_eq!(
            check(Request {
                helo: "other.example.co.uk",
                ..MAIL
            }),
            Err(InvalidEvidence)
        );
    }

    #[test]
    fn requires_exact_spf_identity_before_organization_alignment() {
        assert_eq!(check(MAIL), Ok(()));
        assert_eq!(check(BOUNCE), Ok(()));
        for mail in [MAIL, BOUNCE] {
            for spf in [
                Verification {
                    peer: OTHER,
                    ..mail.spf
                },
                Verification {
                    domain: "example.co.uk",
                    ..mail.spf
                },
                Verification {
                    identity: if mail.reverse_path == "<>" {
                        Identity::MailFrom
                    } else {
                        Identity::Helo
                    },
                    ..mail.spf
                },
            ] {
                assert_eq!(check(Request { spf, ..mail }), Err(InvalidEvidence));
            }
            for from_domain in ["notexample.co.uk", "example.co.uk.bad.com"] {
                assert_eq!(
                    check(Request {
                        from_domain,
                        ..mail
                    }),
                    Err(Misaligned)
                );
            }
            for from_domain in ["co.uk", "example.unknown", "fakeco.uk"] {
                assert_eq!(
                    check(Request {
                        from_domain,
                        ..mail
                    }),
                    Err(UnknownOrganization)
                );
            }
        }
        assert_eq!(
            check(Request {
                helo: "mx.other.co.uk",
                spf: Verification {
                    helo: "mx.other.co.uk",
                    ..MAIL.spf
                },
                ..MAIL
            }),
            Err(Misaligned)
        );
        assert_eq!(
            check(Request {
                helo: "a.github.io",
                from_domain: "b.github.io",
                spf: Verification {
                    domain: "a.github.io",
                    sender: "postmaster@a.github.io",
                    helo: "a.github.io",
                    ..BOUNCE.spf
                },
                ..BOUNCE
            }),
            Err(Misaligned)
        );
    }

    #[test]
    fn no_spf_fallback_or_credit_for_nonpass() {
        for mail in [MAIL, BOUNCE] {
            for (result, denial) in [
                (Spf::Fail, StrictFail),
                (Spf::SoftFail, NoPass),
                (Spf::Neutral, NoPass),
                (Spf::None, NoPass),
                (Spf::PermError, NoPass),
                (Spf::TempError, Unavailable),
                (Spf::Unknown, Unavailable),
            ] {
                let spf = Verification { result, ..mail.spf };
                assert_eq!(check(Request { spf, ..mail }), Err(denial));
            }
        }
    }

    #[test]
    fn relaxed_alignment_still_requires_pass_and_tighter_limits_apply_to_existing_keys() {
        let mut current = live();
        current.policy.require_alignment = false;
        let mut guard = build(BINDING, current.policy).unwrap();
        let admin = admin();
        let outage = Request {
            spf: Verification {
                result: Spf::TempError,
                ..MAIL.spf
            },
            ..MAIL
        };
        assert_eq!(
            guard.check(&true, &admin, current, outage, 0),
            Err(Unavailable)
        );
        assert!(guard.buckets.is_empty());
        assert_eq!(
            guard.check(&true, &admin, current, FAIL, 0),
            Err(StrictFail)
        );
        let mut tightened = current;
        tightened.policy.max_failures = 1;
        assert_eq!(
            guard.check(&true, &admin, tightened, MAIL, 1),
            Err(Quarantined)
        );
        assert_eq!(
            guard.check(&true, &admin, current, MAIL, 2),
            Err(InvalidPolicy)
        );
        assert_eq!(
            guard.check(&true, &admin, tightened, MAIL, WINDOW_SECONDS),
            Ok(())
        );
    }

    #[test]
    fn matching_spf_pass_cannot_admit_alt_helo_when_alignment_is_off() {
        let mut current = live();
        current.policy.require_alignment = false;
        let mut guard = build(BINDING, current.policy).unwrap();
        let helo = "mx.AlT";
        let request = Request {
            helo,
            spf: Verification { helo, ..MAIL.spf },
            ..MAIL
        };
        assert_eq!(
            guard.check(&true, &admin(), current, request, 0),
            Err(InvalidDomain)
        );
        assert_eq!(guard.check(&true, &admin(), current, MAIL, 0), Ok(()));
    }

    #[test]
    fn rejects_malformed_hosts_paths_and_unsafe_dns_tail() {
        for helo in [
            "",
            "localhost",
            "a.LOCALHOST",
            "localhost.example.com",
            "mx.local",
            "mx.home.arpa",
            "a.internal",
            "a.private",
            "single",
            "a..com",
            "-x.com",
            "x-.com",
            "mx.com.",
            "mx.com:25",
            "a_b.com",
            "a%20b.com",
            "xn--bad.com",
            "[IPv6:::1]",
            "::1",
            "[1.1.1.1]",
            "1.1.1.1",
            "127.1",
            "0x7f.0x1",
            "0177.0.0.1",
            "2130706433",
            &format!("{}.com", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert_eq!(check(Request { helo, ..MAIL }), Err(InvalidDomain));
        }
        for reverse_path in [
            "",
            " <>",
            "< >",
            "a@b.com",
            "<@a.com>",
            "<a..b@a.com>",
            "<a@b@c.com>",
            "<x@[::1]>",
            "<>\r\n",
            &format!("<{}@a.com>", "x".repeat(65)),
            &"x".repeat(257),
        ] {
            assert!(check(Request {
                reverse_path,
                ..MAIL
            })
            .is_err());
        }
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
            "::1".parse().unwrap(),
            "fc00::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ] {
            assert_eq!(
                check(Request {
                    helo_addresses: &[PEER, ip],
                    ..MAIL
                }),
                Err(InvalidHelo)
            );
            assert_eq!(check(Request { peer: ip, ..MAIL }), Err(InvalidPeer));
        }
        for helo_addresses in [&[][..], &[PEER; MAX_DNS_ANSWERS + 1][..]] {
            assert_eq!(
                check(Request {
                    helo_addresses,
                    ..MAIL
                }),
                Err(InvalidHelo)
            );
        }
    }

    #[test]
    fn controls_whitespace_and_invisibles_never_normalize_away() {
        for c in ('\0'..='\u{20}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{2028}',
                '\u{202e}', '\u{2066}', '\u{3000}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let name = format!("mx{c}.example.co.uk");
            let path = format!("<x{c}@out.example.co.uk>");
            assert_eq!(
                check(Request {
                    helo: &name,
                    ..MAIL
                }),
                Err(InvalidDomain)
            );
            assert_eq!(
                check(Request {
                    from_domain: &name,
                    ..MAIL
                }),
                Err(InvalidDomain)
            );
            assert_eq!(
                check(Request {
                    reverse_path: &path,
                    ..MAIL
                }),
                Err(InvalidPath)
            );
            let spf = Verification {
                domain: &name,
                ..MAIL.spf
            };
            assert_eq!(check(Request { spf, ..MAIL }), Err(InvalidEvidence));
        }
    }

    #[test]
    fn canonical_peer_quarantine_expires_without_refresh_or_cross_key_leakage() {
        let mut guard = guard();
        let mapped = Request {
            peer: IpAddr::V6(IP.to_ipv6_mapped()),
            ..FAIL
        };
        let other = Request {
            peer: OTHER,
            spf: Verification {
                peer: OTHER,
                ..MAIL.spf
            },
            ..MAIL
        };
        assert_eq!(
            guard.check(&true, &admin(), live(), FAIL, 0),
            Err(StrictFail)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), mapped, 1),
            Err(StrictFail)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), MAIL, 2),
            Err(Quarantined)
        );
        assert_eq!(guard.check(&true, &admin(), live(), other, 2), Ok(()));
        assert_eq!(
            guard.check(&false, &admin(), live(), MAIL, 2),
            Err(Forbidden)
        );
        let foreign = Request {
            binding: Binding {
                tenant_id: 10,
                ..BINDING
            },
            ..MAIL
        };
        assert_eq!(
            guard.check(&true, &admin(), live(), foreign, 2),
            Err(BindingMismatch)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), MAIL, WINDOW_SECONDS - 1),
            Err(Quarantined)
        );
        assert_eq!(
            guard.check(&true, &admin(), live(), MAIL, WINDOW_SECONDS),
            Ok(())
        );
        assert!(guard.buckets.is_empty());
    }

    #[test]
    fn full_inventory_preserves_live_keys_and_reclaims_expired_ones() {
        let mut guard = guard();
        for n in 0..MAX_BUCKETS_PER_TENANT {
            let peer = IpAddr::V4(Ipv4Addr::from(0x0100_0000 + u32::try_from(n).unwrap()));
            let request = Request {
                peer,
                spf: Verification { peer, ..FAIL.spf },
                ..FAIL
            };
            assert_eq!(
                guard.check(&true, &admin(), live(), request, 0),
                Err(StrictFail)
            );
        }
        assert_eq!(guard.check(&true, &admin(), live(), FAIL, 1), Err(Capacity));
        assert_eq!(guard.buckets.len(), MAX_BUCKETS_PER_TENANT);
        assert_eq!(
            guard.check(&true, &admin(), live(), FAIL, WINDOW_SECONDS),
            Err(StrictFail)
        );
        assert_eq!(guard.buckets.len(), 1);
        guard.digest = |_| [0; 32];
        assert_eq!(
            guard.check(&true, &admin(), live(), MAIL, WINDOW_SECONDS),
            Err(InvalidEvidence)
        );
    }
}
