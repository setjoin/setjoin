//! RFC 8620 §7.2 personal PushSubscription/set preflight. Share one guard
//! per owner/account generation across transports. Serialize use with the
//! writer and revocation. Restore pins, policy floors, terminal evidence and
//! recent operations from authority before resuming after state loss.
//!
//! Creation permits only the verification challenge. For every send, use
//! fresh complete DNS evidence, dial only the checked peer with the original
//! TLS authority, and disable redirects, proxies and further resolution.
//! Never log the inputs. The reducer owns durable authorization and writes.
#![forbid(unsafe_code)]

pub use crate::jmap_query_changes_cap_guard::{Binding, Status};
pub use crate::push_sub_url_pin_guard::{
    Target, MAX_DNS_ANSWERS, MAX_SUBSCRIPTIONS_PER_ACCOUNT, MAX_URL_BYTES,
};
use setjoin_authz::{
    principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal},
    ssrf, AuthContext,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};
use url::{Host, Url};

pub const MAX_HOSTS: usize = 64;
pub const MAX_PORTS: usize = 16;
pub const MAX_SETS: usize = 1024;
pub const WINDOW_SECS: i64 = 300;
const MAX_TIME: i64 = 253_402_300_799;
const TYPES: &[&str] = &[
    "Email",
    "Mailbox",
    "Thread",
    "Identity",
    "EmailSubmission",
    "Reminder",
    "Calendar",
    "CalendarEvent",
    "Contact",
    "AddressBook",
    "Task",
    "TaskList",
];

/// Internal categories only. Map to opaque errors at the wire boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidTarget,
    InvalidTypes,
    InvalidPin,
    AccountLimit,
    RateLimit,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_subs: usize,
    pub max_url_bytes: usize,
    /// Successful set operations per rolling WINDOW_SECS, including removals.
    pub max_sets: usize,
    /// Require verification before changing pending filters or expiration.
    /// State changes always require verification.
    pub require_verified: bool,
    pub allowed_types: &'a [&'a str],
    /// Exact DNS names or public literals (bracketed for IPv6).
    pub allowed_hosts: &'a [&'a str],
    /// Include 443 explicitly to allow the default HTTPS port.
    pub allowed_ports: &'a [u16],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy<'a>>,
}

/// Supply a server-issued, non-reused positive ID and the complete target
/// resolved for this operation. Expand default types before admission.
#[derive(Clone, Copy)]
pub struct Endpoint<'a> {
    pub subscription_id: i64,
    pub target: Target<'a>,
}

#[derive(Clone, Copy)]
pub enum Change<'a> {
    Create {
        endpoint: Endpoint<'a>,
        /// SHA-256 of a fresh random server challenge, never a client claim.
        verification_sha256: [u8; 32],
        types: &'a [&'a str],
        expires_at: i64,
    },
    Update {
        endpoint: Endpoint<'a>,
        /// Decoded challenge response. Verification and update are atomic.
        code: Option<&'a [u8; 32]>,
        types: &'a [&'a str],
        expires_at: i64,
    },
    Destroy {
        subscription_id: i64,
    },
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-derived operation key, stable across retries.
    pub operation_sha256: [u8; 32],
    pub change: Change<'a>,
}

// Both the admin-identity catalog and authz lookup are crate-private.
// Keep exact class memberships, including shared reads, under a parity test.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Admin<'_> {
    fn check(
        &self,
        tenant: i64,
        user: (ActorId, Generation),
        signed: &[String],
    ) -> Result<(), Denial> {
        let classes = self.classes.ok_or(Denial::Forbidden)?;
        if user.1 == Generation(0)
            || self.actor != user
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || classes.len() != 1
            || self.permissions.is_empty()
            || self.permissions.contains("users.impersonate")
            || self.permissions.len() > PERM_CLASSES.len()
            || signed.len() > self.permissions.len()
            || signed
                .iter()
                .any(|p| p.len() > 64 || !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        // Unknown permissions (including users.impersonate) have no class.
        for permission in self.permissions {
            if permission.len() > 64
                || !PERM_CLASSES.iter().any(|(name, allowed)| {
                    permission == name && allowed.iter().any(|class| classes.contains(*class))
                })
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

/// Project fresh evidence from one verified session. Administrative grants
/// never substitute for ownership. A signed admin needs live scoped RBAC.
pub struct Proof<'a> {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
    signed_admin: bool,
    signed_permissions: &'a [String],
    admin: Option<Admin<'a>>,
}

impl<'a> Proof<'a> {
    pub fn new(
        session: &'a AuthContext,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: session.user_id() == user.user().get()
                && session.mailbox_id() == mailbox.mailbox().get()
                && session
                    .signed_domain_scope()
                    .is_none_or(|tenant| Some(tenant) == user.domain_id())
                && !session.is_guest()
                && !session.mailbox_blocked()
                && session.actor_id().is_none()
                && mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
            signed_admin: session.signed_admin(),
            signed_permissions: session.signed_permissions(),
            admin: admin.map(|admin| Admin {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        match (self.signed_admin, &self.admin) {
            (false, None) if self.signed_permissions.is_empty() => Ok(()),
            (true, Some(admin)) => {
                admin.check(binding.tenant_id, self.user, self.signed_permissions)
            }
            _ => Err(Denial::Forbidden),
        }
    }
}

type Pin = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let pin = Pin::new(bytes.into());
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidPin);
    }
    Ok(pin)
}

fn type_mask(names: &[&str]) -> Result<u16, Denial> {
    if !(1..=TYPES.len()).contains(&names.len()) {
        return Err(Denial::InvalidTypes);
    }
    let mut mask = 0;
    for name in names {
        let bit = TYPES
            .iter()
            .position(|known| known == name)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| 1u16.checked_shl(index))
            .ok_or(Denial::InvalidTypes)?;
        if mask & bit != 0 {
            return Err(Denial::InvalidTypes);
        }
        mask |= bit;
    }
    Ok(mask)
}

struct Floor {
    max_subs: usize,
    max_url_bytes: usize,
    max_sets: usize,
    require_verified: bool,
    types: u16,
    hosts: Vec<Pin>,
    ports: Vec<u16>,
}

impl Floor {
    fn new(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if policy.tenant_id != tenant
            || !(1..=MAX_SUBSCRIPTIONS_PER_ACCOUNT).contains(&policy.max_subs)
            || !(1..=MAX_URL_BYTES).contains(&policy.max_url_bytes)
            || !(1..=MAX_SETS).contains(&policy.max_sets)
            || !(1..=MAX_HOSTS).contains(&policy.allowed_hosts.len())
            || !(1..=MAX_PORTS).contains(&policy.allowed_ports.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let types = type_mask(policy.allowed_types).map_err(|_| Denial::InvalidPolicy)?;
        let mut hosts = Vec::new();
        hosts
            .try_reserve(policy.allowed_hosts.len())
            .map_err(|_| Denial::Capacity)?;
        for host in policy.allowed_hosts {
            let (pin, _) = host_pin(host).map_err(|_| Denial::InvalidPolicy)?;
            if hosts.contains(&pin) {
                return Err(Denial::InvalidPolicy);
            }
            hosts.push(pin);
        }
        let mut ports = Vec::new();
        ports
            .try_reserve(policy.allowed_ports.len())
            .map_err(|_| Denial::Capacity)?;
        for &port in policy.allowed_ports {
            if port == 0 || ports.contains(&port) {
                return Err(Denial::InvalidPolicy);
            }
            ports.push(port);
        }
        Ok(Self {
            max_subs: policy.max_subs,
            max_url_bytes: policy.max_url_bytes,
            max_sets: policy.max_sets,
            require_verified: policy.require_verified,
            types,
            hosts,
            ports,
        })
    }

    fn tighten(&self, tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(tenant, policy)?;
        next.types &= self.types;
        next.hosts.retain(|host| self.hosts.contains(host));
        next.ports.retain(|port| self.ports.contains(port));
        if next.types == 0 || next.hosts.is_empty() || next.ports.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.max_subs = self.max_subs.min(next.max_subs);
        next.max_url_bytes = self.max_url_bytes.min(next.max_url_bytes);
        next.max_sets = self.max_sets.min(next.max_sets);
        next.require_verified |= self.require_verified;
        Ok(next)
    }

    fn filter(&self, names: &[&str]) -> Result<u16, Denial> {
        let mask = type_mask(names)?;
        if mask & !self.types != 0 {
            return Err(Denial::InvalidTypes);
        }
        Ok(mask)
    }
}

fn public(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ip != canonical || ssrf::blocked(canonical) {
        return false;
    }
    match canonical {
        // Azure platform services outside link-local metadata space.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Native global unicast excluding protocol assignments, 6to4,
            // retired 6bone, AS112 and additional documentation space.
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn dns_name(name: &str) -> bool {
    name.contains('.')
        && ![
            ".localhost",
            ".local",
            ".internal",
            ".home.arpa",
            ".localdomain",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        && name != "home.arpa"
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn host_pin(raw: &str) -> Result<(Pin, Option<IpAddr>), Denial> {
    if !(1..=253).contains(&raw.len()) || !raw.is_ascii() || raw.contains('%') {
        return Err(Denial::InvalidTarget);
    }
    let bare = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let literal = bare.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    if literal.is_some_and(|ip| !public(ip)) {
        return Err(Denial::InvalidTarget);
    }
    // Require agreement with WHATWG, including its legacy IPv4 grammar.
    let host = Host::parse(raw).map_err(|_| Denial::InvalidTarget)?;
    match &host {
        Host::Domain(name)
            if literal.is_none() && name.eq_ignore_ascii_case(raw) && dns_name(name) => {}
        Host::Ipv4(ip) if literal == Some(IpAddr::V4(*ip)) => {}
        Host::Ipv6(ip) if literal == Some(IpAddr::V6(*ip)) => {}
        _ => return Err(Denial::InvalidTarget),
    }
    Ok((
        nonzero(Sha256::digest(host.to_string().as_bytes()).into())?,
        literal,
    ))
}

// Check the original authority before URL normalization can erase userinfo,
// ignore control characters or rewrite ambiguous port spellings.
fn raw_host(raw: &str) -> Result<&str, Denial> {
    if !raw
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#'))
        || raw.split('%').skip(1).any(|tail| {
            !tail
                .get(..2)
                .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .is_some_and(|b| (0x20..=0x7e).contains(&b) && b != b'\\')
        })
    {
        return Err(Denial::InvalidTarget);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidTarget)?;
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidTarget)?;
    if !scheme.eq_ignore_ascii_case("https") || authority.contains(['@', '%']) {
        return Err(Denial::InvalidTarget);
    }
    if !authority.ends_with(']') {
        if let Some((host, port)) = authority.rsplit_once(':') {
            if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Denial::InvalidTarget);
            }
            return Ok(host);
        }
    }
    Ok(authority)
}

#[derive(Eq, PartialEq)]
struct Callback {
    url: Pin,
    peer: SocketAddr,
}

impl Endpoint<'_> {
    fn pin(self, floor: &Floor) -> Result<Callback, Denial> {
        let target = self.target;
        let ip = target.peer.ip().to_canonical();
        if self.subscription_id <= 0
            || target.url.len() > floor.max_url_bytes
            || target.host.len() > 253
            || !(1..=MAX_DNS_ANSWERS).contains(&target.answers.len())
            || !target.answers.contains(&ip)
            || !target.answers.iter().copied().all(public)
        {
            return Err(Denial::InvalidTarget);
        }
        let (host, literal) = host_pin(raw_host(target.url)?)?;
        let url = Url::parse(target.url).map_err(|_| Denial::InvalidTarget)?;
        let port = url.port_or_known_default().ok_or(Denial::InvalidTarget)?;
        if url.scheme() != "https"
            || url.host_str() != Some(target.host)
            || url.as_str().len() > floor.max_url_bytes
            || !floor.hosts.contains(&host)
            || !floor.ports.contains(&port)
            || target.peer != SocketAddr::new(ip, port)
            || literal.is_some_and(|addr| addr != ip || target.answers.len() != 1)
        {
            return Err(Denial::InvalidTarget);
        }
        Ok(Callback {
            url: nonzero(Sha256::digest(target.url.as_bytes()).into())?,
            peer: target.peer,
        })
    }
}

struct Subscription {
    id: i64,
    callback: Callback,
    challenge: Pin,
    verified: bool,
    types: u16,
    expires_at: i64,
}

struct Replay {
    key: Pin,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Floor,
    last_now: i64,
    subscriptions: Vec<Subscription>,
    replays: Vec<Replay>,
}

impl Guard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::new(binding.tenant_id, policy)?,
            last_now: 0,
            subscriptions: Vec::new(),
            replays: Vec::new(),
        })
    }

    /// Trusted clockless evidence, even when live principals are unavailable.
    /// An active observation grants no authority. Quarantine is reversible.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (status.legal_hold, Denial::LegalHold),
            (status.immutable, Denial::Immutable),
            (status.locked, Denial::Locked),
            (status.compromised, Denial::Compromised),
            (status.revoked, Denial::Revoked),
            (status.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    fn refresh(
        &mut self,
        proof: &Proof<'_>,
        live: Live<'_>,
        requested: Binding,
        now: i64,
    ) -> Result<(), Denial> {
        if requested != self.binding || live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live.binding, live.status)?;
        proof.authorize(self.binding)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let next = self.held_floor.tighten(
            self.binding.tenant_id,
            live.policy.ok_or(Denial::InvalidPolicy)?,
        )?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Valid restrictions and expirations survive even a failed proposal.
        self.held_floor = next;
        self.last_now = now;
        self.replays.retain(|entry| entry.expires_at > now);
        self.subscriptions.retain(|sub| sub.expires_at > now);
        Ok(())
    }

    /// One operation at a time, with exclusive expiry in Unix seconds.
    pub fn admit(
        &mut self,
        proof: &Proof<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.refresh(proof, live, request.binding, now)?;
        let key = nonzero(request.operation_sha256)?;
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= self.held_floor.max_sets {
            return Err(Denial::RateLimit);
        }
        let expires_at = now.checked_add(WINDOW_SECS).ok_or(Denial::InvalidTime)?;
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.apply(request.change)?;
        self.replays.push(Replay { key, expires_at });
        Ok(())
    }

    fn apply(&mut self, change: Change<'_>) -> Result<(), Denial> {
        match change {
            Change::Create {
                endpoint,
                verification_sha256,
                types,
                expires_at,
            } => {
                if self.subscriptions.len() >= self.held_floor.max_subs {
                    return Err(Denial::AccountLimit);
                }
                let types = self.settings(types, expires_at)?;
                let callback = endpoint.pin(&self.held_floor)?;
                let challenge = nonzero(verification_sha256)?;
                if challenge == Pin::new(Sha256::digest([0; 32]))
                    || self.subscriptions.iter().any(|sub| {
                        sub.id == endpoint.subscription_id
                            || sub.callback.url == callback.url
                            || sub.challenge == challenge
                    })
                {
                    return Err(Denial::InvalidPin);
                }
                self.subscriptions
                    .try_reserve(1)
                    .map_err(|_| Denial::Capacity)?;
                self.subscriptions.push(Subscription {
                    id: endpoint.subscription_id,
                    callback,
                    challenge,
                    verified: false,
                    types,
                    expires_at,
                });
            }
            Change::Update {
                endpoint,
                code,
                types,
                expires_at,
            } => {
                let types = self.settings(types, expires_at)?;
                let require_verified = self.held_floor.require_verified;
                let sub = self.subscription(endpoint)?;
                if let Some(code) = code {
                    let supplied = nonzero(Sha256::digest(code).into())?;
                    if sub.verified || sub.challenge != supplied {
                        return Err(Denial::InvalidPin);
                    }
                    sub.verified = true;
                } else if require_verified && !sub.verified {
                    return Err(Denial::InvalidPin);
                }
                sub.types = types;
                sub.expires_at = expires_at;
            }
            Change::Destroy { subscription_id } => {
                // Removal can recover from a tightened cap or stale DNS.
                let before = self.subscriptions.len();
                self.subscriptions.retain(|sub| sub.id != subscription_id);
                if self.subscriptions.len() == before {
                    return Err(Denial::Forbidden);
                }
            }
        }
        Ok(())
    }

    fn settings(&self, names: &[&str], expires_at: i64) -> Result<u16, Denial> {
        if expires_at <= self.last_now || expires_at > MAX_TIME {
            return Err(Denial::InvalidTime);
        }
        self.held_floor.filter(names)
    }

    fn subscription(&mut self, endpoint: Endpoint<'_>) -> Result<&mut Subscription, Denial> {
        if self.subscriptions.len() > self.held_floor.max_subs {
            return Err(Denial::AccountLimit);
        }
        let callback = endpoint.pin(&self.held_floor)?;
        self.subscriptions
            .iter_mut()
            .find(|sub| sub.id == endpoint.subscription_id && sub.callback == callback)
            .ok_or(Denial::InvalidPin)
    }

    /// Check each state change against the current policy and original pin.
    pub fn check_delivery(
        &mut self,
        proof: &Proof<'_>,
        live: Live<'_>,
        binding: Binding,
        endpoint: Endpoint<'_>,
        types: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        self.refresh(proof, live, binding, now)?;
        let outgoing = self.held_floor.filter(types)?;
        let sub = self.subscription(endpoint)?;
        if !sub.verified {
            return Err(Denial::InvalidPin);
        }
        if outgoing & !sub.types != 0 {
            return Err(Denial::InvalidTypes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use Denial::*;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const TARGET: Target<'static> = Target {
        url: "https://push.example.test/notify",
        host: "push.example.test",
        answers: &[IP, OTHER],
        peer: SocketAddr::new(IP, 443),
    };
    const FIRST: Endpoint<'static> = Endpoint {
        subscription_id: 1,
        target: TARGET,
    };
    const SECOND: Endpoint<'static> = Endpoint {
        subscription_id: 2,
        target: Target {
            url: "https://push.example.test/other",
            ..TARGET
        },
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 5,
        max_subs: 3,
        max_url_bytes: MAX_URL_BYTES,
        max_sets: 10,
        require_verified: false,
        allowed_types: &["Email", "Mailbox"],
        allowed_hosts: &["push.example.test", "other.example.test"],
        allowed_ports: &[443, 8443],
    };
    const STRICT: Policy<'static> = Policy {
        max_subs: 1,
        max_url_bytes: TARGET.url.len(),
        max_sets: 3,
        require_verified: true,
        allowed_hosts: &["PUSH.example.test"],
        allowed_types: &["Email"],
        allowed_ports: &[443],
        ..POLICY
    };
    const CODE: [u8; 32] = [7; 32];

    fn binding() -> Binding {
        Binding {
            tenant_id: POLICY.tenant_id,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn proof() -> Proof<'static> {
        let b = binding();
        Proof {
            domain: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct_owner: true,
            signed_admin: false,
            signed_permissions: &[],
            admin: None,
        }
    }

    fn live(policy: Policy<'_>) -> Live<'_> {
        Live {
            binding: binding(),
            status: Status::default(),
            policy: Some(policy),
        }
    }

    fn request(key: u8, change: Change<'_>) -> Request<'_> {
        Request {
            binding: binding(),
            operation_sha256: [key; 32],
            change,
        }
    }

    fn create(endpoint: Endpoint<'_>, code: [u8; 32]) -> Request<'_> {
        request(
            1,
            Change::Create {
                endpoint,
                verification_sha256: Sha256::digest(code).into(),
                types: &["Email"],
                expires_at: 1000,
            },
        )
    }

    fn update(code: Option<&[u8; 32]>) -> Request<'_> {
        request(
            2,
            Change::Update {
                endpoint: FIRST,
                code,
                types: &["Email"],
                expires_at: 900,
            },
        )
    }

    fn deliver(
        g: &mut Guard,
        endpoint: Endpoint<'_>,
        types: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        g.check_delivery(&proof(), live(POLICY), binding(), endpoint, types, now)
    }

    #[test]
    fn binding_precedes_latches_and_proof_precedes_quarantine_policy_and_clock() {
        let mut g = Guard::new(binding(), POLICY).unwrap();
        let mut evidence = live(POLICY);
        evidence.status.revoked = true;
        let bad = Proof {
            direct_owner: false,
            ..proof()
        };
        let req = create(FIRST, CODE);
        for foreign in [
            Binding {
                tenant_id: 6,
                ..binding()
            },
            Binding {
                account_id: MailboxId::new(8).unwrap(),
                ..binding()
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(g.observe(foreign, evidence.status), Err(Forbidden));
            assert_eq!(
                g.admit(
                    &proof(),
                    evidence,
                    Request {
                        binding: foreign,
                        ..req
                    },
                    0
                ),
                Err(Forbidden)
            );
            assert_eq!(
                g.admit(
                    &proof(),
                    Live {
                        binding: foreign,
                        ..evidence
                    },
                    req,
                    0
                ),
                Err(Forbidden)
            );
        }
        assert!(g.terminal.is_none());
        let mut quarantine = live(STRICT);
        quarantine.status.quarantined = true;
        quarantine.policy = None;
        for invalid in [
            Proof {
                domain: None,
                ..proof()
            },
            Proof {
                domain: Some(6),
                ..proof()
            },
            Proof {
                user: (binding().user_id, Generation(0)),
                ..proof()
            },
            Proof {
                mailbox_actor: (binding().user_id, Generation(3)),
                ..proof()
            },
            Proof {
                account: MailboxId::new(9).unwrap(),
                ..proof()
            },
            Proof {
                signed_admin: true,
                ..proof()
            },
        ] {
            assert_eq!(g.admit(&invalid, quarantine, req, -1), Err(Forbidden));
            assert_eq!(
                g.admit(&invalid, live(STRICT), req, i64::MAX),
                Err(Forbidden)
            );
        }
        assert_eq!(g.admit(&proof(), quarantine, req, -1), Err(Quarantined));
        assert_eq!(g.admit(&proof(), live(POLICY), req, 0), Ok(()));
        assert!(!g.held_floor.require_verified);
        assert_eq!(g.admit(&bad, evidence, req, -1), Err(Revoked));
        let foreign = Binding {
            tenant_id: 6,
            ..binding()
        };
        assert_eq!(
            g.admit(
                &proof(),
                evidence,
                Request {
                    binding: foreign,
                    ..req
                },
                0
            ),
            Err(Forbidden)
        );
        assert_eq!(
            g.check_delivery(&proof(), evidence, foreign, FIRST, &[], -1),
            Err(Forbidden)
        );
        assert_eq!(g.observe(foreign, Status::default()), Err(Forbidden));
    }

    #[test]
    fn clockless_terminal_evidence_can_only_escalate() {
        let mut g = Guard::new(binding(), POLICY).unwrap();
        assert!(matches!(
            Guard::new(
                Binding {
                    generation: Generation(0),
                    ..binding()
                },
                POLICY
            ),
            Err(Forbidden)
        ));
        let mut status = Status::default();
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => status.disabled = true,
                Revoked => status.revoked = true,
                Compromised => status.compromised = true,
                Locked => status.locked = true,
                Immutable => status.immutable = true,
                _ => status.legal_hold = true,
            }
            assert_eq!(g.observe(binding(), status), Err(reason));
            assert_eq!(g.observe(binding(), Status::default()), Err(reason));
            assert_eq!(
                g.admit(&proof(), live(POLICY), create(FIRST, CODE), 0),
                Err(reason)
            );
        }
    }

    #[test]
    fn exact_sod_catalog_and_single_tenant_role() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, table) = source
            .split_once("const PERM_CLASSES: &[(&str, &[&str])] = &[")
            .unwrap();
        let (body, _) = table.split_once("];").unwrap();
        let rows: Vec<_> = body.lines().filter_map(|s| s.split_once(", &[")).collect();
        assert_eq!(rows.len(), PERM_CLASSES.len());
        for ((name, allowed), (key, classes)) in PERM_CLASSES.iter().zip(rows) {
            assert_eq!(key.split('"').nth(1), Some(*name));
            assert_eq!(
                classes.split('"').skip(1).step_by(2).collect::<Vec<_>>(),
                *allowed
            );
        }
        let permissions = BTreeSet::from(["users.read".to_owned(), "mail.security".to_owned()]);
        let classes = BTreeSet::from(["security".to_owned()]);
        let signed = ["users.read".to_owned()];
        let admin = || Admin {
            actor: proof().user,
            admin_scope: Some(5),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let check = |admin| {
            Proof {
                signed_admin: true,
                signed_permissions: &signed,
                admin: Some(admin),
                ..proof()
            }
            .authorize(binding())
        };
        assert_eq!(check(admin()), Ok(()));
        let wrong = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let impersonate = BTreeSet::from(["users.read".to_owned(), "users.impersonate".to_owned()]);
        for invalid in [
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                admin_scope: None,
                ..admin()
            },
            Admin {
                admin_scope: Some(6),
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                actor: (binding().user_id, Generation(5)),
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(&mixed),
                ..admin()
            },
            Admin {
                classes: Some(&wrong),
                ..admin()
            },
            Admin {
                permissions: &impersonate,
                ..admin()
            },
        ] {
            assert_eq!(check(invalid), Err(Forbidden));
        }
        assert_eq!(
            admin().check(5, proof().user, &["roles.manage".to_owned()]),
            Err(Forbidden)
        );
    }

    #[test]
    fn valid_tightening_survives_denial_and_stale_looser_policy() {
        let mut g = Guard::new(binding(), POLICY).unwrap();
        let req = create(FIRST, CODE);
        assert_eq!(g.admit(&proof(), live(POLICY), req, 0), Ok(()));
        assert_eq!(
            g.admit(&proof(), live(STRICT), update(None), 1),
            Err(InvalidPin)
        );
        assert_eq!(
            g.admit(&proof(), live(POLICY), update(None), 2),
            Err(InvalidPin)
        );
        let second = Request {
            operation_sha256: [3; 32],
            ..create(SECOND, [8; 32])
        };
        assert_eq!(
            g.admit(&proof(), live(POLICY), second, 2),
            Err(AccountLimit)
        );
        assert_eq!(
            g.admit(&proof(), live(POLICY), update(Some(&CODE)), 2),
            Ok(())
        );
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 2), Ok(()));
        assert_eq!(deliver(&mut g, FIRST, &["Mailbox"], 2), Err(InvalidTypes));
        assert_eq!(g.held_floor.max_url_bytes, TARGET.url.len());
        assert_eq!(g.held_floor.max_sets, STRICT.max_sets);
        assert_eq!(g.held_floor.hosts.len(), 1);
        assert_eq!(g.held_floor.ports, [443]);
        for target in [
            Target {
                url: "https://push.example.test/notifyx",
                ..TARGET
            },
            Target {
                url: "https://other.example.test/",
                host: "other.example.test",
                ..TARGET
            },
            Target {
                url: "https://push.example.test:8443/",
                peer: SocketAddr::new(IP, 8443),
                ..TARGET
            },
        ] {
            assert_eq!(
                deliver(&mut g, Endpoint { target, ..FIRST }, &["Email"], 2),
                Err(InvalidTarget)
            );
        }
    }

    #[test]
    fn disjoint_or_invalid_refresh_cannot_commit_any_floor_time_or_eviction() {
        let mut g = Guard::new(binding(), POLICY).unwrap();
        let req = create(FIRST, CODE);
        assert_eq!(g.admit(&proof(), live(POLICY), req, 2), Ok(()));
        for policy in [
            Policy {
                allowed_hosts: &["different.example.test"],
                ..STRICT
            },
            Policy {
                allowed_types: &["Thread"],
                ..STRICT
            },
            Policy {
                allowed_ports: &[9443],
                ..STRICT
            },
            Policy {
                allowed_types: &["Email", "Email"],
                ..STRICT
            },
            Policy {
                allowed_types: &["email"],
                ..STRICT
            },
            Policy {
                allowed_hosts: &["a.example", "A.example"],
                ..STRICT
            },
            Policy {
                allowed_ports: &[0],
                ..STRICT
            },
            Policy {
                allowed_hosts: &[],
                ..STRICT
            },
            Policy {
                max_url_bytes: MAX_URL_BYTES + 1,
                ..STRICT
            },
            Policy {
                max_sets: 0,
                ..STRICT
            },
            Policy {
                max_subs: 0,
                ..STRICT
            },
            Policy {
                tenant_id: 7,
                ..STRICT
            },
        ] {
            assert_eq!(
                g.admit(&proof(), live(policy), req, 1001),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.admit(
                &proof(),
                Live {
                    policy: None,
                    ..live(STRICT)
                },
                req,
                1001
            ),
            Err(InvalidPolicy)
        );
        for now in [-1, 1, i64::MAX] {
            assert_eq!(g.admit(&proof(), live(STRICT), req, now), Err(InvalidTime));
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.subscriptions.len(), 1);
        assert_eq!(g.replays.len(), 1);
        assert_eq!(g.held_floor.max_subs, POLICY.max_subs);
        assert_eq!(g.held_floor.max_url_bytes, POLICY.max_url_bytes);
        assert_eq!(g.held_floor.max_sets, POLICY.max_sets);
        assert!(!g.held_floor.require_verified);
        assert_eq!(g.held_floor.hosts.len(), 2);
        assert_eq!(g.held_floor.ports, POLICY.allowed_ports);
        assert_eq!(g.held_floor.filter(POLICY.allowed_types), Ok(3));
        assert_eq!(g.admit(&proof(), live(POLICY), req, 2), Err(Replay));
        assert_eq!(g.admit(&proof(), live(POLICY), update(None), 2), Ok(()));
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 2), Err(InvalidPin));
    }

    #[test]
    fn verification_is_single_use_and_pins_exact_url_and_socket() {
        let mut g = Guard::new(binding(), STRICT).unwrap();
        for digest in [[0; 32], Sha256::digest([0; 32]).into()] {
            let bad = request(
                1,
                Change::Create {
                    endpoint: FIRST,
                    verification_sha256: digest,
                    types: &["Email"],
                    expires_at: 10,
                },
            );
            assert_eq!(g.admit(&proof(), live(POLICY), bad, 0), Err(InvalidPin));
        }
        let req = create(FIRST, CODE);
        assert_eq!(
            g.admit(
                &proof(),
                live(POLICY),
                Request {
                    operation_sha256: [0; 32],
                    ..req
                },
                0
            ),
            Err(InvalidPin)
        );
        assert_eq!(g.admit(&proof(), live(POLICY), req, 0), Ok(()));
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 1), Err(InvalidPin));
        assert_eq!(
            g.admit(&proof(), live(POLICY), update(Some(&[1; 32])), 1),
            Err(InvalidPin)
        );
        let rebound = Endpoint {
            target: Target {
                peer: SocketAddr::new(OTHER, 443),
                ..TARGET
            },
            ..FIRST
        };
        let changed = Endpoint {
            target: SECOND.target,
            ..FIRST
        };
        for endpoint in [
            rebound,
            changed,
            Endpoint {
                subscription_id: 2,
                ..FIRST
            },
        ] {
            let wrong = request(
                2,
                Change::Update {
                    endpoint,
                    code: Some(&CODE),
                    types: &["Email"],
                    expires_at: 900,
                },
            );
            assert_eq!(g.admit(&proof(), live(POLICY), wrong, 1), Err(InvalidPin));
        }
        let verified = update(Some(&CODE));
        assert_eq!(g.admit(&proof(), live(POLICY), verified, 1), Ok(()));
        assert_eq!(
            g.admit(
                &proof(),
                live(POLICY),
                Request {
                    operation_sha256: [5; 32],
                    ..verified
                },
                2
            ),
            Err(InvalidPin)
        );
        assert_eq!(deliver(&mut g, rebound, &["Email"], 2), Err(InvalidPin));
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 899), Ok(()));
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 900), Err(InvalidPin));
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 899), Err(InvalidTime));
        assert!(g.subscriptions.is_empty());
    }

    #[test]
    fn challenge_and_filter_belong_to_one_subscription() {
        let mut g = Guard::new(binding(), POLICY).unwrap();
        assert_eq!(
            g.admit(&proof(), live(POLICY), create(FIRST, CODE), 0),
            Ok(())
        );
        let second = |code| Request {
            operation_sha256: [3; 32],
            ..create(SECOND, code)
        };
        assert_eq!(
            g.admit(&proof(), live(POLICY), second(CODE), 0),
            Err(InvalidPin)
        );
        let other = [8; 32];
        assert_eq!(g.admit(&proof(), live(POLICY), second(other), 0), Ok(()));
        assert_eq!(
            g.admit(&proof(), live(POLICY), update(Some(&other)), 1),
            Err(InvalidPin)
        );
        assert_eq!(
            g.admit(&proof(), live(POLICY), update(Some(&CODE)), 1),
            Ok(())
        );
        assert_eq!(deliver(&mut g, FIRST, &["Email"], 1), Ok(()));
        assert_eq!(deliver(&mut g, FIRST, &["Mailbox"], 1), Err(InvalidTypes));
        assert_eq!(deliver(&mut g, SECOND, &["Email"], 1), Err(InvalidPin));

        // A tighter cap blocks use until enough entries are removed.
        assert_eq!(
            g.check_delivery(&proof(), live(STRICT), binding(), FIRST, &["Email"], 2),
            Err(AccountLimit)
        );
        let remove = request(4, Change::Destroy { subscription_id: 2 });
        assert_eq!(g.admit(&proof(), live(POLICY), remove, WINDOW_SECS), Ok(()));
        assert_eq!(deliver(&mut g, FIRST, &["Email"], WINDOW_SECS), Ok(()));
    }

    #[test]
    fn rolling_rate_and_key_expiry_are_independent_of_removal() {
        let policy = Policy {
            max_sets: 2,
            ..POLICY
        };
        let mut g = Guard::new(binding(), policy).unwrap();
        let add = create(FIRST, CODE);
        let remove = request(2, Change::Destroy { subscription_id: 1 });
        let second = create(SECOND, [8; 32]);
        assert_eq!(g.admit(&proof(), live(POLICY), add, 0), Ok(()));
        assert_eq!(g.admit(&proof(), live(POLICY), remove, 1), Ok(()));
        assert_eq!(
            g.admit(&proof(), live(POLICY), second, WINDOW_SECS - 1),
            Err(Replay)
        );
        assert_eq!(
            g.admit(
                &proof(),
                live(POLICY),
                Request {
                    operation_sha256: [3; 32],
                    ..second
                },
                WINDOW_SECS - 1
            ),
            Err(RateLimit)
        );
        assert_eq!(g.admit(&proof(), live(POLICY), second, WINDOW_SECS), Ok(()));
        assert_eq!(
            g.admit(&proof(), live(POLICY), remove, WINDOW_SECS),
            Err(Replay)
        );
        assert_eq!(
            g.admit(
                &proof(),
                live(POLICY),
                request(2, Change::Destroy { subscription_id: 2 }),
                WINDOW_SECS + 1
            ),
            Ok(())
        );
        assert!(g.subscriptions.is_empty());
    }

    #[test]
    fn deny_special_addresses_in_literals_and_mixed_dns_sets() {
        let floor = Floor::new(5, POLICY).unwrap();
        for value in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "192.175.48.1",
            "192.31.196.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
            "3ffe::1",
            "2620:4f:8000::1",
            "2002::1",
            "3fff::1",
            "64:ff9b::1",
        ] {
            let ip: IpAddr = value.parse().unwrap();
            let literal = match ip {
                IpAddr::V4(_) => value.to_owned(),
                IpAddr::V6(_) => format!("[{value}]"),
            };
            assert!(matches!(host_pin(&literal), Err(InvalidTarget)));
            let target = Target {
                answers: &[IP, ip],
                ..TARGET
            };
            assert!(matches!(
                (Endpoint { target, ..FIRST }).pin(&floor),
                Err(InvalidTarget)
            ));
        }
        for name in [
            "127.1",
            "0177.0.0.1",
            "0x08080808",
            "134744072",
            "metadata.google.internal",
            "x.localhost",
            "localhost",
            "push.example.test.",
            "*.example.test",
            "push..example.test",
        ] {
            assert!(matches!(host_pin(name), Err(InvalidTarget)));
        }
        for target in [
            Target {
                answers: &[],
                ..TARGET
            },
            Target {
                answers: &[OTHER],
                ..TARGET
            },
            Target {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..TARGET
            },
            Target {
                host: "other.example.test",
                ..TARGET
            },
            Target {
                peer: SocketAddr::new(IP, 8443),
                ..TARGET
            },
        ] {
            assert!(matches!(
                (Endpoint { target, ..FIRST }).pin(&floor),
                Err(InvalidTarget)
            ));
        }
    }

    #[test]
    fn literal_must_equal_the_only_answer_and_use_an_allowed_port() {
        let floor = Floor::new(
            5,
            Policy {
                allowed_hosts: &["8.8.8.8", "[2606:4700:4700::1111]"],
                ..POLICY
            },
        )
        .unwrap();
        let literal = Target {
            url: "https://8.8.8.8:8443/path",
            host: "8.8.8.8",
            answers: &[IP],
            peer: SocketAddr::new(IP, 8443),
        };
        let check = |target| (Endpoint { target, ..FIRST }).pin(&floor).map(|_| ());
        assert_eq!(check(literal), Ok(()));
        assert_eq!(
            check(Target {
                answers: &[IP, OTHER],
                ..literal
            }),
            Err(InvalidTarget)
        );
        assert_eq!(
            check(Target {
                answers: &[OTHER],
                peer: SocketAddr::new(OTHER, 8443),
                ..literal
            }),
            Err(InvalidTarget)
        );
        assert_eq!(
            check(Target {
                url: "https://8.8.8.8:444/",
                peer: SocketAddr::new(IP, 444),
                ..literal
            }),
            Err(InvalidTarget)
        );
        let ip = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            check(Target {
                url: "https://[2606:4700:4700::1111]:443/",
                host: "[2606:4700:4700::1111]",
                answers: &[ip],
                peer: SocketAddr::new(ip, 443),
            }),
            Ok(())
        );
    }

    #[test]
    fn refuse_ambiguous_uris_hidden_text_and_unapproved_filters() {
        let floor = Floor::new(5, POLICY).unwrap();
        let check = |url: &str| {
            (Endpoint {
                target: Target { url, ..TARGET },
                ..FIRST
            })
            .pin(&floor)
            .map(|_| ())
        };
        assert_eq!(check("https://PUSH.example.test:443/a?b=%20"), Ok(()));
        for url in [
            "http://push.example.test/",
            "https://@push.example.test/",
            "https://a@push.example.test/",
            "https://push.example.test/#",
            "https://push.example.test:/",
            "https://push.example.test:0443/",
            "https://push.example.test:65536/",
            "https://push.example.test:0/",
            "https://%70ush.example.test/",
            "https://push.example.test\\other",
            "https://push.example.test/%0c",
            "https://push.example.test/%zz",
            "https://push.example.test/%",
            "https://push.example.test/%EF%B8%8F",
        ] {
            assert_eq!(check(url), Err(InvalidTarget));
        }
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{2003}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(check(&format!("{}{c}", TARGET.url)), Err(InvalidTarget));
        }
        for names in [
            &[][..],
            &["Email", "Email"],
            &["Thread"],
            &["email"],
            &["*"],
        ] {
            assert_eq!(floor.filter(names), Err(InvalidTypes));
        }
    }
}
