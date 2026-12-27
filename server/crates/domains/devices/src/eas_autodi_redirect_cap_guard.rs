//! Admission for decoded ActiveSync Autodiscover responses. Serialize one guard
//! per enrollment and original mailbox with policy changes and committed stops.
//! Restore the floor and fences after recovery. Abandon interrupted chains.
//! Only the server starts a chain and supplies its stable, unique operation key.
//!
//! Decode one unambiguous action from the preceding response. Disable automatic
//! redirects, proxies and ambient credentials. Send only the admitted POX request
//! to the returned IP on port 443 with TLS verified for the exact resolved name.
//! Never forward credentials across origins or log mailbox, host or URL data.
#![forbid(unsafe_code)]

pub use crate::eas_autodi_redirect_guard::MAX_HOPS;
pub use crate::eas_sync_heart_beat_cap_guard::{Binding, Device, Evidence};
use crate::exchange_mobile_policy::State;
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::{
    autodiscover_conformance::{MAX_ADDRESSES, MAX_URL_BYTES},
    eas_sync::RemoteWipe,
    ews_subscription::validate_push_callback_url,
    input,
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};

pub const MAX_HOSTS: usize = 32;
pub const MAX_CHAINS: usize = 64;
/// Absolute lifetime from the initial request. Redirects never renew it.
pub const CHAIN_SECONDS: i64 = 60;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const POX: &str = "autodiscover/autodiscover.xml";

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
    InvalidOperation,
    Replay,
    InvalidChain,
    HopLimit,
    InvalidUrl,
    InvalidMailbox,
    RedirectAddrDisabled,
    OutsideDomain,
    HostMismatch,
    RedirectLoop,
    UnsafeAddress,
    Capacity,
}

// Audit column of admin-identity's PERM_CLASSES, including shared reads.
const AUDIT_PERMISSIONS: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    "audit.export",
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

#[derive(Clone, Copy)]
struct Admin<'a> {
    actor: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

pub struct Access<'a> {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> Access<'a> {
    /// Supply fresh sealed principals. An administrative session can only
    /// further restrict a direct owner's authority.
    pub fn for_user(user: &UserPrincipal, admin: Option<&'a AdminPrincipal>) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: admin.map(|admin| Admin {
                actor: admin.actor(),
                generation: admin.generation(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: admin.global_any(&crate::MAM_READ),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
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

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if let Some(admin) = self.admin {
            if admin.actor != self.actor
                || admin.generation != self.generation
                || admin.admin_scope != Some(binding.tenant_id)
                || admin.roles != 1
                || !admin.unconfined
                || admin.global
                || !admin
                    .classes
                    .is_some_and(|c| c.len() == 1 && c.contains("audit"))
                || admin.permissions.len() > AUDIT_PERMISSIONS.len()
                || !admin.permissions.contains("mam.read")
                || admin.permissions.contains("users.impersonate")
                || admin
                    .permissions
                    .iter()
                    .any(|p| !AUDIT_PERMISSIONS.contains(&p.as_str()))
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

/// Exact DNS pins, including the starting host. Zero hops permits only Start.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_hops: usize,
    pub allow_redirect_addr: bool,
    pub allowed_hosts: &'a [&'a str],
}

struct Floor {
    max_hops: usize,
    allow_redirect_addr: bool,
    hosts: Vec<String>,
}

impl Policy<'_> {
    fn intersect(self, tenant: i64, held: Option<&Floor>) -> Result<Floor, Denial> {
        if self.tenant_id != tenant
            || self.max_hops > MAX_HOPS
            || !(1..=MAX_HOSTS).contains(&self.allowed_hosts.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut hosts = Vec::new();
        hosts
            .try_reserve_exact(self.allowed_hosts.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in self.allowed_hosts {
            let host = dns_name(raw, Denial::InvalidPolicy)?;
            if hosts.contains(&host) {
                return Err(Denial::InvalidPolicy);
            }
            hosts.push(host);
        }
        let mut max_hops = self.max_hops;
        let mut allow_redirect_addr = self.allow_redirect_addr;
        if let Some(old) = held {
            hosts.retain(|host| old.hosts.contains(host));
            if hosts.is_empty() {
                return Err(Denial::InvalidPolicy);
            }
            max_hops = max_hops.min(old.max_hops);
            allow_redirect_addr &= old.allow_redirect_addr;
        }
        Ok(Floor {
            max_hops,
            allow_redirect_addr,
            hosts,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy<'a>,
    /// Stable across the start and every HTTP and XML redirect in this chain.
    pub operation_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Hop<'a> {
    Start(&'a str),
    Http {
        status: u16,
        location: &'a str,
    },
    RedirectUrl(&'a str),
    /// Restart POX at the original domain's autodiscover host with this address.
    RedirectAddr(&'a str),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub hop: Hop<'a>,
}

type Key = CtOutput<Sha256>;

fn nonzero(key: Key) -> Result<Key, Denial> {
    if key == Key::new([0; 32].into()) {
        return Err(Denial::InvalidOperation);
    }
    Ok(key)
}

struct Visit {
    mailbox: Key,
    host: Key,
}

struct Chain {
    key: Key,
    expires_at: i64,
    visits: Vec<Visit>,
}

pub struct Guard {
    binding: Binding,
    domain: String,
    original: Key,
    closed: Option<Denial>,
    held_floor: Option<Floor>,
    last_now: i64,
    chains: Vec<Chain>,
}

impl Guard {
    /// Pin the authoritative owner's address independently of all wire data.
    pub fn new(binding: Binding, mailbox: &str) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        let (original, domain) = parse_mailbox(mailbox)?;
        Ok(Self {
            binding,
            domain,
            original,
            closed: None,
            held_floor: None,
            last_now: 0,
            chains: Vec::new(),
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
                self.chains.clear();
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply nondecreasing Unix seconds. Resolve the absolute name without
    /// search suffixes, returning every A/AAAA answer or an empty slice on
    /// failure. Dial only the returned address, without a second lookup.
    pub fn admit<'dns>(
        &mut self,
        access: Access<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        resolve: impl FnOnce(&str) -> &'dns [IpAddr],
    ) -> Result<IpAddr, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        access.authorize(self.binding)?;
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let floor = live
            .policy
            .intersect(self.binding.tenant_id, self.held_floor.as_ref())?;
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(CHAIN_SECONDS)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        // Valid tightening survives denied hops. Only success advances time
        // or evicts expired operations.
        let floor = self.held_floor.insert(floor);
        let key = nonzero(Key::new(live.operation_sha256.into()))?;
        // Fixed lifetime and monotone starts keep expired keys at the front.
        let expired = self.chains.first().is_some_and(|c| c.expires_at <= now);
        let full = !expired && self.chains.len() >= MAX_CHAINS;
        let chain = self
            .chains
            .iter_mut()
            .find(|c| c.expires_at > now && c.key == key);
        let current = match (request.hop, chain.as_deref()) {
            (Hop::Start(_), Some(_)) => return Err(Denial::Replay),
            (Hop::Start(_), None) if full => return Err(Denial::Capacity),
            (Hop::Start(_), None) => &self.original,
            (_, None) => return Err(Denial::InvalidChain),
            (_, Some(c)) => {
                // The first visit is free. Every later visit is one redirect.
                if c.visits.len() > floor.max_hops {
                    return Err(Denial::HopLimit);
                }
                &c.visits.last().ok_or(Denial::InvalidChain)?.mailbox
            }
        };
        let (host, mailbox) = floor.target(request.hop, &self.domain, current)?;
        let visit = Visit {
            mailbox,
            host: nonzero(Key::new(Sha256::digest(host.as_bytes())))?,
        };
        if chain.as_deref().is_some_and(|c| {
            c.visits
                .iter()
                .any(|v| v.host == visit.host && v.mailbox == visit.mailbox)
        }) {
            return Err(Denial::RedirectLoop);
        }
        let address = checked_address(resolve(host))?;
        if let Some(c) = chain {
            c.visits.try_reserve(1).map_err(|_| Denial::Capacity)?;
            c.visits.push(visit);
            if expired {
                self.chains.retain(|c| c.expires_at > now);
            }
        } else {
            let mut visits = Vec::new();
            visits.try_reserve(1).map_err(|_| Denial::Capacity)?;
            visits.push(visit);
            if !expired {
                self.chains.try_reserve(1).map_err(|_| Denial::Capacity)?;
            }
            self.chains.retain(|c| c.expires_at > now);
            self.chains.push(Chain {
                key,
                expires_at,
                visits,
            });
        }
        self.last_now = now;
        Ok(address)
    }
}

impl Floor {
    fn target(&self, hop: Hop<'_>, domain: &str, current: &Key) -> Result<(&str, Key), Denial> {
        let raw = match hop {
            Hop::Start(url) | Hop::RedirectUrl(url) => url,
            Hop::Http {
                status: 301 | 302 | 307 | 308,
                location,
            } => location,
            Hop::Http { .. } => return Err(Denial::InvalidChain),
            Hop::RedirectAddr(address) => {
                if !self.allow_redirect_addr {
                    return Err(Denial::RedirectAddrDisabled);
                }
                let (mailbox, redirected) = parse_mailbox(address)?;
                if redirected != domain {
                    return Err(Denial::OutsideDomain);
                }
                let host = self
                    .hosts
                    .iter()
                    .find(|name| name.strip_prefix("autodiscover.") == Some(domain))
                    .ok_or(Denial::HostMismatch)?;
                return Ok((host, mailbox));
            }
        };
        let raw_host = endpoint(raw)?;
        let host = self
            .hosts
            .iter()
            .find(|name| name.eq_ignore_ascii_case(raw_host))
            .ok_or(Denial::HostMismatch)?;
        if matches!(hop, Hop::Start(_))
            && host != domain
            && !host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return Err(Denial::OutsideDomain);
        }
        Ok((host, current.clone()))
    }
}

fn parse_mailbox(raw: &str) -> Result<(Key, String), Denial> {
    if raw.len() > 254 {
        return Err(Denial::InvalidMailbox);
    }
    let (local, domain) = raw.split_once('@').ok_or(Denial::InvalidMailbox)?;
    if local.len() > 64
        || local.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Denial::InvalidMailbox);
    }
    let domain = dns_name(domain, Denial::InvalidMailbox)?;
    // The domain is fixed for this guard. Fold aliases for loop detection
    // only, retaining no plaintext local part.
    let mut digest = Sha256::new();
    for b in local.bytes() {
        digest.update([b.to_ascii_lowercase()]);
    }
    Ok((nonzero(Key::new(digest.finalize()))?, domain))
}

fn dns_name(raw: &str, invalid: Denial) -> Result<String, Denial> {
    input::domain(raw).map_err(|_| invalid)?;
    let mut value = String::new();
    value
        .try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    value.push_str("https://");
    value.push_str(raw);
    // Authz uses the URL crate's special-host parser (url::Host::parse).
    // The wire profile also requires an alphabetic TLD, excluding every
    // numeric IPv4 spelling, and rejects local and metadata aliases.
    if validate_push_callback_url(&value).is_err()
        || !ssrf::valid_url(&value)
        || raw
            .split('.')
            .any(|label| label.eq_ignore_ascii_case("instance-data"))
    {
        return Err(invalid);
    }
    value.clear();
    value.push_str(raw);
    value.make_ascii_lowercase();
    Ok(value)
}

// Compare the raw host directly against a validated pin. No URL repairs,
// percent decoding, userinfo, query strings or Unicode normalization.
fn endpoint(raw: &str) -> Result<&str, Denial> {
    if raw.len() > MAX_URL_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    let (authority, path) = rest.split_once('/').ok_or(Denial::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") || !path.eq_ignore_ascii_case(POX) {
        return Err(Denial::InvalidUrl);
    }
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    input::domain(host).map_err(|_| Denial::InvalidUrl)?;
    Ok(host)
}

fn checked_address(answers: &[IpAddr]) -> Result<IpAddr, Denial> {
    if answers.is_empty() || answers.len() > MAX_ADDRESSES {
        return Err(Denial::UnsafeAddress);
    }
    // One bounded buffer for HTTPS, brackets and a full IPv6 literal.
    let mut literal = String::new();
    literal
        .try_reserve_exact(64)
        .map_err(|_| Denial::Capacity)?;
    for answer in answers {
        literal.clear();
        match answer.to_canonical() {
            IpAddr::V4(ip) if ip.octets() != [168, 63, 129, 16] => write!(literal, "https://{ip}"),
            // Global unicast only. Exclude transition and documentation ranges.
            IpAddr::V6(ip)
                if matches!(ip.segments(), [0x2000..=0x3fff, ..])
                    && !matches!(
                        ip.segments(),
                        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                    ) =>
            {
                write!(literal, "https://[{ip}]")
            }
            _ => return Err(Denial::UnsafeAddress),
        }
        .map_err(|_| Denial::Capacity)?;
        // Authz applies the same parser as url::Host::parse and its blocked
        // address ranges to the canonical literal, including mapped IPv4.
        if !ssrf::valid_url(&literal) {
            return Err(Denial::UnsafeAddress);
        }
    }
    Ok(answers.first().ok_or(Denial::UnsafeAddress)?.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use std::net::Ipv4Addr;
    use Denial::*;
    use Hop::*;

    const ORIGINAL: &str = "owner@example.org";
    const START: &str = "HTTPS://Autodiscover.Example.org:443/Autodiscover/Autodiscover.xml";
    const NEXT: &str = "https://mail.example.org/autodiscover/autodiscover.xml";
    const EXTERNAL: &str = "https://proxy.example.net/autodiscover/autodiscover.xml";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    const POLICY: Policy<'static> = Policy {
        tenant_id: 1,
        max_hops: MAX_HOPS,
        allow_redirect_addr: true,
        allowed_hosts: &[
            "autodiscover.example.org",
            "mail.example.org",
            "proxy.example.net",
        ],
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            generation: Generation(5),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), ORIGINAL).unwrap()
    }

    fn live(key: u8) -> Live<'static> {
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

    fn request(hop: Hop<'_>) -> Request<'_> {
        Request {
            binding: binding(),
            hop,
        }
    }

    fn access<'a>() -> Access<'a> {
        let b = binding();
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            direct: true,
            admin: None,
        }
    }

    fn no_dns(_: &str) -> &'static [IpAddr] {
        panic!("unexpected resolution")
    }

    fn start(g: &mut Guard, facts: Live<'_>, req: Request<'_>, now: i64) -> Result<IpAddr, Denial> {
        g.admit(access(), facts, req, now, |_| &[PUBLIC])
    }

    #[test]
    fn foreign_requests_and_evidence_neither_install_nor_disclose_stops() {
        let b = binding();
        assert_eq!(
            Guard::new(
                Binding {
                    generation: Generation(0),
                    ..b
                },
                ORIGINAL
            )
            .err(),
            Some(BindingMismatch)
        );
        assert_eq!(
            Guard::new(Binding { tenant_id: 0, ..b }, ORIGINAL).err(),
            Some(BindingMismatch)
        );
        let initial = request(Start(START));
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
                ..initial
            };
            let mut other = wipe;
            other.evidence.device.binding = foreign;
            for facts in [wipe, quarantined] {
                assert_eq!(start(&mut g, facts, req, -1).err(), Some(BindingMismatch));
            }
            assert_eq!(
                start(&mut g, other, initial, -1).err(),
                Some(BindingMismatch)
            );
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
        facts.policy.max_hops = usize::MAX;
        let mut denied = access();
        denied.direct = false;
        facts.evidence.disabled = true;
        assert_eq!(
            g.admit(denied, facts, request(Start(START)), i64::MAX, no_dns)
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
    fn every_wipe_stage_supersedes_revocation_and_clears_chains() {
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
            let req = request(Start(START));
            start(&mut g, live(1), req, 3).unwrap();
            let mut e = live(2).evidence;
            e.device.state = Some(State::Revoked);
            assert_eq!(g.observe(e), Err(Revoked));
            assert!(g.chains.is_empty());
            e.device.state = Some(state);
            e.device.remote_wipe = remote_wipe;
            assert_eq!(g.observe(e), Err(WipePending));
            assert_eq!(start(&mut g, live(2), req, -1).err(), Some(WipePending));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_input() {
        let mut g = guard();
        let mut facts = live(0);
        facts.policy.allowed_hosts = &[];
        for state in [State::Allowed, State::Quarantined] {
            facts.evidence.device.state = Some(state);
            for bad in [
                Access {
                    direct: false,
                    ..access()
                },
                Access {
                    actor: ActorId::new(6).unwrap(),
                    ..access()
                },
                Access {
                    generation: Generation(0),
                    ..access()
                },
                Access {
                    generation: Generation(6),
                    ..access()
                },
                Access {
                    domain_id: None,
                    ..access()
                },
                Access {
                    domain_id: Some(6),
                    ..access()
                },
            ] {
                assert_eq!(
                    g.admit(bad, facts, request(Start("")), -1, no_dns),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.observe(facts.evidence), Ok(()));
        assert_eq!(
            g.admit(access(), facts, request(Start("")), -1, no_dns),
            Err(Quarantined)
        );
        for state in [None, Some(State::Blocked)] {
            facts.evidence.device.state = state;
            assert_eq!(
                start(&mut g, facts, request(Start(START)), 1),
                Err(DeviceNotAllowed)
            );
        }
        assert!(g.held_floor.is_none());
        assert_eq!(start(&mut g, live(1), request(Start(START)), 0), Ok(PUBLIC));
    }

    #[test]
    fn audit_permissions_match_perm_classes() {
        let (_, tail) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"audit\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(expected, AUDIT_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn admin_needs_one_local_unconfined_audit_role() {
        let set = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<BTreeSet<_>>();
        let a = Admin {
            actor: access().actor,
            generation: access().generation,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&set(&["audit"])),
            permissions: &set(AUDIT_PERMISSIONS),
        };
        let mut g = guard();
        let mut facts = live(1);
        facts.evidence.device.state = Some(State::Quarantined);
        for bad in [
            Admin {
                actor: ActorId::new(7).unwrap(),
                ..a
            },
            Admin {
                generation: Generation(9),
                ..a
            },
            Admin {
                admin_scope: None,
                ..a
            },
            Admin {
                admin_scope: Some(7),
                ..a
            },
            Admin { roles: 0, ..a },
            Admin { roles: 2, ..a },
            Admin {
                unconfined: false,
                ..a
            },
            Admin { global: true, ..a },
            Admin { classes: None, ..a },
            Admin {
                classes: Some(&set(&["security"])),
                ..a
            },
            Admin {
                classes: Some(&set(&["audit", "security"])),
                ..a
            },
            Admin {
                permissions: &set(&["users.read"]),
                ..a
            },
            Admin {
                permissions: &set(&["mam.read", "users.impersonate"]),
                ..a
            },
            Admin {
                permissions: &set(&["mam.read", "mam.write"]),
                ..a
            },
        ] {
            let denied = Access {
                admin: Some(bad),
                ..access()
            };
            assert_eq!(
                g.admit(denied, facts, request(Start(START)), 1, no_dns),
                Err(Forbidden)
            );
        }
        let good = Access {
            admin: Some(a),
            ..access()
        };
        assert_eq!(
            g.admit(good, live(1), request(Start(START)), 1, |_| &[PUBLIC]),
            Ok(PUBLIC)
        );
    }

    #[test]
    fn tightened_caps_flag_and_intersection_survive_stale_policy() {
        let mut g = guard();
        let mut tight = live(1);
        tight.policy.max_hops = 1;
        tight.policy.allow_redirect_addr = false;
        tight.policy.allowed_hosts = &[
            "AUTODISCOVER.example.org",
            "mail.example.org",
            "other.example.org",
        ];
        assert_eq!(start(&mut g, live(1), request(Start(START)), 1), Ok(PUBLIC));
        let addr = request(RedirectAddr("alias@example.org"));
        assert_eq!(start(&mut g, tight, addr, 2), Err(RedirectAddrDisabled));
        assert_eq!(start(&mut g, live(1), addr, 2), Err(RedirectAddrDisabled));
        for url in [
            EXTERNAL,
            "https://other.example.org/autodiscover/autodiscover.xml",
        ] {
            assert_eq!(
                g.admit(access(), live(1), request(RedirectUrl(url)), 2, no_dns),
                Err(HostMismatch)
            );
        }
        assert_eq!(
            start(&mut g, live(1), request(RedirectUrl(NEXT)), 2),
            Ok(PUBLIC)
        );
        assert_eq!(start(&mut g, live(1), addr, 3), Err(HopLimit));
        assert_eq!(start(&mut g, live(2), request(Start(START)), 3), Ok(PUBLIC));
        assert_eq!(start(&mut g, live(2), addr, 3), Err(RedirectAddrDisabled));
    }

    #[test]
    fn disjoint_pins_and_invalid_inputs_cannot_poison_floor_clock_or_history() {
        let mut g = guard();
        let initial = request(Start(START));
        let mut tight = live(1);
        tight.policy.max_hops = 0;
        tight.policy.allow_redirect_addr = false;
        tight.policy.allowed_hosts = &["mail.example.org"];
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.admit(access(), tight, initial, now, no_dns),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor.is_none());
        assert_eq!(start(&mut g, live(1), initial, 2), Ok(PUBLIC));
        let next = request(RedirectUrl(NEXT));
        for policy in [
            Policy {
                allowed_hosts: &["other.example.org"],
                ..tight.policy
            },
            Policy {
                allowed_hosts: &[],
                ..tight.policy
            },
            Policy {
                allowed_hosts: &["mail.example.org", "MAIL.example.org"],
                ..tight.policy
            },
            Policy {
                allowed_hosts: &["mail.example.org", "bad.local"],
                ..tight.policy
            },
            Policy {
                allowed_hosts: &["a.example.org"; MAX_HOSTS + 1],
                ..tight.policy
            },
            Policy {
                tenant_id: 2,
                ..tight.policy
            },
            Policy {
                max_hops: usize::MAX,
                ..tight.policy
            },
        ] {
            let bad = Live { policy, ..tight };
            assert_eq!(
                g.admit(access(), bad, next, 500, no_dns),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                g.admit(access(), tight, next, now, no_dns),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(start(&mut g, live(1), initial, 2), Err(Replay));
        assert_eq!(start(&mut g, live(1), next, 2), Ok(PUBLIC));
        assert_eq!(
            start(
                &mut g,
                live(1),
                request(RedirectAddr("alias@example.org")),
                3
            ),
            Ok(PUBLIC)
        );
        assert_eq!(
            start(&mut g, live(1), request(RedirectUrl(EXTERNAL)), 4),
            Ok(PUBLIC)
        );
    }

    #[test]
    fn mixed_redirects_share_one_budget_and_loop_history() {
        for status in [301, 302, 307, 308] {
            let mut g = guard();
            let mut facts = live(1);
            facts.policy.max_hops = 3;
            assert_eq!(start(&mut g, facts, request(Start(START)), 0), Ok(PUBLIC));
            let http = request(Http {
                status,
                location: NEXT,
            });
            assert_eq!(start(&mut g, facts, http, 1), Ok(PUBLIC));
            let again = request(RedirectUrl(
                "https://autodiscover.example.org/autodiscover/autodiscover.xml",
            ));
            assert_eq!(
                g.admit(access(), facts, again, 1, no_dns),
                Err(RedirectLoop)
            );
            assert_eq!(
                start(&mut g, facts, request(RedirectUrl(EXTERNAL)), 2),
                Ok(PUBLIC)
            );
            let alias = request(RedirectAddr("alias+one@EXAMPLE.ORG"));
            assert_eq!(
                g.admit(access(), facts, alias, 3, |name| {
                    assert!(name == "autodiscover.example.org");
                    &[PUBLIC]
                }),
                Ok(PUBLIC)
            );
            assert_eq!(g.admit(access(), facts, http, 4, no_dns), Err(HopLimit));
        }
        let mut g = guard();
        let mut facts = live(1);
        facts.policy.max_hops = 0;
        assert_eq!(start(&mut g, facts, request(Start(START)), 0), Ok(PUBLIC));
        assert_eq!(
            start(&mut g, live(1), request(RedirectUrl(NEXT)), 0),
            Err(HopLimit)
        );
    }

    #[test]
    fn address_changes_cannot_restart_the_chain_or_extend_its_deadline() {
        let mut g = guard();
        let public_v6 = "2606:4700:4700::1111".parse().unwrap();
        let answers = [public_v6; MAX_ADDRESSES];
        assert_eq!(
            g.admit(access(), live(1), request(Start(START)), 0, |_| &answers),
            Ok(public_v6)
        );
        for n in 1..=MAX_HOPS {
            let alias = format!("alias{n}@example.org");
            let hop = request(RedirectAddr(&alias));
            assert_eq!(start(&mut g, live(1), hop, 1), Ok(PUBLIC));
        }
        let next = request(RedirectUrl(NEXT));
        assert_eq!(g.admit(access(), live(1), next, 2, no_dns), Err(HopLimit));
        assert_eq!(
            g.admit(access(), live(1), next, CHAIN_SECONDS, no_dns),
            Err(InvalidChain)
        );
    }

    #[test]
    fn exact_domain_and_pin_checks_precede_dns() {
        let mut g = guard();
        let initial = request(Start(START));
        assert_eq!(
            g.admit(access(), live(1), request(Start(EXTERNAL)), 0, no_dns),
            Err(OutsideDomain)
        );
        assert_eq!(start(&mut g, live(1), initial, 0), Ok(PUBLIC));
        for (hop, denial) in [
            (
                Http {
                    status: 303,
                    location: NEXT,
                },
                InvalidChain,
            ),
            (
                Http {
                    status: 302,
                    location: "https://example.org.evil.com/autodiscover/autodiscover.xml",
                },
                HostMismatch,
            ),
            (
                RedirectUrl("https://sibling.example.org/autodiscover/autodiscover.xml"),
                HostMismatch,
            ),
            (
                RedirectUrl("https://child.proxy.example.net/autodiscover/autodiscover.xml"),
                HostMismatch,
            ),
            (RedirectAddr("alias@sub.example.org"), OutsideDomain),
            (RedirectAddr("alias@proxy.example.net"), OutsideDomain),
            (RedirectAddr("OWNER@EXAMPLE.ORG"), RedirectLoop),
        ] {
            assert_eq!(
                g.admit(access(), live(1), request(hop), 1, no_dns),
                Err(denial)
            );
        }
        let mut facts = live(1);
        facts.policy.allowed_hosts = &["mail.example.org"];
        assert_eq!(
            g.admit(
                access(),
                facts,
                request(RedirectAddr("alias@example.org")),
                1,
                no_dns
            ),
            Err(HostMismatch)
        );
    }

    #[test]
    fn ambiguous_endpoints_addresses_and_invisible_text_are_rejected() {
        for host in [
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "2130706433",
            "0x7f.0x1",
            "8.8.8.8",
            "[::1]",
            "localhost.example.org",
            "metadata.google.internal",
            "instance-data.example.org",
            "test.nip.io",
            "invalid..org",
            "example.org.",
            "xn--.example.org",
            "*.example.org",
            "mail.example.org:443",
        ] {
            assert!(dns_name(host, InvalidPolicy).is_err());
        }
        for url in [
            "http://mail.example.org/autodiscover/autodiscover.xml",
            "//mail.example.org/autodiscover/autodiscover.xml",
            "https://user@mail.example.org/autodiscover/autodiscover.xml",
            "https://mail.example.org:444/autodiscover/autodiscover.xml",
            "https://mail.example.org/autodiscover/autodiscover.xml?x",
            "https://mail.example.org/autodiscover/autodiscover.xml#",
            "https://mail.example.org/../autodiscover/autodiscover.xml",
            "https://mail.example.org%2f/autodiscover/autodiscover.xml",
            "https://mail.example.org\\@bad.org/autodiscover/autodiscover.xml",
            &"a".repeat(MAX_URL_BYTES + 1),
        ] {
            assert_eq!(endpoint(url).err(), Some(InvalidUrl));
        }
        for raw in [
            "@example.org",
            "a..b@example.org",
            "x@x@example.org",
            "alias@127.1",
            "display <user@example.org>",
            &format!("{}@example.org", "a".repeat(65)),
        ] {
            assert!(parse_mailbox(raw).is_err());
        }
        for c in [
            ' ',
            '\r',
            '\n',
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2007}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(endpoint(&format!("https://mail{c}.example.org/{POX}")).is_err());
            assert!(parse_mailbox(&format!("a{c}@example.org")).is_err());
            assert!(dns_name(&format!("a{c}.example.org"), InvalidPolicy).is_err());
        }
    }

    #[test]
    fn every_dns_answer_is_checked_before_advancing() {
        let mut g = guard();
        let initial = request(Start(START));
        for answers in [&[][..], &[PUBLIC; MAX_ADDRESSES + 1][..]] {
            assert_eq!(
                g.admit(access(), live(1), initial, 0, |_| answers),
                Err(UnsafeAddress)
            );
        }
        assert_eq!(start(&mut g, live(1), initial, 1), Ok(PUBLIC));
        let next = request(RedirectUrl(NEXT));
        let public_v6 = "2606:4700:4700::1111".parse().unwrap();
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "::1",
            "::",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            let mixed = [public_v6, bad.parse().unwrap()];
            assert_eq!(
                g.admit(access(), live(1), next, 2, |_| &mixed),
                Err(UnsafeAddress)
            );
        }
        let mapped = ["::ffff:93.184.216.34".parse().unwrap(), public_v6];
        assert_eq!(g.admit(access(), live(1), next, 1, |_| &mapped), Ok(PUBLIC));
        assert_eq!(
            g.admit(
                access(),
                live(1),
                request(RedirectAddr("a@example.org")),
                2,
                |_| &[IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]
            ),
            Err(UnsafeAddress)
        );
    }

    #[test]
    fn replay_is_per_key_and_expired_chains_cannot_continue() {
        let mut g = guard();
        let initial = request(Start(START));
        let next = request(RedirectUrl(NEXT));
        assert_eq!(
            g.admit(access(), live(0), initial, 0, no_dns),
            Err(InvalidOperation)
        );
        assert_eq!(
            g.admit(access(), live(1), next, 0, no_dns),
            Err(InvalidChain)
        );
        assert_eq!(start(&mut g, live(1), initial, 0), Ok(PUBLIC));
        assert_eq!(start(&mut g, live(2), initial, 1), Ok(PUBLIC));
        assert_eq!(start(&mut g, live(1), next, 2), Ok(PUBLIC));
        assert_eq!(start(&mut g, live(1), next, 2), Err(RedirectLoop));
        assert_eq!(start(&mut g, live(2), next, 2), Ok(PUBLIC));
        assert_eq!(
            start(&mut g, live(1), next, CHAIN_SECONDS),
            Err(InvalidChain)
        );
        assert_eq!(start(&mut g, live(1), initial, 3), Err(Replay));
        assert_eq!(start(&mut g, live(1), initial, CHAIN_SECONDS), Ok(PUBLIC));
        assert_eq!(start(&mut g, live(2), initial, CHAIN_SECONDS), Err(Replay));
        assert_eq!(g.chains.len(), 2);
    }

    #[test]
    fn only_successful_starts_reuse_expired_slots() {
        let mut g = guard();
        let initial = request(Start(START));
        for i in 1..=MAX_CHAINS {
            assert_eq!(
                start(&mut g, live(i.try_into().unwrap()), initial, 0),
                Ok(PUBLIC)
            );
        }
        assert_eq!(
            g.admit(access(), live(255), initial, 1, no_dns),
            Err(Capacity)
        );
        assert_eq!(
            start(&mut g, live(1), request(RedirectUrl(NEXT)), 1),
            Ok(PUBLIC)
        );
        assert_eq!(
            g.admit(access(), live(255), initial, CHAIN_SECONDS, |_| &[]),
            Err(UnsafeAddress)
        );
        assert_eq!(start(&mut g, live(1), initial, 1), Err(Replay));
        assert_eq!(start(&mut g, live(255), initial, CHAIN_SECONDS), Ok(PUBLIC));
        assert_eq!(g.chains.len(), 1);
    }
}
