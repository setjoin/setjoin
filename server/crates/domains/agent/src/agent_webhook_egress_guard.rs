//! One process-local guard per tenant. Serialize configuration and delivery, use
//! freshly verified directory and policy projections, and supply complete DNS
//! answers from a trusted resolver. Never accept this evidence from the agent.
//! Persist terminal bindings, key versions and delivery counters before enabling
//! a worker across restarts or replicas. This module registers no runtime path.
#![forbid(unsafe_code)]

use ring::hmac;
use setjoin_authz::{principals::UserPrincipal, ssrf};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use url::{Host, Url};

pub const MAX_TENANT_BINDINGS: usize = 256;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_ATTEMPTS: u8 = 5;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_EXTRA_PORTS: usize = 16;
pub const MAX_KEY_VERSIONS: usize = 64;
const DAY_MS: i64 = 86_400_000;

/// Never include parser, transport or cryptographic diagnostics in a denial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// One immutable destination per agent grant incarnation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub agent_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub extra_https_ports: &'a [u16],
    /// Total sends, including the initial attempt.
    pub max_attempts: u8,
    pub max_payload_bytes: usize,
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denied> {
        if !(1..=MAX_ATTEMPTS).contains(&self.max_attempts)
            || !(1..=MAX_PAYLOAD_BYTES).contains(&self.max_payload_bytes)
            || self.extra_https_ports.len() > MAX_EXTRA_PORTS
            || self.extra_https_ports.contains(&0)
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn permits(self, port: u16) -> bool {
        port == 443 || self.extra_https_ports.contains(&port)
    }
}

/// The owner's current authority generation is independent of the agent grant.
/// Set authorized only for a live, eligible owner with effective webhook scope.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub owner_generation: Generation,
    pub authorized: bool,
    pub enabled: bool,
    pub revoked: bool,
    pub policy: Policy<'a>,
}

// Only the sealed principal can supply these fields outside the module.
struct Principal {
    owner: ActorId,
    generation: Generation,
    in_tenant: bool,
    guest: bool,
    impersonating: bool,
    agent_backed: bool,
}

impl Principal {
    fn require_direct_user(&self, live: Live<'_>) -> Result<(), Denied> {
        if self.guest
            || self.impersonating
            || self.agent_backed
            || !self.in_tenant
            || self.owner != live.binding.owner
            || self.generation == Generation(0)
            || self.generation != live.owner_generation
            || !live.authorized
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Exact canonical URL host (bracketed for IPv6), complete current answers,
/// and selected dial IP. For a literal supply just that address.
#[derive(Clone, Copy)]
pub struct Resolution<'a> {
    pub host: &'a str,
    pub answers: &'a [IpAddr],
    pub pinned: IpAddr,
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform virtual address, outside the link-local metadata range.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Global unicast only. Exclude protocol assignments, 6to4 and
            // documentation ranges in addition to the shared deny list.
            let [first, second, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !(first == 0x2001 && second < 0x0200)
                && first != 0x2002
                && !(first == 0x3fff && second < 0x1000)
        }
    }
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && ![".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

struct Endpoint {
    url: Url,
    peer: SocketAddr,
}

impl Endpoint {
    fn parse(raw: &str, dns: Resolution<'_>, policy: Policy<'_>) -> Result<Self, Denied> {
        // The URL parser normalizes empty userinfo, whitespace and backslashes.
        // Reject ambiguous input before normalization. Require ASCII wire form.
        if raw.len() > MAX_URL_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
            return Err(Denied);
        }
        let (scheme, rest) = raw.split_once("://").ok_or(Denied)?;
        let authority = rest.split(['/', '?', '#']).next().ok_or(Denied)?;
        if !scheme.eq_ignore_ascii_case("https")
            || authority.is_empty()
            || authority.contains(['@', '%'])
            || authority.ends_with(':')
        {
            return Err(Denied);
        }
        let url = Url::parse(raw).map_err(|_| Denied)?;
        let port = url.port_or_known_default().ok_or(Denied)?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.as_str().len() > MAX_URL_BYTES
            || !policy.permits(port)
        {
            return Err(Denied);
        }
        let endpoint = Self {
            url,
            peer: SocketAddr::new(dns.pinned.to_canonical(), port),
        };
        endpoint.check_resolution(dns)?;
        Ok(endpoint)
    }

    fn check_resolution(&self, dns: Resolution<'_>) -> Result<(), Denied> {
        if self.url.host_str() != Some(dns.host)
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || dns.pinned.to_canonical() != self.peer.ip()
            || !dns.answers.iter().all(|ip| public(*ip))
            || !dns
                .answers
                .iter()
                .any(|ip| ip.to_canonical() == self.peer.ip())
        {
            return Err(Denied);
        }
        let literal = match Host::parse(dns.host).map_err(|_| Denied)? {
            Host::Domain(name) if valid_domain(&name) => return Ok(()),
            Host::Domain(_) => return Err(Denied),
            Host::Ipv4(ip) => IpAddr::V4(ip),
            Host::Ipv6(ip) => IpAddr::V6(ip).to_canonical(),
        };
        if dns.answers.len() != 1 || literal != self.peer.ip() || !public(literal) {
            return Err(Denied);
        }
        Ok(())
    }
}

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Fingerprint, Denied> {
    let value = Fingerprint::new(bytes.into());
    if value == Fingerprint::new([0; 32].into()) {
        return Err(Denied);
    }
    Ok(value)
}

fn fingerprint(bytes: &[u8]) -> Result<Fingerprint, Denied> {
    nonzero(Sha256::digest(bytes).into())
}

struct SigningKey {
    key: hmac::Key,
    version: Generation,
    used: Vec<Fingerprint>,
}

impl SigningKey {
    fn new(secret: &[u8; 32]) -> Result<Self, Denied> {
        nonzero(*secret)?;
        let mut used = Vec::new();
        used.try_reserve(1).map_err(|_| Denied)?;
        used.push(fingerprint(secret)?);
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
            version: Generation(1),
            used,
        })
    }

    fn rotate(&mut self, secret: &[u8; 32]) -> Result<Generation, Denied> {
        let version = Generation(self.version.0.checked_add(1).ok_or(Denied)?);
        nonzero(*secret)?;
        let next = fingerprint(secret)?;
        if self.used.len() >= MAX_KEY_VERSIONS
            || self
                .used
                .iter()
                .fold(false, |seen, old| seen | (*old == next))
        {
            return Err(Denied);
        }
        self.used.try_reserve(1).map_err(|_| Denied)?;
        self.used.push(next);
        self.key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        self.version = version;
        Ok(version)
    }

    // Match the platform's X-Webhook-Signature v1 wire format.
    fn sign(&self, now: i64, payload: &[u8]) -> Result<reqwest::header::HeaderValue, Denied> {
        let mut header = String::new();
        header.try_reserve_exact(96).map_err(|_| Denied)?;
        write!(&mut header, "v1,t={now}").map_err(|_| Denied)?;
        let mut mac = hmac::Context::with_key(&self.key);
        mac.update(header.strip_prefix("v1,t=").ok_or(Denied)?.as_bytes());
        mac.update(b".");
        mac.update(payload);
        let tag = mac.sign();
        nonzero(tag.as_ref().try_into().map_err(|_| Denied)?)?;
        header.push_str(",sig=");
        for byte in tag.as_ref() {
            write!(&mut header, "{byte:02x}").map_err(|_| Denied)?;
        }
        let mut value =
            reqwest::header::HeaderValue::from_bytes(header.as_bytes()).map_err(|_| Denied)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

struct Delivery {
    sequence: u64,
    digest: Fingerprint,
    attempts: u8,
}

struct Active {
    binding: Binding,
    endpoint: Arc<Endpoint>,
    signing: SigningKey,
    last_seen: i64,
    last_delivery: Option<Delivery>,
}

pub struct AgentWebhookEgressGuard {
    tenant_id: i64,
    terminal: Vec<Binding>,
    active: Vec<Active>,
}

/// Single-use admission, consumed by exactly one operation.
pub struct Admission<'g, 'p> {
    guard: &'g mut AgentWebhookEgressGuard,
    live: Live<'p>,
    now: i64,
}

impl AgentWebhookEgressGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denied> {
        if tenant_id <= 0 {
            return Err(Denied);
        }
        // A matching revocation must never depend on a successful allocation.
        let mut terminal = Vec::new();
        terminal
            .try_reserve_exact(MAX_TENANT_BINDINGS)
            .map_err(|_| Denied)?;
        Ok(Self {
            tenant_id,
            terminal,
            active: Vec::new(),
        })
    }

    /// Use trusted Unix seconds. Supply matching terminal evidence even when
    /// the owner is no longer eligible or a policy cannot be evaluated.
    pub fn authorize<'g, 'p>(
        &'g mut self,
        user: &UserPrincipal,
        live: Live<'p>,
        now: i64,
    ) -> Result<Admission<'g, 'p>, Denied> {
        let principal = Principal {
            owner: user.user(),
            generation: user.generation(),
            in_tenant: user.domain_id() == Some(self.tenant_id),
            guest: user.is_guest(),
            impersonating: user.impersonator().is_some(),
            agent_backed: user.agent_grant_id().is_some(),
        };
        self.check(principal, live, now)
    }

    fn has_capacity(&self) -> bool {
        self.active
            .len()
            .checked_add(self.terminal.len())
            .is_some_and(|count| count < MAX_TENANT_BINDINGS)
    }

    /// Apply trusted directory evidence even when the owner can no longer
    /// obtain a principal. An unfenced binding alone grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denied> {
        let binding = live.binding;
        if binding.tenant_id != self.tenant_id
            || binding.agent_id <= 0
            || binding.generation == Generation(0)
            || self.terminal.contains(&binding)
        {
            return Err(Denied);
        }
        // Only the exact trusted binding can trip the fence. No policy, user
        // eligibility, clock or current key version can suppress revocation.
        if !live.enabled || live.revoked {
            self.active.retain(|a| a.binding != binding);
            // Removing an active binding always frees its own slot. A full
            // tenant cannot register another binding or evict a tombstone.
            if self.has_capacity() {
                self.terminal.push(binding);
            }
            return Err(Denied);
        }
        Ok(())
    }

    fn check<'g, 'p>(
        &'g mut self,
        user: Principal,
        live: Live<'p>,
        now: i64,
    ) -> Result<Admission<'g, 'p>, Denied> {
        self.observe(live)?;
        user.require_direct_user(live)?;
        if now < 0
            || now
                .checked_mul(1000)
                .and_then(|ms| ms.checked_add(DAY_MS))
                .is_none()
        {
            return Err(Denied);
        }
        live.policy.validate()?;
        Ok(Admission {
            guard: self,
            live,
            now,
        })
    }
}

impl<'g> Admission<'g, '_> {
    /// Install a dedicated random signing key. Re-registration cannot replace
    /// the pin, reset a retry budget or bring a terminal binding back to life.
    pub fn register(
        self,
        url: &str,
        dns: Resolution<'_>,
        secret: &[u8; 32],
    ) -> Result<Generation, Denied> {
        if !self.guard.has_capacity()
            || self
                .guard
                .active
                .iter()
                .any(|a| a.binding == self.live.binding)
        {
            return Err(Denied);
        }
        let active = Active {
            binding: self.live.binding,
            endpoint: Arc::new(Endpoint::parse(url, dns, self.live.policy)?),
            signing: SigningKey::new(secret)?,
            last_seen: self.now,
            last_delivery: None,
        };
        let version = active.signing.version;
        self.guard.active.try_reserve(1).map_err(|_| Denied)?;
        self.guard.active.push(active);
        Ok(version)
    }

    fn active(self, expected: Generation) -> Result<&'g mut Active, Denied> {
        if expected == Generation(0) {
            return Err(Denied);
        }
        let active = self
            .guard
            .active
            .iter_mut()
            .find(|a| a.binding == self.live.binding)
            .ok_or(Denied)?;
        if self.now < active.last_seen
            || active.signing.version != expected
            || !self.live.policy.permits(active.endpoint.peer.port())
        {
            return Err(Denied);
        }
        Ok(active)
    }

    /// Atomic cutover. Never sign a retry with a retired key.
    pub fn rotate(self, expected: Generation, secret: &[u8; 32]) -> Result<Generation, Denied> {
        let now = self.now;
        let active = self.active(expected)?;
        let version = active.signing.rotate(secret)?;
        active.last_seen = now;
        Ok(version)
    }

    /// Use a strictly increasing, server-assigned delivery sequence per binding.
    /// A new delivery closes all older sequences. Retrying requires identical
    /// bytes and a fresh DNS check. Dropping an attempt still spends its slot.
    pub fn attempt(
        self,
        expected: Generation,
        sequence: u64,
        payload: &[u8],
        dns: Resolution<'_>,
    ) -> Result<Attempt<'g>, Denied> {
        let policy = self.live.policy;
        let now = self.now;
        if sequence == 0 || payload.is_empty() || payload.len() > policy.max_payload_bytes {
            return Err(Denied);
        }
        let active = self.active(expected)?;
        active.endpoint.check_resolution(dns)?;
        let digest = fingerprint(payload)?;
        let attempts = match &active.last_delivery {
            Some(last) if sequence < last.sequence => return Err(Denied),
            Some(last) if sequence == last.sequence => {
                if digest != last.digest {
                    return Err(Denied);
                }
                last.attempts.checked_add(1).ok_or(Denied)?
            }
            _ => 1,
        };
        if attempts > policy.max_attempts {
            return Err(Denied);
        }
        let mut body = Vec::new();
        body.try_reserve_exact(payload.len()).map_err(|_| Denied)?;
        body.extend_from_slice(payload);
        let signature = active.signing.sign(now, &body)?;
        active.last_delivery = Some(Delivery {
            sequence,
            digest,
            attempts,
        });
        active.last_seen = now;
        Ok(Attempt {
            endpoint: &active.endpoint,
            body,
            signature,
        })
    }
}

/// Opaque, single-use POST. The guard stays borrowed until completion or drop.
pub struct Attempt<'g> {
    endpoint: &'g Arc<Endpoint>,
    body: Vec<u8>,
    signature: reqwest::header::HeaderValue,
}

// No fallback to the system resolver. The original URL controls Host and TLS.
impl reqwest::dns::Resolve for Endpoint {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let matches = self.url.host_str() == Some(name.as_str());
        let peer = self.peer;
        Box::pin(async move {
            if !matches {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            Ok(Box::new(std::iter::once(peer)) as reqwest::dns::Addrs)
        })
    }
}

impl Attempt<'_> {
    /// Consume the attempt without exposing response content or following a
    /// redirect. The caller must obtain new admission for any subsequent send.
    pub async fn send(self) -> Result<(), Denied> {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(5))
            .dns_resolver(Arc::clone(self.endpoint))
            .build()
            .map_err(|_| Denied)?;
        let response = client
            .post(self.endpoint.url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-Webhook-Signature", self.signature)
            .body(self.body)
            .send()
            .await
            .map_err(|_| Denied)?;
        if !response.status().is_success() {
            return Err(Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://hooks.example.test/events";
    const KEY: &[u8; 32] = &[b'k'; 32];
    const VERSION: Generation = Generation(1);
    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
    const DNS: Resolution<'static> = Resolution {
        host: "hooks.example.test",
        answers: &[IP],
        pinned: IP,
    };
    const POLICY: Policy<'static> = Policy {
        extra_https_ports: &[],
        max_attempts: 2,
        max_payload_bytes: 8,
    };

    fn principal() -> Principal {
        Principal {
            owner: ActorId::new(3).unwrap(),
            generation: Generation(4),
            in_tenant: true,
            guest: false,
            impersonating: false,
            agent_backed: false,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 1,
                owner: principal().owner,
                agent_id: 7,
                generation: Generation(9),
            },
            owner_generation: principal().generation,
            authorized: true,
            enabled: true,
            revoked: false,
            policy: POLICY,
        }
    }

    fn registered() -> AgentWebhookEgressGuard {
        let mut guard = AgentWebhookEgressGuard::new(1).unwrap();
        let access = guard.check(principal(), live(), 1).unwrap();
        assert_eq!(access.register(URL, DNS, KEY), Ok(VERSION));
        guard
    }

    #[test]
    fn only_current_direct_owner_in_sealed_tenant_is_eligible() {
        assert!(AgentWebhookEgressGuard::new(0).is_err());
        let mut guard = registered();
        for user in [
            Principal {
                in_tenant: false,
                ..principal()
            },
            Principal {
                owner: ActorId::new(2).unwrap(),
                ..principal()
            },
            Principal {
                generation: Generation(0),
                ..principal()
            },
            Principal {
                generation: Generation(5),
                ..principal()
            },
            Principal {
                guest: true,
                ..principal()
            },
            Principal {
                impersonating: true,
                ..principal()
            },
            Principal {
                agent_backed: true,
                ..principal()
            },
        ] {
            assert!(guard.check(user, live(), 10).is_err());
        }
        let binding = live().binding;
        for invalid in [
            Binding {
                tenant_id: 2,
                ..binding
            },
            Binding {
                agent_id: 0,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            assert!(guard
                .check(
                    principal(),
                    Live {
                        binding: invalid,
                        ..live()
                    },
                    1
                )
                .is_err());
        }
        for invalid in [
            Live {
                authorized: false,
                ..live()
            },
            Live {
                owner_generation: Generation(0),
                ..live()
            },
        ] {
            assert!(guard.check(principal(), invalid, 1).is_err());
        }
        assert!(guard.check(principal(), live(), 1).is_ok());
    }

    #[test]
    fn url_validation_precedes_normalization_and_requires_explicit_port_grants() {
        for raw in [
            "http://hooks.example.test",
            "https:hooks.example.test",
            "https:///hooks.example.test",
            "https://@hooks.example.test",
            "https://a:b@hooks.example.test",
            "https://hooks.example.test/#",
            "https://hooks.example.test:8443",
            "https://hooks.example.test:",
            "https://hooks.example.test:0",
            "https://hooks.example.test\\path",
            "https://hooks.example.test/\n",
            "https://hooks.example.test/\u{115f}",
            "https://hooks.example.test/\u{e0100}",
            "https://hooks.example.test/\u{202e}",
            "https://hooks.example.test/\u{0085}",
            "https://hooks%2eexample.test",
        ] {
            assert!(Endpoint::parse(raw, DNS, POLICY).is_err());
        }
        let long = format!("{URL}{}", "x".repeat(MAX_URL_BYTES));
        assert!(Endpoint::parse(&long, DNS, POLICY).is_err());
        assert!(Endpoint::parse("https://hooks.example.test:443/", DNS, POLICY).is_ok());
        let policy = Policy {
            extra_https_ports: &[8443],
            ..POLICY
        };
        let mut guard = AgentWebhookEgressGuard::new(1).unwrap();
        guard
            .check(principal(), Live { policy, ..live() }, 1)
            .unwrap()
            .register("https://hooks.example.test:8443", DNS, KEY)
            .unwrap();
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, b"{}", DNS)
            .is_err());
    }

    #[test]
    fn literal_hosts_cannot_substitute_a_different_answer() {
        for raw in [
            "https://127.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::1]/",
            "https://169.254.169.254/",
            "https://localhost/",
            "https://metadata.google.internal/",
            "https://a.localhost/",
            "https://a..test/",
        ] {
            let url = Url::parse(raw).unwrap();
            let dns = Resolution {
                host: url.host_str().unwrap(),
                ..DNS
            };
            assert!(Endpoint::parse(raw, dns, POLICY).is_err());
        }
        let dns = Resolution {
            host: "8.8.8.8",
            ..DNS
        };
        assert!(Endpoint::parse("https://8.8.8.8/", dns, POLICY).is_ok());
        assert!(Endpoint::parse(
            "https://8.8.8.8/",
            Resolution {
                answers: &[IP, IP],
                ..dns
            },
            POLICY
        )
        .is_err());
    }

    #[test]
    fn any_unsafe_answer_denies_the_whole_set_even_on_retry() {
        let mut guard = registered();
        guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, b"{}", DNS)
            .unwrap();
        for raw in [
            "0.0.0.0",
            "10.0.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "168.63.129.16",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::1",
            "2002:7f00:1::1",
            "2001:db8::1",
        ] {
            let ip = raw.parse().unwrap();
            for answers in [[IP, ip], [ip, IP]] {
                let dns = Resolution {
                    answers: &answers,
                    ..DNS
                };
                assert!(Endpoint::parse(URL, dns, POLICY).is_err());
                assert!(guard
                    .check(principal(), live(), 2)
                    .unwrap()
                    .attempt(VERSION, 1, b"{}", dns)
                    .is_err());
            }
        }
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, b"{}", DNS)
            .is_ok());
    }

    #[tokio::test]
    async fn pin_is_canonical_and_cannot_be_rebound() {
        use reqwest::dns::Resolve;
        let other = "2606:4700:4700::1111".parse().unwrap();
        let mapped = "::ffff:8.8.8.8".parse().unwrap();
        let answers = [other, mapped];
        let dns = Resolution {
            answers: &answers,
            pinned: mapped,
            ..DNS
        };
        let endpoint = Endpoint::parse(URL, dns, POLICY).unwrap();
        assert!(endpoint.check_resolution(DNS).is_ok());
        for changed in [
            Resolution {
                answers: &[],
                ..DNS
            },
            Resolution {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..DNS
            },
            Resolution {
                host: "other.example.test",
                ..DNS
            },
            Resolution {
                answers: &[other],
                ..DNS
            },
            Resolution {
                pinned: other,
                ..dns
            },
        ] {
            assert!(endpoint.check_resolution(changed).is_err());
        }
        assert!(endpoint
            .resolve("other.example.test".parse().unwrap())
            .await
            .is_err());
        let mut resolved = endpoint.resolve(DNS.host.parse().unwrap()).await.unwrap();
        assert!(resolved.next() == Some(SocketAddr::new(IP, 443)));
        assert!(resolved.next().is_none());
    }

    #[test]
    fn key_history_and_attempt_limits_fail_closed_at_their_boundaries() {
        let mut guard = registered();
        let mut version = VERSION;
        for byte in 2..=MAX_KEY_VERSIONS as u8 {
            version = guard
                .check(principal(), live(), 1)
                .unwrap()
                .rotate(version, &[byte; 32])
                .unwrap();
        }
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .rotate(version, &[99; 32])
            .is_err());
        let policy = Policy {
            max_attempts: MAX_ATTEMPTS,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            ..POLICY
        };
        let live = Live { policy, ..live() };
        let body = vec![0; MAX_PAYLOAD_BYTES];
        for _ in 0..MAX_ATTEMPTS {
            assert!(guard
                .check(principal(), live, 1)
                .unwrap()
                .attempt(version, u64::MAX, &body, DNS)
                .is_ok());
        }
        assert!(guard
            .check(principal(), live, 1)
            .unwrap()
            .attempt(version, u64::MAX, &body, DNS)
            .is_err());
    }

    #[test]
    fn rotation_is_immediate_and_does_not_reset_attempts() {
        assert!(SigningKey::new(&[0; 32]).is_err());
        assert!(nonzero([0; 32]).is_err());
        let mut guard = registered();
        let now = 1_700_000_000;
        let first = guard
            .check(principal(), live(), now)
            .unwrap()
            .attempt(VERSION, 7, b"{}", DNS)
            .unwrap();
        // Independently computed HMAC-SHA256 over the v1 timestamp and exact body.
        let expected =
            "v1,t=1700000000,sig=0b3b35525c10b3757ffa78df69037021fc3168d8390a51a4fcb4a8d56a25b557";
        assert!(first.signature == expected);
        assert!(first.signature.is_sensitive());
        assert!(!format!("{:?}", first.signature).contains("sig="));
        assert_eq!(format!("{Denied:?}"), "Denied");
        for (version, key) in [
            (VERSION, &[0; 32]),
            (VERSION, KEY),
            (Generation(0), &[1; 32]),
        ] {
            assert!(guard
                .check(principal(), live(), now + 1)
                .unwrap()
                .rotate(version, key)
                .is_err());
        }
        let next = guard
            .check(principal(), live(), now)
            .unwrap()
            .rotate(VERSION, &[2; 32])
            .unwrap();
        assert_eq!(next, Generation(2));
        assert!(guard
            .check(principal(), live(), now)
            .unwrap()
            .rotate(next, KEY)
            .is_err());
        assert!(guard
            .check(principal(), live(), now)
            .unwrap()
            .attempt(VERSION, 7, b"{}", DNS)
            .is_err());
        let second = guard
            .check(principal(), live(), now)
            .unwrap()
            .attempt(next, 7, b"{}", DNS)
            .unwrap();
        assert!(second.signature != expected);
        assert!(guard
            .check(principal(), live(), now)
            .unwrap()
            .attempt(next, 7, b"{}", DNS)
            .is_err());
    }

    #[test]
    fn bad_clocks_invalid_limits_and_denials_do_not_spend_or_advance() {
        let mut guard = registered();
        for now in [-1, 0, (i64::MAX - DAY_MS) / 1000 + 1, i64::MAX] {
            assert!(guard
                .check(principal(), live(), now)
                .and_then(|a| a.attempt(VERSION, 1, b"{}", DNS))
                .is_err());
        }
        for policy in [
            Policy {
                max_attempts: 0,
                ..POLICY
            },
            Policy {
                max_attempts: MAX_ATTEMPTS + 1,
                ..POLICY
            },
            Policy {
                max_payload_bytes: 0,
                ..POLICY
            },
            Policy {
                max_payload_bytes: MAX_PAYLOAD_BYTES + 1,
                ..POLICY
            },
            Policy {
                extra_https_ports: &[0],
                ..POLICY
            },
            Policy {
                extra_https_ports: &[8443; MAX_EXTRA_PORTS + 1],
                ..POLICY
            },
        ] {
            assert!(guard
                .check(principal(), Live { policy, ..live() }, 2)
                .is_err());
        }
        for (seq, bytes) in [(0, &b"x"[..]), (1, b""), (1, b"123456789")] {
            assert!(guard
                .check(principal(), live(), 2)
                .unwrap()
                .attempt(VERSION, seq, bytes, DNS)
                .is_err());
        }
        let payload = b"12345678";
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, payload, DNS)
            .is_ok());
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, b"changed", DNS)
            .is_err());
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, payload, DNS)
            .is_ok());
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .register(URL, DNS, KEY)
            .is_err());
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, payload, DNS)
            .is_err());
        assert!(guard
            .check(principal(), live(), 2)
            .unwrap()
            .attempt(VERSION, 2, payload, DNS)
            .is_ok());
        assert!(guard
            .check(principal(), live(), 2)
            .unwrap()
            .attempt(VERSION, 1, payload, DNS)
            .is_err());
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .rotate(VERSION, &[9; 32])
            .is_err());
    }

    #[test]
    fn revocation_without_a_session_prevents_first_registration() {
        let mut guard = AgentWebhookEgressGuard::new(1).unwrap();
        let revoked = Live {
            revoked: true,
            ..live()
        };
        assert!(guard.observe(revoked).is_err());
        assert!(guard.observe(revoked).is_err());
        assert_eq!(guard.terminal.len(), 1);
        assert!(guard.check(principal(), live(), 1).is_err());
    }

    #[test]
    fn matching_terminal_evidence_always_latches_and_cannot_be_reopened() {
        for now in [-1, 0, i64::MAX] {
            for revoked in [true, false] {
                let mut guard = registered();
                let terminal = Live {
                    enabled: revoked,
                    revoked,
                    authorized: false,
                    owner_generation: Generation(0),
                    policy: Policy {
                        max_attempts: 0,
                        ..POLICY
                    },
                    ..live()
                };
                assert!(guard.check(principal(), terminal, now).is_err());
                assert!(guard.check(principal(), live(), 1).is_err());
                assert!(guard.active.is_empty());
                assert!(guard.terminal.contains(&live().binding));
            }
        }
    }

    #[test]
    fn foreign_fences_do_not_affect_the_current_binding_and_tombstones_count_toward_cap() {
        let mut guard = registered();
        let mut foreign = Live {
            revoked: true,
            ..live()
        };
        foreign.binding.tenant_id = 2;
        assert!(guard.check(principal(), foreign, -1).is_err());
        assert!(guard.terminal.is_empty());
        foreign.binding.tenant_id = 1;
        for generation in 10..(10 + MAX_TENANT_BINDINGS as u64) {
            foreign.binding.generation = Generation(generation);
            assert!(guard.check(principal(), foreign, -1).is_err());
        }
        assert_eq!(guard.terminal.len(), MAX_TENANT_BINDINGS - 1);
        let other = Live {
            revoked: false,
            ..foreign
        };
        assert!(guard
            .check(principal(), other, 1)
            .and_then(|a| a.register(URL, DNS, KEY))
            .is_err());
        assert!(guard
            .check(principal(), live(), 1)
            .unwrap()
            .attempt(VERSION, 1, b"{}", DNS)
            .is_ok());
        assert!(guard
            .check(
                principal(),
                Live {
                    enabled: false,
                    ..live()
                },
                -1
            )
            .is_err());
        assert!(guard.check(principal(), live(), 1).is_err());
        assert_eq!(guard.terminal.len(), MAX_TENANT_BINDINGS);
        assert!(guard.active.is_empty());
    }
}
