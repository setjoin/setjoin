//! Process-local agent webhook v2. Serialize one trusted roster per tenant.
//! Restore key versions, stops, clocks and spent nonces before use across
//! restarts or replicas. No worker, network request or route is installed.
//!
//! Supply server-owned registrations, current authority, Unix seconds and
//! complete DNS answers. Dispatch only the exact signed bytes to the pinned
//! peer with normal TLS host checks, no proxies, redirects or DNS fallback.
//! Signing and verification each spend a nonce on their respective side.
//! Never log inputs, headers, keys or transport errors.
#![forbid(unsafe_code)]

pub use crate::agent_webhook_egress_guard::{
    Resolution, MAX_DNS_ANSWERS, MAX_KEY_VERSIONS, MAX_PAYLOAD_BYTES, MAX_TENANT_BINDINGS,
    MAX_URL_BYTES,
};
use reqwest::header::HeaderValue;
use ring::hmac;
use setjoin_authz::{principals::UserPrincipal, ssrf};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use url::{Host, Url};

pub const MAX_ACTIVE_KEYS: usize = 2;
pub const MAX_SKEW_SECONDS: i64 = 300;
pub const MAX_NONCES_PER_WEBHOOK: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub agent_id: i64,
    pub webhook_id: i64,
    pub generation: Generation,
}

impl Binding {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || self.agent_id <= 0
            || self.webhook_id <= 0
            || self.generation == Generation(0)
        {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_skew_seconds: i64,
    pub max_active_keys: usize,
    pub max_payload_bytes: usize,
}

impl Policy {
    fn within(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_skew_seconds).contains(&self.max_skew_seconds)
            || !(1..=ceiling.max_active_keys).contains(&self.max_active_keys)
            || !(1..=ceiling.max_payload_bytes).contains(&self.max_payload_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// One immutable HTTPS endpoint (canonical ASCII host, port 443) and
/// dedicated random key at version 1 per incarnation.
pub struct Registration<'a> {
    pub binding: Binding,
    pub owner: ActorId,
    pub ceiling: Policy,
    pub endpoint: &'a str,
    pub secret: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    KillSwitch,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub owner_generation: Generation,
    /// Current account, grant lifetime and effective outbound webhook scope.
    pub eligible: bool,
    pub fence: Option<Fence>,
    pub policy: Policy,
}

/// Exact delivery bytes. Use a fresh random nonce per send, including retries.
#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    pub endpoint: &'a str,
    pub dns: Resolution<'a>,
    pub key_version: Generation,
    pub timestamp: i64,
    pub nonce: [u8; 32],
    pub payload: &'a [u8],
}

/// Internal classifications only. Return a uniform denial to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Fenced(Fence),
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Destination,
    InvalidPayload,
    InvalidKey,
    OverlapActive,
    InvalidSignature,
    Replay,
    Capacity,
}

// This projection is private so callers cannot self-assert tenancy or identity.
#[derive(Clone, Copy)]
struct Caller {
    owner: ActorId,
    generation: Generation,
    in_tenant: bool,
    guest: bool,
    impersonating: bool,
    agent_backed: bool,
}

impl Caller {
    fn require_direct_user(self, owner: ActorId, live: Live) -> Result<(), Denial> {
        if !self.in_tenant
            || self.owner != owner
            || self.generation == Generation(0)
            || self.generation != live.owner_generation
            || self.guest
            || self.impersonating
            || self.agent_backed
            || !live.eligible
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

fn pin(bytes: [u8; 32]) -> Pin {
    Pin::new(bytes.into())
}

fn fingerprint(bytes: &[u8]) -> Result<Pin, Denial> {
    let value = Pin::new(Sha256::digest(bytes));
    if value == pin([0; 32]) {
        return Err(Denial::InvalidSignature);
    }
    Ok(value)
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform virtual IP is outside the link-local metadata range.
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn valid_domain(name: &str) -> bool {
    name.contains('.')
        && ![
            ".localhost",
            ".local",
            ".internal",
            ".arpa",
            ".lan",
            ".localdomain",
        ]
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

// Require ASCII wire form, including printable ASCII in percent escapes.
// Never decode delimiters into the authority or normalize an IPv4 spelling.
struct Endpoint {
    url: Pin,
    host: Pin,
    literal: Option<IpAddr>,
}

impl Endpoint {
    fn parse(raw: &str) -> Result<Self, Denial> {
        use Denial::Destination;
        if raw.len() > MAX_URL_BYTES
            || !raw.bytes().all(|b| b.is_ascii_graphic())
            || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
        {
            return Err(Destination);
        }
        let rest = raw.strip_prefix("https://").ok_or(Destination)?;
        let authority = rest.split(['/', '?']).next().ok_or(Destination)?;
        let host = authority.strip_suffix(":443").unwrap_or(authority);
        if host.is_empty() || host.len() > 253 || host.contains(['%', '@']) {
            return Err(Destination);
        }
        for part in rest.split('%').skip(1) {
            let pair = part.get(..2).ok_or(Destination)?;
            if !pair.bytes().all(|b| b.is_ascii_hexdigit())
                || !matches!(u8::from_str_radix(pair, 16), Ok(0x20..=0x5b | 0x5d..=0x7e))
            {
                return Err(Destination);
            }
        }
        let url = Url::parse(raw).map_err(|_| Destination)?;
        let target = rest.strip_prefix(authority).ok_or(Destination)?;
        let path = target.split('?').next().ok_or(Destination)?;
        if url.host_str() != Some(host)
            || url.port_or_known_default() != Some(443)
            || url.as_str().len() > MAX_URL_BYTES
            || (!path.is_empty() && url.path() != path)
            || url.query() != target.split_once('?').map(|(_, query)| query)
        {
            return Err(Destination);
        }
        let literal = match Host::parse(host).map_err(|_| Destination)? {
            Host::Domain(name) if valid_domain(&name) => None,
            Host::Ipv4(ip) if host.parse::<Ipv4Addr>() == Ok(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            _ => return Err(Destination),
        };
        if literal.is_some_and(|ip| !public(ip)) {
            return Err(Destination);
        }
        Ok(Self {
            url: fingerprint(raw.as_bytes())?,
            host: fingerprint(host.as_bytes())?,
            literal,
        })
    }

    fn check(&self, raw: &str, dns: Resolution<'_>) -> Result<(), Denial> {
        let peer = dns.pinned.to_canonical();
        if raw.len() > MAX_URL_BYTES
            || dns.host.len() > 253
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || self.url != fingerprint(raw.as_bytes())?
            || self.host != fingerprint(dns.host.as_bytes())?
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.iter().any(|ip| ip.to_canonical() == peer)
            || self
                .literal
                .is_some_and(|ip| dns.answers.len() != 1 || ip != peer)
        {
            return Err(Denial::Destination);
        }
        Ok(())
    }
}

struct Key {
    version: Generation,
    mac: hmac::Key,
    since: i64,
}

impl Key {
    fn new(version: Generation, secret: &[u8; 32], since: i64) -> Result<(Self, Pin), Denial> {
        if version == Generation(0) || pin(*secret) == pin([0; 32]) {
            return Err(Denial::InvalidKey);
        }
        let key = Self {
            version,
            mac: hmac::Key::new(hmac::HMAC_SHA256, secret),
            since,
        };
        Ok((key, fingerprint(secret)?))
    }

    // Domain separator, fixed-width big-endian fields, URL SHA-256,
    // fixed-width nonce and the complete unmodified body, in that order.
    fn tag(&self, binding: Binding, url: &Pin, delivery: Delivery<'_>) -> Result<Pin, Denial> {
        let mut mac = hmac::Context::with_key(&self.mac);
        mac.update(b"setjoin-agent-webhook-v2\0");
        mac.update(&binding.tenant_id.to_be_bytes());
        mac.update(&binding.agent_id.to_be_bytes());
        mac.update(&binding.webhook_id.to_be_bytes());
        mac.update(&binding.generation.0.to_be_bytes());
        mac.update(&self.version.0.to_be_bytes());
        mac.update(&delivery.timestamp.to_be_bytes());
        mac.update(&url.clone().into_bytes());
        mac.update(&delivery.nonce);
        mac.update(delivery.payload);
        let tag = pin(mac
            .sign()
            .as_ref()
            .try_into()
            .map_err(|_| Denial::InvalidSignature)?);
        if tag == pin([0; 32]) {
            return Err(Denial::InvalidSignature);
        }
        Ok(tag)
    }
}

struct Previous {
    key: Key,
    until: i64,
}

struct Keys {
    current: Key,
    previous: Option<Previous>,
    history: Vec<Pin>,
}

struct Spent {
    nonce: Pin,
    until: i64,
}

#[derive(Default)]
struct ReplayCache {
    spent: Vec<Spent>,
    sealed_until: Option<i64>,
}

impl ReplayCache {
    fn consume(&mut self, proof: Spent, now: i64) -> Result<(), Denial> {
        self.spent.retain(|entry| now < entry.until);
        if self.sealed_until.is_some_and(|until| now < until) {
            return Err(Denial::Replay);
        }
        // Only an authentic duplicate trips the seal. A retry cannot refresh
        // it, even with a different timestamp, key version or payload.
        self.sealed_until = self
            .spent
            .iter()
            .filter(|entry| entry.nonce == proof.nonce)
            .map(|entry| entry.until)
            .max();
        if self.sealed_until.is_some() {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_NONCES_PER_WEBHOOK {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(proof);
        Ok(())
    }
}

struct Slot {
    binding: Binding,
    owner: ActorId,
    ceiling: Policy,
    endpoint: Endpoint,
    keys: Option<Keys>,
    fence: Option<Fence>,
    last_now: i64,
    replay: ReplayCache,
}

pub struct AgentWebhookSignPinGuard {
    tenant_id: i64,
    slots: Vec<Slot>,
}

/// Single-use access to exactly one registered webhook.
pub struct Admission<'a> {
    slot: &'a mut Slot,
    policy: Policy,
    now: i64,
}

impl AgentWebhookSignPinGuard {
    /// Pin the trusted roster up front. Traffic cannot create slots, displace
    /// another webhook's replay records or exhaust room for revocations.
    pub fn new(tenant_id: i64, roster: &[Registration<'_>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        let mut slots: Vec<Slot> = Vec::new();
        slots
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for registration in roster {
            let binding = registration.binding;
            binding.validate(tenant_id)?;
            if slots.iter().any(|s| {
                s.binding.agent_id == binding.agent_id && s.binding.webhook_id == binding.webhook_id
            }) {
                return Err(Denial::WrongBinding);
            }
            registration.ceiling.within(Policy {
                max_skew_seconds: MAX_SKEW_SECONDS,
                max_active_keys: MAX_ACTIVE_KEYS,
                max_payload_bytes: MAX_PAYLOAD_BYTES,
            })?;
            let endpoint = Endpoint::parse(registration.endpoint)?;
            let (current, first) = Key::new(Generation(1), registration.secret, 0)?;
            let mut history = Vec::new();
            history.try_reserve(1).map_err(|_| Denial::Capacity)?;
            history.push(first);
            slots.push(Slot {
                binding,
                owner: registration.owner,
                ceiling: registration.ceiling,
                endpoint,
                keys: Some(Keys {
                    current,
                    previous: None,
                    history,
                }),
                fence: None,
                last_now: 0,
                replay: ReplayCache::default(),
            });
        }
        Ok(Self { tenant_id, slots })
    }

    /// Clockless trusted evidence. Only an exact binding can set or read its
    /// stop. A successful observation confers no authority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        self.observe_slot(live).map(|_| ())
    }

    fn observe_slot(&mut self, live: Live) -> Result<&mut Slot, Denial> {
        live.binding.validate(self.tenant_id)?;
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.binding == live.binding)
            .ok_or(Denial::WrongBinding)?;
        if let Some(fence) = live.fence {
            slot.fence.get_or_insert(fence);
            slot.keys = None;
        }
        if let Some(fence) = slot.fence {
            return Err(Denial::Fenced(fence));
        }
        Ok(slot)
    }

    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        now: i64,
    ) -> Result<Admission<'_>, Denial> {
        let tenant_id = self.tenant_id;
        self.check(
            || Caller {
                owner: user.user(),
                generation: user.generation(),
                in_tenant: user.domain_id() == Some(tenant_id),
                guest: user.is_guest(),
                impersonating: user.impersonator().is_some(),
                agent_backed: user.agent_grant_id().is_some(),
            },
            live,
            now,
        )
    }

    fn check(
        &mut self,
        caller: impl FnOnce() -> Caller,
        live: Live,
        now: i64,
    ) -> Result<Admission<'_>, Denial> {
        let slot = self.observe_slot(live)?;
        caller().require_direct_user(slot.owner, live)?;
        live.policy.within(slot.ceiling)?;
        // Include the future edge and its full inclusive replay lifetime.
        if now < 0
            || now < slot.last_now
            || now
                .checked_add(MAX_SKEW_SECONDS)
                .and_then(|future| future.checked_add(MAX_SKEW_SECONDS))
                .and_then(|end| end.checked_add(1))
                .is_none()
        {
            return Err(Denial::InvalidTime);
        }
        Ok(Admission {
            slot,
            policy: live.policy,
            now,
        })
    }
}

impl Admission<'_> {
    /// Cut over signing immediately. Retain at most one verify-only key for
    /// the requested grace period, with an exclusive deadline. Zero cuts off
    /// all older keys, including an outstanding overlap.
    pub fn rotate(
        self,
        expected: Generation,
        secret: &[u8; 32],
        overlap_seconds: i64,
    ) -> Result<Generation, Denial> {
        if expected == Generation(0) {
            return Err(Denial::InvalidKey);
        }
        if !(0..=self.policy.max_skew_seconds).contains(&overlap_seconds)
            || (overlap_seconds > 0 && self.policy.max_active_keys < 2)
        {
            return Err(Denial::InvalidPolicy);
        }
        let until = self
            .now
            .checked_add(overlap_seconds)
            .ok_or(Denial::InvalidTime)?;
        let version = Generation(expected.0.checked_add(1).ok_or(Denial::InvalidKey)?);
        let (next, digest) = Key::new(version, secret, self.now)?;
        let keys = self.slot.keys.as_mut().ok_or(Denial::InvalidKey)?;
        if keys.current.version != expected {
            return Err(Denial::InvalidKey);
        }
        if overlap_seconds > 0 && keys.previous.as_ref().is_some_and(|p| self.now < p.until) {
            return Err(Denial::OverlapActive);
        }
        if keys
            .history
            .iter()
            .fold(false, |seen, old| seen | (*old == digest))
        {
            return Err(Denial::InvalidKey);
        }
        if keys.history.len() >= MAX_KEY_VERSIONS {
            return Err(Denial::Capacity);
        }
        keys.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        keys.history.push(digest);
        let key = std::mem::replace(&mut keys.current, next);
        keys.previous = (overlap_seconds > 0).then_some(Previous { key, until });
        self.slot.last_now = self.now;
        Ok(version)
    }

    fn prepare(&mut self, delivery: Delivery<'_>, signing: bool) -> Result<(Pin, Spent), Denial> {
        if delivery.key_version == Generation(0) || pin(delivery.nonce) == pin([0; 32]) {
            return Err(Denial::InvalidSignature);
        }
        if delivery.timestamp < 0 || (signing && delivery.timestamp != self.now) {
            return Err(Denial::InvalidTime);
        }
        // Retain through the immutable ceiling, even if live skew later widens.
        let until = delivery
            .timestamp
            .checked_add(self.slot.ceiling.max_skew_seconds)
            .and_then(|last| last.checked_add(1))
            .ok_or(Denial::InvalidTime)?;
        if delivery.payload.is_empty() || delivery.payload.len() > self.policy.max_payload_bytes {
            return Err(Denial::InvalidPayload);
        }
        self.slot.endpoint.check(delivery.endpoint, delivery.dns)?;
        // Remember an expired proof's observation time so clock rollback
        // cannot resurrect it or a retired key.
        let keys = self.slot.keys.as_mut().ok_or(Denial::InvalidKey)?;
        self.slot.last_now = self.now;
        if self.policy.max_active_keys == 1
            || keys.previous.as_ref().is_some_and(|p| self.now >= p.until)
        {
            keys.previous = None;
        }
        if self.now.abs_diff(delivery.timestamp) > self.policy.max_skew_seconds.unsigned_abs() {
            return Err(Denial::InvalidTime);
        }
        let key = if delivery.key_version == keys.current.version {
            &keys.current
        } else {
            &keys
                .previous
                .as_ref()
                .filter(|p| {
                    !signing
                        && p.key.version == delivery.key_version
                        && delivery.timestamp <= keys.current.since
                })
                .ok_or(Denial::InvalidSignature)?
                .key
        };
        if delivery.timestamp < key.since {
            return Err(Denial::InvalidTime);
        }
        let tag = key.tag(self.slot.binding, &self.slot.endpoint.url, delivery)?;
        Ok((
            tag,
            Spent {
                nonce: fingerprint(&delivery.nonce)?,
                until,
            },
        ))
    }

    /// Spend before transport. Pass the sensitive v2 header directly to the
    /// trusted sender. Failed deliveries must use a fresh nonce on retry.
    pub fn sign(mut self, delivery: Delivery<'_>) -> Result<HeaderValue, Denial> {
        let (tag, proof) = self.prepare(delivery, true)?;
        let mut text = String::new();
        // Two decimal 64-bit fields, two 32-byte hex fields and separators.
        text.try_reserve_exact(192).map_err(|_| Denial::Capacity)?;
        write!(
            &mut text,
            "v2,k={},t={},n=",
            delivery.key_version.0, delivery.timestamp
        )
        .map_err(|_| Denial::InvalidSignature)?;
        for byte in delivery.nonce {
            write!(&mut text, "{byte:02x}").map_err(|_| Denial::InvalidSignature)?;
        }
        text.push_str(",sig=");
        for byte in tag.into_bytes() {
            write!(&mut text, "{byte:02x}").map_err(|_| Denial::InvalidSignature)?;
        }
        let mut header =
            HeaderValue::from_bytes(text.as_bytes()).map_err(|_| Denial::InvalidSignature)?;
        header.set_sensitive(true);
        self.slot.replay.consume(proof, self.now)?;
        Ok(header)
    }

    /// Verify the complete decoded v2 tag and consume the authenticated nonce
    /// once. Reject duplicate or ambiguous header fields at the wire boundary.
    pub fn verify(mut self, delivery: Delivery<'_>, tag: &[u8; 32]) -> Result<(), Denial> {
        let (expected, proof) = self.prepare(delivery, false)?;
        let presented = pin(*tag);
        if (presented == pin([0; 32])) | (presented != expected) {
            return Err(Denial::InvalidSignature);
        }
        self.slot.replay.consume(proof, self.now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::Digest as WireDigest;

    const URL: &str = "https://hooks.example.test/events";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const DNS: Resolution<'static> = Resolution {
        host: "hooks.example.test",
        answers: &[IP],
        pinned: IP,
    };
    const BINDING: Binding = Binding {
        tenant_id: 1,
        agent_id: 2,
        webhook_id: 3,
        generation: Generation(4),
    };
    const OTHER: Binding = Binding {
        webhook_id: 5,
        ..BINDING
    };
    const POLICY: Policy = Policy {
        max_skew_seconds: 300,
        max_active_keys: 2,
        max_payload_bytes: 8,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        owner_generation: Generation(9),
        eligible: true,
        fence: None,
        policy: POLICY,
    };
    const FIRST: Generation = Generation(1);
    const SECOND: Generation = Generation(2);
    const DELIVERY: Delivery<'static> = Delivery {
        endpoint: URL,
        dns: DNS,
        key_version: FIRST,
        timestamp: 1000,
        nonce: [7; 32],
        payload: b"{}",
    };
    const KEY: &[u8; 32] = &[11; 32];
    const NEXT: &[u8; 32] = &[12; 32];

    fn caller() -> Caller {
        Caller {
            owner: ActorId::new(8).unwrap(),
            generation: LIVE.owner_generation,
            in_tenant: true,
            guest: false,
            impersonating: false,
            agent_backed: false,
        }
    }

    fn registration(binding: Binding) -> Registration<'static> {
        Registration {
            binding,
            owner: caller().owner,
            ceiling: POLICY,
            endpoint: URL,
            secret: KEY,
        }
    }

    fn guard() -> AgentWebhookSignPinGuard {
        AgentWebhookSignPinGuard::new(1, &[registration(BINDING), registration(OTHER)]).unwrap()
    }

    fn access(g: &mut AgentWebhookSignPinGuard, now: i64) -> Admission<'_> {
        g.check(caller, LIVE, now).unwrap()
    }

    fn tag_for(delivery: Delivery<'_>) -> [u8; 32] {
        let secret = if delivery.key_version == FIRST {
            KEY
        } else {
            NEXT
        };
        let (key, _) = Key::new(delivery.key_version, secret, 0).unwrap();
        key.tag(BINDING, &fingerprint(URL.as_bytes()).unwrap(), delivery)
            .unwrap()
            .into_bytes()
            .into()
    }

    #[test]
    fn independent_v2_vector_and_sensitive_sender_header() {
        // Independently generated HMAC-SHA256 for the complete fixed-width envelope.
        let hex = "de0fdbe50ecff6bc6a60b6d4101b8fc7b6a65a65361b515403c6f49ac4d0bc7b";
        let tag = WireDigest::from_hex(hex).unwrap().0;
        let mut sender = guard();
        let header = access(&mut sender, 1000).sign(DELIVERY).unwrap();
        assert!(header.is_sensitive());
        assert!(header == format!("v2,k=1,t=1000,n={},sig={hex}", "07".repeat(32)));
        assert!(!format!("{header:?}").contains("sig="));
        assert!(matches!(
            access(&mut sender, 1000).sign(DELIVERY),
            Err(Denial::Replay)
        ));
        let mut receiver = guard();
        assert_eq!(access(&mut receiver, 1000).verify(DELIVERY, &tag), Ok(()));
        assert_eq!(
            access(&mut receiver, 1000).verify(DELIVERY, &tag),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn all_fields_are_authenticated_before_spending_or_sealing() {
        let tag = tag_for(DELIVERY);
        for binding in [
            OTHER,
            Binding {
                generation: Generation(5),
                ..BINDING
            },
            Binding {
                agent_id: 7,
                ..BINDING
            },
            Binding {
                tenant_id: 2,
                ..BINDING
            },
        ] {
            let mut g =
                AgentWebhookSignPinGuard::new(binding.tenant_id, &[registration(binding)]).unwrap();
            assert_eq!(
                g.check(caller, Live { binding, ..LIVE }, 1000)
                    .unwrap()
                    .verify(DELIVERY, &tag),
                Err(Denial::InvalidSignature)
            );
        }
        let other_url = "https://hooks.example.test/other";
        let reg = Registration {
            endpoint: other_url,
            ..registration(BINDING)
        };
        let mut g = AgentWebhookSignPinGuard::new(1, &[reg]).unwrap();
        assert_eq!(
            access(&mut g, 1000).verify(
                Delivery {
                    endpoint: other_url,
                    ..DELIVERY
                },
                &tag
            ),
            Err(Denial::InvalidSignature)
        );
        let mut g = guard();
        for changed in [
            Delivery {
                timestamp: 999,
                ..DELIVERY
            },
            Delivery {
                nonce: [8; 32],
                ..DELIVERY
            },
            Delivery {
                payload: b"{ }",
                ..DELIVERY
            },
            Delivery {
                key_version: SECOND,
                ..DELIVERY
            },
            Delivery {
                key_version: Generation(0),
                ..DELIVERY
            },
            Delivery {
                nonce: [0; 32],
                ..DELIVERY
            },
            Delivery {
                payload: b"",
                ..DELIVERY
            },
            Delivery {
                payload: b"123456789",
                ..DELIVERY
            },
            Delivery {
                endpoint: other_url,
                ..DELIVERY
            },
        ] {
            assert!(access(&mut g, 1000).verify(changed, &tag).is_err());
        }
        for invalid in [[0; 32], [1; 32]] {
            assert_eq!(
                access(&mut g, 1000).verify(DELIVERY, &invalid),
                Err(Denial::InvalidSignature)
            );
        }
        access(&mut g, 1000).verify(DELIVERY, &tag).unwrap();
        assert_eq!(
            access(&mut g, 1000).verify(DELIVERY, &[0; 32]),
            Err(Denial::InvalidSignature)
        );
        assert!(access(&mut g, 1000)
            .sign(Delivery {
                nonce: [8; 32],
                payload: b"12345678",
                ..DELIVERY
            })
            .is_ok());
    }

    #[test]
    fn stops_preempt_caller_clock_and_policy_only_for_exact_binding() {
        for fence in [Fence::KillSwitch, Fence::Revoked] {
            let mut g = guard();
            let stop = Live {
                fence: Some(fence),
                eligible: false,
                owner_generation: Generation(0),
                policy: Policy {
                    max_active_keys: 3,
                    ..POLICY
                },
                ..LIVE
            };
            let foreign = [
                Binding {
                    tenant_id: 2,
                    ..BINDING
                },
                Binding {
                    generation: Generation(0),
                    ..BINDING
                },
                Binding {
                    agent_id: 5,
                    ..BINDING
                },
                Binding {
                    webhook_id: 7,
                    ..BINDING
                },
                Binding {
                    generation: Generation(7),
                    ..BINDING
                },
            ];
            for binding in foreign {
                assert_eq!(
                    g.observe(Live { binding, ..stop }),
                    Err(Denial::WrongBinding)
                );
            }
            assert!(g.check(caller, LIVE, 0).is_ok());
            assert!(
                matches!(g.check(|| unreachable!(), stop, i64::MAX), Err(Denial::Fenced(f)) if f == fence)
            );
            assert_eq!(g.observe(LIVE), Err(Denial::Fenced(fence)));
            assert!(
                matches!(g.check(|| unreachable!(), LIVE, -1), Err(Denial::Fenced(f)) if f == fence)
            );
            assert!(g.slots[0].keys.is_none());
            for binding in foreign {
                assert_eq!(
                    g.observe(Live { binding, ..LIVE }),
                    Err(Denial::WrongBinding)
                );
            }
            let other = Live {
                binding: OTHER,
                ..LIVE
            };
            assert!(g.check(caller, other, 0).is_ok());
            assert_eq!(
                g.observe(Live {
                    binding: OTHER,
                    ..stop
                }),
                Err(Denial::Fenced(fence))
            );
            assert_eq!(g.observe(other), Err(Denial::Fenced(fence)));
        }
    }

    #[test]
    fn only_current_eligible_direct_owner_can_advance_time() {
        let mut g = guard();
        for invalid in [
            Caller {
                owner: ActorId::new(9).unwrap(),
                ..caller()
            },
            Caller {
                generation: Generation(0),
                ..caller()
            },
            Caller {
                generation: Generation(10),
                ..caller()
            },
            Caller {
                in_tenant: false,
                ..caller()
            },
            Caller {
                guest: true,
                ..caller()
            },
            Caller {
                impersonating: true,
                ..caller()
            },
            Caller {
                agent_backed: true,
                ..caller()
            },
        ] {
            assert!(matches!(
                g.check(|| invalid, LIVE, 100),
                Err(Denial::Forbidden)
            ));
        }
        for invalid in [
            Live {
                eligible: false,
                ..LIVE
            },
            Live {
                owner_generation: Generation(0),
                ..LIVE
            },
        ] {
            assert!(matches!(
                g.check(caller, invalid, 100),
                Err(Denial::Forbidden)
            ));
        }
        for policy in [
            Policy {
                max_active_keys: 0,
                ..POLICY
            },
            Policy {
                max_active_keys: 3,
                ..POLICY
            },
            Policy {
                max_payload_bytes: 0,
                ..POLICY
            },
            Policy {
                max_payload_bytes: 9,
                ..POLICY
            },
            Policy {
                max_skew_seconds: 0,
                ..POLICY
            },
            Policy {
                max_skew_seconds: 301,
                ..POLICY
            },
        ] {
            assert!(matches!(
                g.check(caller, Live { policy, ..LIVE }, 100),
                Err(Denial::InvalidPolicy)
            ));
        }
        for now in [-1, i64::MAX - 600, i64::MAX] {
            assert!(matches!(
                g.check(caller, LIVE, now),
                Err(Denial::InvalidTime)
            ));
        }
        assert!(g.check(caller, LIVE, 0).is_ok());
    }

    #[test]
    fn roster_caps_and_invalid_registrations_fail_closed() {
        assert!(AgentWebhookSignPinGuard::new(0, &[registration(BINDING)]).is_err());
        assert!(AgentWebhookSignPinGuard::new(1, &[]).is_err());
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                agent_id: 0,
                ..BINDING
            },
            Binding {
                webhook_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(AgentWebhookSignPinGuard::new(1, &[registration(binding)]).is_err());
        }
        let duplicate = Binding {
            generation: Generation(8),
            ..BINDING
        };
        assert!(AgentWebhookSignPinGuard::new(
            1,
            &[registration(BINDING), registration(duplicate)]
        )
        .is_err());
        for invalid in [
            Registration {
                secret: &[0; 32],
                ..registration(BINDING)
            },
            Registration {
                ceiling: Policy {
                    max_skew_seconds: 301,
                    ..POLICY
                },
                ..registration(BINDING)
            },
            Registration {
                ceiling: Policy {
                    max_active_keys: 3,
                    ..POLICY
                },
                ..registration(BINDING)
            },
        ] {
            assert!(AgentWebhookSignPinGuard::new(1, &[invalid]).is_err());
        }
        let mut roster: Vec<_> = (1..=MAX_TENANT_BINDINGS as i64)
            .map(|id| {
                registration(Binding {
                    webhook_id: id,
                    ..BINDING
                })
            })
            .collect();
        assert!(AgentWebhookSignPinGuard::new(1, &roster).is_ok());
        roster.push(registration(OTHER));
        assert!(matches!(
            AgentWebhookSignPinGuard::new(1, &roster),
            Err(Denial::Capacity)
        ));
    }

    #[test]
    fn https_and_resolution_reject_aliases_and_any_unsafe_answer() {
        for raw in [
            "http://hooks.example.test/",
            "https:///hooks.example.test/",
            "https://@hooks.example.test/",
            "https://hooks.example.test:8443/",
            "https://hooks.example.test/#",
            "https://hooks%2eexample.test/",
            "https://hooks.example.test\\events",
            "https://hooks.example.test/%0C",
            "https://hooks.example.test/events/%2e%2e/admin",
            "https://hooks.example.test/%EF%B8%8F",
            "https://hooks.example.test/%zz",
            "https://localhost/",
            "https://metadata.google.internal/",
            "https://a.localhost/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://168.63.129.16/",
            "https://[::1]/",
            "https://[::ffff:a9fe:a9fe]/",
            "https://[fc00::1]/",
            "https://[64:ff9b::808:808]/",
            "https://[2002:808:808::1]/",
            "https://010.010.010.010/",
            "https://0x08080808/",
            "https://134744072/",
            "https://8.526344/",
            "https://8.8.8.8./",
            "https://%38.8.8.8/",
        ] {
            assert!(Endpoint::parse(raw).is_err());
        }
        for ch in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{e01ef}',
            '\u{202e}',
            '\u{200b}',
        ] {
            assert!(Endpoint::parse(&format!("{URL}{ch}")).is_err());
        }
        assert!(Endpoint::parse(&"a".repeat(MAX_URL_BYTES + 1)).is_err());
        assert!(Endpoint::parse("https://hooks.example.test:443/").is_ok());
        assert!(Endpoint::parse("https://[2606:4700:4700::1111]/").is_ok());
        let literal = "https://8.8.8.8/";
        let endpoint = Endpoint::parse(literal).unwrap();
        let dns = Resolution {
            host: "8.8.8.8",
            ..DNS
        };
        endpoint.check(literal, dns).unwrap();
        assert!(endpoint
            .check(
                literal,
                Resolution {
                    answers: &[IP, IP],
                    ..dns
                }
            )
            .is_err());
        let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let endpoint = Endpoint::parse(URL).unwrap();
        for dns in [
            Resolution {
                host: "other.example.test",
                ..DNS
            },
            Resolution {
                answers: &[],
                ..DNS
            },
            Resolution {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..DNS
            },
            Resolution {
                answers: &[IP, private],
                ..DNS
            },
            Resolution {
                pinned: private,
                ..DNS
            },
        ] {
            assert_eq!(endpoint.check(URL, dns), Err(Denial::Destination));
        }
    }

    #[test]
    fn inclusive_skew_window_never_reopens_on_clock_rollback() {
        for timestamp in [-1, 699, 1301, i64::MAX] {
            let d = Delivery {
                timestamp,
                ..DELIVERY
            };
            assert_eq!(
                access(&mut guard(), 1000).verify(d, &tag_for(d)),
                Err(Denial::InvalidTime)
            );
        }
        for timestamp in [700, 1300] {
            let d = Delivery {
                timestamp,
                ..DELIVERY
            };
            assert!(access(&mut guard(), 1000).verify(d, &tag_for(d)).is_ok());
        }
        let mut g = guard();
        let future = Delivery {
            timestamp: 1300,
            ..DELIVERY
        };
        let tag = tag_for(future);
        access(&mut g, 1000).verify(future, &tag).unwrap();
        assert_eq!(
            access(&mut g, 1600).verify(future, &tag),
            Err(Denial::Replay)
        );
        assert_eq!(
            access(&mut g, 1601).verify(future, &tag),
            Err(Denial::InvalidTime)
        );
        assert!(matches!(
            g.check(caller, LIVE, 1600),
            Err(Denial::InvalidTime)
        ));
        assert!(access(&mut g, 1601)
            .sign(Delivery {
                timestamp: 1601,
                ..DELIVERY
            })
            .is_ok());
    }

    #[test]
    fn replay_seal_is_local_cannot_slide_and_survives_key_and_policy_changes() {
        let mut g = guard();
        let strict = Live {
            policy: Policy {
                max_skew_seconds: 1,
                ..POLICY
            },
            ..LIVE
        };
        g.check(caller, strict, 1000)
            .unwrap()
            .verify(DELIVERY, &tag_for(DELIVERY))
            .unwrap();
        access(&mut g, 1010).rotate(FIRST, NEXT, 0).unwrap();
        let changed = Delivery {
            timestamp: 1010,
            key_version: SECOND,
            payload: b"new",
            ..DELIVERY
        };
        assert_eq!(
            access(&mut g, 1010).verify(changed, &tag_for(changed)),
            Err(Denial::Replay)
        );
        assert_eq!(g.slots[0].replay.sealed_until, Some(1301));
        let fresh = Delivery {
            nonce: [9; 32],
            timestamp: 1300,
            ..changed
        };
        assert_eq!(
            access(&mut g, 1300).verify(fresh, &tag_for(fresh)),
            Err(Denial::Replay)
        );
        assert_eq!(
            access(&mut g, 1300).verify(changed, &tag_for(changed)),
            Err(Denial::Replay)
        );
        assert_eq!(g.slots[0].replay.sealed_until, Some(1301));
        g.check(
            caller,
            Live {
                binding: OTHER,
                ..LIVE
            },
            1000,
        )
        .unwrap()
        .sign(DELIVERY)
        .unwrap();
        access(&mut g, 1301).verify(fresh, &tag_for(fresh)).unwrap();
        assert_eq!(g.slots[0].replay.sealed_until, None);
        assert_eq!(g.slots[0].replay.spent.len(), 1);
    }

    #[test]
    fn saturation_never_evicts_a_live_nonce_or_blocks_other_hooks() {
        let mut g = guard();
        for n in 1..=MAX_NONCES_PER_WEBHOOK {
            let nonce = Sha256::digest(n.to_be_bytes()).into();
            access(&mut g, 1000)
                .sign(Delivery { nonce, ..DELIVERY })
                .unwrap();
        }
        assert!(matches!(
            access(&mut g, 1000).sign(DELIVERY),
            Err(Denial::Capacity)
        ));
        g.check(
            caller,
            Live {
                binding: OTHER,
                ..LIVE
            },
            1000,
        )
        .unwrap()
        .sign(DELIVERY)
        .unwrap();
        let first = Delivery {
            nonce: Sha256::digest(1usize.to_be_bytes()).into(),
            ..DELIVERY
        };
        assert!(matches!(
            access(&mut g, 1000).sign(first),
            Err(Denial::Replay)
        ));
        access(&mut g, 1301)
            .sign(Delivery {
                timestamp: 1301,
                ..DELIVERY
            })
            .unwrap();
        assert_eq!(g.slots[0].replay.spent.len(), 1);
    }

    #[test]
    fn rotation_has_one_verify_only_predecessor_and_exclusive_expiry() {
        let mut g = guard();
        for (version, secret) in [
            (Generation(0), NEXT),
            (Generation(u64::MAX), NEXT),
            (SECOND, NEXT),
            (FIRST, KEY),
            (FIRST, &[0; 32]),
        ] {
            assert_eq!(
                access(&mut g, 1000).rotate(version, secret, 1),
                Err(Denial::InvalidKey)
            );
        }
        assert_eq!(access(&mut g, 1000).rotate(FIRST, NEXT, 10), Ok(SECOND));
        assert_eq!(
            access(&mut g, 1000).rotate(SECOND, &[13; 32], 10),
            Err(Denial::OverlapActive)
        );
        assert!(access(&mut g, 1000).sign(DELIVERY).is_err());
        let new = Delivery {
            nonce: [8; 32],
            key_version: SECOND,
            ..DELIVERY
        };
        access(&mut g, 1000).sign(new).unwrap();
        let late = Delivery {
            timestamp: 1001,
            ..DELIVERY
        };
        assert!(access(&mut g, 1001).verify(late, &tag_for(late)).is_err());
        access(&mut g, 1009)
            .verify(DELIVERY, &tag_for(DELIVERY))
            .unwrap();
        assert_eq!(
            access(&mut g, 1010).verify(DELIVERY, &tag_for(DELIVERY)),
            Err(Denial::InvalidSignature)
        );
        assert!(matches!(
            g.check(caller, LIVE, 1009),
            Err(Denial::InvalidTime)
        ));
        assert_eq!(
            access(&mut g, 1010).rotate(SECOND, KEY, 0),
            Err(Denial::InvalidKey)
        );
        assert_eq!(
            access(&mut g, 1010).rotate(SECOND, &[13; 32], 0),
            Ok(Generation(3))
        );
        assert!(access(&mut g, 1010).verify(new, &tag_for(new)).is_err());
    }

    #[test]
    fn invalid_operations_cannot_poison_clock_or_drop_an_overlap() {
        let mut g = guard();
        access(&mut g, 1000).rotate(FIRST, NEXT, 10).unwrap();
        for version in [Generation(0), FIRST, Generation(u64::MAX)] {
            assert_eq!(
                access(&mut g, 2000).rotate(version, &[13; 32], 0),
                Err(Denial::InvalidKey)
            );
        }
        for invalid in [
            Delivery {
                key_version: Generation(0),
                ..DELIVERY
            },
            Delivery {
                timestamp: i64::MAX,
                ..DELIVERY
            },
            Delivery {
                nonce: [0; 32],
                ..DELIVERY
            },
        ] {
            assert!(access(&mut g, 2000).verify(invalid, &[1; 32]).is_err());
        }
        assert_eq!(
            access(&mut g, 2000).rotate(SECOND, &[13; 32], 301),
            Err(Denial::InvalidPolicy)
        );
        access(&mut g, 1001)
            .verify(DELIVERY, &tag_for(DELIVERY))
            .unwrap();
        assert_eq!(
            access(&mut g, 1002).rotate(SECOND, &[13; 32], 0),
            Ok(Generation(3))
        );
        let second = Delivery {
            key_version: SECOND,
            timestamp: 1001,
            nonce: [8; 32],
            ..DELIVERY
        };
        for retired in [DELIVERY, second] {
            assert_eq!(
                access(&mut g, 1002).verify(retired, &tag_for(retired)),
                Err(Denial::InvalidSignature)
            );
        }
    }

    #[test]
    fn rotation_budget_is_bounded_and_keeps_the_last_key_usable() {
        let mut g = guard();
        let mut version = FIRST;
        for n in 1..MAX_KEY_VERSIONS {
            let key = Sha256::digest(n.to_be_bytes()).into();
            version = access(&mut g, 1000).rotate(version, &key, 0).unwrap();
        }
        assert_eq!(
            access(&mut g, 1000).rotate(version, NEXT, 0),
            Err(Denial::Capacity)
        );
        assert!(access(&mut g, 1000)
            .sign(Delivery {
                key_version: version,
                ..DELIVERY
            })
            .is_ok());
    }

    #[test]
    fn narrowing_to_one_key_retires_predecessor_but_invalid_policy_cannot() {
        let mut g = guard();
        for overlap in [-1, 301, i64::MAX] {
            assert_eq!(
                access(&mut g, 2000).rotate(FIRST, NEXT, overlap),
                Err(Denial::InvalidPolicy)
            );
        }
        access(&mut g, 1000).rotate(FIRST, NEXT, 10).unwrap();
        let single = Live {
            policy: Policy {
                max_active_keys: 1,
                ..POLICY
            },
            ..LIVE
        };
        let bad = Live {
            policy: Policy {
                max_payload_bytes: 9,
                ..single.policy
            },
            ..LIVE
        };
        assert!(matches!(
            g.check(caller, bad, 2000),
            Err(Denial::InvalidPolicy)
        ));
        assert!(matches!(
            g.check(caller, single, i64::MAX),
            Err(Denial::InvalidTime)
        ));
        access(&mut g, 1001)
            .verify(DELIVERY, &tag_for(DELIVERY))
            .unwrap();
        assert_eq!(
            g.check(caller, single, 2000)
                .unwrap()
                .rotate(SECOND, &[13; 32], 1),
            Err(Denial::InvalidPolicy)
        );
        g.check(caller, single, 1002)
            .unwrap()
            .sign(Delivery {
                timestamp: 1002,
                key_version: SECOND,
                nonce: [9; 32],
                ..DELIVERY
            })
            .unwrap();
        assert_eq!(
            access(&mut g, 1002).verify(DELIVERY, &tag_for(DELIVERY)),
            Err(Denial::InvalidSignature)
        );
    }
}
