//! Process-local RFC 8620 §7.2 PushSubscription preflight. Share one guard per
//! tenant across transports. Serialize admission and use with the writer, and
//! restore pending, verified and terminal bindings before serving after restart.
//! Only send a verification challenge on registration. A state change requires
//! fresh delivery admission. Dial exactly the checked peer with the original
//! HTTPS authority for TLS, without proxies, redirects or another DNS lookup.
#![forbid(unsafe_code)]

use setjoin_authz::{principals::UserPrincipal, ssrf};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::{Host, Url};

pub const MAX_SUBSCRIPTIONS_PER_USER: usize = 64;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_EXTRA_PORTS: usize = 16;
// Unix seconds through the last four-digit JMAP UTCDate.
const MAX_NOW: i64 = 253_402_300_799;
// Include terminal records in both storage ceilings. Never evict a fence.
const MAX_BINDINGS_PER_USER: usize = 128;
const MAX_BINDINGS_PER_TENANT: usize = 1024;

/// No identifiers, parser diagnostics, verification results or endpoint details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Immutable, server-issued incarnation. Independent of session renewals.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub subscription_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_subscriptions_per_user: usize,
    /// HTTPS on 443 is always allowed.
    pub extra_https_ports: &'a [u16],
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denied> {
        if !(1..=MAX_SUBSCRIPTIONS_PER_USER).contains(&self.max_subscriptions_per_user)
            || self.extra_https_ports.len() > MAX_EXTRA_PORTS
            || self.extra_https_ports.contains(&0)
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Trusted current subscription and owner evidence, never request fields.
/// Pending verification is enabled. Disabling the subscription is permanent.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub owner_generation: Generation,
    pub authorized: bool,
    pub enabled: bool,
    pub revoked: bool,
    pub policy: Policy<'a>,
}

struct Actor {
    tenant_id: Option<i64>,
    owner: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    fn require_direct_user(&self, live: Live<'_>) -> Result<(), Denied> {
        if self.tenant_id != Some(live.binding.tenant_id)
            || self.owner != live.binding.owner
            || self.generation == Generation(0)
            || self.generation != live.owner_generation
            || self.guest
            || self.impersonated
            || self.agent
            || !live.authorized
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Original wire URL and trusted, complete current resolution for its canonical
/// host (bracketed for IPv6). Supply only the literal itself for an IP host.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub url: &'a str,
    pub host: &'a str,
    pub answers: &'a [IpAddr],
    pub peer: SocketAddr,
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform address outside the link-local metadata range.
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            // Global unicast only, excluding protocol assignments, 6to4 and
            // the additional documentation prefix outside the shared policy.
            let [first, second, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !(first == 0x2001 && second < 0x200)
                && first != 0x2002
                && !(first == 0x3fff && second < 0x1000)
        }
    }
}

fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && ![".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Inspect the original authority before WHATWG normalization can discard
// empty userinfo, convert backslashes or rewrite legacy numeric IPv4 forms.
fn raw_host(raw: &str) -> Result<&str, Denied> {
    if raw.len() > MAX_URL_BYTES
        || !raw
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'#')
        || raw.split('%').skip(1).any(|suffix| {
            !matches!(suffix.as_bytes(), [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
        })
    {
        return Err(Denied);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denied)?;
    let authority = rest.split(['/', '?']).next().ok_or(Denied)?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
    {
        return Err(Denied);
    }
    if !authority.ends_with(']') {
        if let Some((host, port)) = authority.rsplit_once(':') {
            if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Denied);
            }
            return Ok(host);
        }
    }
    Ok(authority)
}

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Fingerprint, Denied> {
    let value = Fingerprint::new(bytes.into());
    if value == Fingerprint::new([0; 32].into()) {
        return Err(Denied);
    }
    Ok(value)
}

struct Pin {
    url: Fingerprint,
    peer: SocketAddr,
}

impl Target<'_> {
    fn pin(self, policy: Policy<'_>) -> Result<Pin, Denied> {
        let raw = raw_host(self.url)?;
        let host = Host::parse(raw).map_err(|_| Denied)?;
        let literal = match host {
            Host::Domain(name) if valid_domain(&name) => None,
            Host::Ipv4(ip) if raw.parse::<Ipv4Addr>() == Ok(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            _ => return Err(Denied),
        };
        let url = Url::parse(self.url).map_err(|_| Denied)?;
        let port = url.port_or_known_default().ok_or(Denied)?;
        let ip = self.peer.ip().to_canonical();
        if url.scheme() != "https"
            || url.host_str() != Some(self.host)
            || url.as_str().len() > MAX_URL_BYTES
            || (port != 443 && !policy.extra_https_ports.contains(&port))
            || self.peer != SocketAddr::new(ip, port)
            || !(1..=MAX_DNS_ANSWERS).contains(&self.answers.len())
            || !self.answers.iter().all(|answer| public(*answer))
            || !self
                .answers
                .iter()
                .any(|answer| answer.to_canonical() == ip)
            || literal.is_some_and(|addr| addr != ip || self.answers.len() != 1)
        {
            return Err(Denied);
        }
        Ok(Pin {
            url: nonzero(Sha256::digest(self.url.as_bytes()).into())?,
            peer: self.peer,
        })
    }
}

struct Subscription {
    pin: Pin,
    /// Consumed on successful verification. Never retain a plaintext code.
    pending: Option<Fingerprint>,
    last_now: i64,
}

struct Entry {
    binding: Binding,
    /// None is terminal. No operation fills an existing slot again.
    active: Option<Subscription>,
}

pub struct PushSubPinGuard {
    tenant_id: i64,
    entries: Vec<Entry>,
}

/// Single operation under exclusive access to this tenant's guard.
pub struct Admission<'g, 'p> {
    guard: &'g mut PushSubPinGuard,
    // The exclusive borrow keeps this slot stable through the operation.
    index: Option<usize>,
    live: Live<'p>,
    now: i64,
}

impl PushSubPinGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denied> {
        if tenant_id <= 0 {
            return Err(Denied);
        }
        // Terminal observations, even before registration, cannot depend on
        // allocation. At capacity no unseen binding can ever be admitted.
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(MAX_BINDINGS_PER_TENANT)
            .map_err(|_| Denied)?;
        Ok(Self { tenant_id, entries })
    }

    fn has_room(&self, owner: ActorId) -> bool {
        self.entries.len() < MAX_BINDINGS_PER_TENANT
            && self
                .entries
                .iter()
                .filter(|e| e.binding.owner == owner)
                .count()
                < MAX_BINDINGS_PER_USER
    }

    /// Feed terminal evidence even when a principal can no longer be minted.
    /// Success here alone grants no authority.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denied> {
        let binding = live.binding;
        if binding.tenant_id != self.tenant_id
            || binding.subscription_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denied);
        }
        let terminal = live.revoked || !live.enabled;
        if let Some(entry) = self.entries.iter_mut().find(|e| e.binding == binding) {
            if entry.active.is_none() {
                return Err(Denied);
            }
            if terminal {
                entry.active = None;
                return Err(Denied);
            }
        } else if !self.has_room(binding.owner) {
            // History never shrinks. A full history therefore fences every
            // unseen binding even if there is no slot for another tombstone.
            return Err(Denied);
        } else if terminal {
            self.entries.push(Entry {
                binding,
                active: None,
            });
            return Err(Denied);
        }
        Ok(())
    }

    /// Supply current Unix seconds and a fresh principal on each attempt.
    pub fn admit<'g, 'p>(
        &'g mut self,
        user: &UserPrincipal,
        live: Live<'p>,
        now: i64,
    ) -> Result<Admission<'g, 'p>, Denied> {
        let actor = Actor {
            tenant_id: user.domain_id(),
            owner: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        self.check(actor, live, now)
    }

    fn check<'g, 'p>(
        &'g mut self,
        actor: Actor,
        live: Live<'p>,
        now: i64,
    ) -> Result<Admission<'g, 'p>, Denied> {
        self.observe(live)?;
        actor.require_direct_user(live)?;
        if !(0..=MAX_NOW).contains(&now) {
            return Err(Denied);
        }
        live.policy.validate()?;
        let index = self.entries.iter().position(|e| e.binding == live.binding);
        Ok(Admission {
            guard: self,
            index,
            live,
            now,
        })
    }
}

impl Admission<'_, '_> {
    /// Supply SHA-256 of a fresh server-generated 32-byte random challenge.
    /// Both pending and verified subscriptions consume the owner's allowance.
    pub fn register(self, target: Target<'_>, verification_digest: [u8; 32]) -> Result<(), Denied> {
        let binding = self.live.binding;
        if self.index.is_some()
            || self
                .guard
                .entries
                .iter()
                .filter(|e| e.binding.owner == binding.owner && e.active.is_some())
                .count()
                >= self.live.policy.max_subscriptions_per_user
        {
            return Err(Denied);
        }
        let pending = Some(nonzero(verification_digest)?);
        let pin = target.pin(self.live.policy)?;
        self.guard.entries.push(Entry {
            binding,
            active: Some(Subscription {
                pin,
                pending,
                last_now: self.now,
            }),
        });
        Ok(())
    }

    fn subscription(&mut self, target: Target<'_>) -> Result<&mut Subscription, Denied> {
        let sub = self
            .guard
            .entries
            .get_mut(self.index.ok_or(Denied)?)
            .and_then(|e| e.active.as_mut())
            .ok_or(Denied)?;
        if self.now < sub.last_now {
            return Err(Denied);
        }
        let pin = target.pin(self.live.policy)?;
        if pin.url != sub.pin.url || pin.peer != sub.pin.peer {
            return Err(Denied);
        }
        Ok(sub)
    }

    /// The decoded challenge is single-use and belongs to this exact pin.
    pub fn verify(mut self, target: Target<'_>, code: &[u8; 32]) -> Result<(), Denied> {
        let now = self.now;
        let sub = self.subscription(target)?;
        nonzero(*code)?;
        let supplied = nonzero(Sha256::digest(code).into())?;
        if sub.pending.as_ref() != Some(&supplied) {
            return Err(Denied);
        }
        sub.pending = None;
        sub.last_now = now;
        Ok(())
    }

    /// Admit one state change only for the original verified endpoint.
    pub fn check_delivery(mut self, target: Target<'_>) -> Result<(), Denied> {
        let now = self.now;
        let sub = self.subscription(target)?;
        if sub.pending.is_some() {
            return Err(Denied);
        }
        sub.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const TARGET: Target<'static> = Target {
        url: "https://push.example.test/callback?key=example",
        host: "push.example.test",
        answers: &[IP, OTHER],
        peer: SocketAddr::new(IP, 443),
    };
    const CODE: [u8; 32] = [7; 32];

    fn digest() -> [u8; 32] {
        Sha256::digest(CODE).into()
    }

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(3),
            owner: ActorId::new(5).unwrap(),
            generation: Generation(7),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 3,
                owner: actor().owner,
                subscription_id: 11,
                generation: Generation(1),
            },
            owner_generation: actor().generation,
            authorized: true,
            enabled: true,
            revoked: false,
            policy: Policy {
                max_subscriptions_per_user: 1,
                extra_https_ports: &[],
            },
        }
    }

    fn admit(guard: &mut PushSubPinGuard) -> Admission<'_, 'static> {
        guard.check(actor(), live(), 10).unwrap()
    }

    fn registered() -> PushSubPinGuard {
        let mut guard = PushSubPinGuard::new(3).unwrap();
        admit(&mut guard).register(TARGET, digest()).unwrap();
        guard
    }

    #[test]
    fn only_direct_current_owner_in_the_sealed_domain() {
        assert!(PushSubPinGuard::new(0).is_err());
        let mut guard = PushSubPinGuard::new(3).unwrap();
        for bad in [
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(4),
                ..actor()
            },
            Actor {
                owner: ActorId::new(9).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(8),
                ..actor()
            },
            Actor {
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
        ] {
            assert!(guard.check(bad, live(), 1).is_err());
        }
        let binding = live().binding;
        for invalid in [
            Binding {
                tenant_id: 4,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
            Binding {
                subscription_id: 0,
                ..binding
            },
        ] {
            assert!(guard
                .check(
                    actor(),
                    Live {
                        binding: invalid,
                        ..live()
                    },
                    1
                )
                .is_err());
        }
        let zero = Generation(0);
        assert!(guard
            .check(
                Actor {
                    generation: zero,
                    ..actor()
                },
                Live {
                    owner_generation: zero,
                    ..live()
                },
                1
            )
            .is_err());
        assert!(guard
            .check(
                actor(),
                Live {
                    authorized: false,
                    ..live()
                },
                1
            )
            .is_err());
        assert!(guard.check(actor(), live(), -1).is_err());
        assert!(guard.check(actor(), live(), i64::MAX).is_err());
        assert!(guard.entries.is_empty());
    }

    #[test]
    fn challenge_is_nonzero_single_use_and_bound_to_exact_url_and_peer() {
        let mut guard = PushSubPinGuard::new(3).unwrap();
        assert_eq!(admit(&mut guard).register(TARGET, [0; 32]), Err(Denied));
        assert!(guard.entries.is_empty());
        admit(&mut guard).register(TARGET, digest()).unwrap();
        assert_eq!(admit(&mut guard).check_delivery(TARGET), Err(Denied));
        for code in [[0; 32], [8; 32]] {
            assert_eq!(admit(&mut guard).verify(TARGET, &code), Err(Denied));
        }
        let changed = [
            Target {
                url: "https://push.example.test/callback?key=changed",
                ..TARGET
            },
            Target {
                peer: SocketAddr::new(OTHER, 443),
                ..TARGET
            },
            Target {
                answers: &[OTHER],
                ..TARGET
            },
            Target {
                answers: &[IP, IpAddr::V6(Ipv6Addr::LOCALHOST)],
                ..TARGET
            },
        ];
        for target in changed {
            assert_eq!(admit(&mut guard).verify(target, &CODE), Err(Denied));
        }
        admit(&mut guard).verify(TARGET, &CODE).unwrap();
        assert_eq!(admit(&mut guard).verify(TARGET, &CODE), Err(Denied));
        for target in changed {
            assert_eq!(admit(&mut guard).check_delivery(target), Err(Denied));
        }
        admit(&mut guard).check_delivery(TARGET).unwrap();
        assert_eq!(
            guard
                .check(actor(), live(), 9)
                .unwrap()
                .check_delivery(TARGET),
            Err(Denied)
        );
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn raw_authority_is_checked_before_normalization() {
        let policy = live().policy;
        for url in [
            "http://push.example.test:443/",
            "https://user:pass@push.example.test/",
            "https://@push.example.test/",
            "https://push.example.test/#",
            "https://push.example.test/%zz",
            "https://push.example.test/?key=%1",
            "https://push.example.test:/",
            "https://push.example.test:0443/",
            "https://%70ush.example.test/",
            "https:///push.example.test/",
            "https://push.example.test\\@other.test/",
            "https://push.example.test/\t",
            "https://push.example.test/\u{c}",
            "https://push.example.test/\u{a0}",
            "https://push.example.test/\u{3164}",
            "https://push.example.test/\u{fe0f}",
            "https://push.example.test/\u{202e}",
        ] {
            assert!(Target { url, ..TARGET }.pin(policy).is_err());
        }
        for host in [
            "localhost",
            "a.localhost",
            "metadata.google.internal",
            "a.local",
            "a..test",
            "-a.test",
            "a.test.",
        ] {
            let url = format!("https://{host}/");
            assert!(Target {
                url: &url,
                host,
                ..TARGET
            }
            .pin(policy)
            .is_err());
        }
        let long = format!("{}{}", TARGET.url, "x".repeat(MAX_URL_BYTES));
        assert!(Target {
            url: &long,
            ..TARGET
        }
        .pin(policy)
        .is_err());
    }

    #[test]
    fn public_ipv4_aliases_fail_even_when_the_canonical_dns_evidence_matches() {
        let literal = Target {
            url: "https://8.8.8.8:443/",
            host: "8.8.8.8",
            answers: &[IP],
            ..TARGET
        };
        let policy = live().policy;
        assert!(literal.pin(policy).is_ok());
        for raw in [
            "010.010.010.010",
            "0x08080808",
            "134744072",
            "8.526344",
            "8.8.8.8.",
            "%38.8.8.8",
        ] {
            let url = format!("https://{raw}:443/");
            assert_eq!(Url::parse(&url).unwrap().host_str(), Some(literal.host));
            assert!(Target {
                url: &url,
                ..literal
            }
            .pin(policy)
            .is_err());
        }
        assert!(Target {
            answers: &[OTHER],
            peer: SocketAddr::new(OTHER, 443),
            ..literal
        }
        .pin(policy)
        .is_err());
        assert!(Target {
            answers: &[IP, OTHER],
            ..literal
        }
        .pin(policy)
        .is_err());
    }

    #[test]
    fn require_complete_public_dns_and_reject_metadata_including_mapped_literals() {
        let policy = live().policy;
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "fd00:ec2::254",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
        ] {
            let ip: IpAddr = address.parse().unwrap();
            assert!(Target {
                answers: &[IP, ip],
                ..TARGET
            }
            .pin(policy)
            .is_err());
            let url = format!("https://{}/", SocketAddr::new(ip, 443));
            let parsed = Url::parse(&url).unwrap();
            let literal = Target {
                url: &url,
                host: parsed.host_str().unwrap(),
                answers: &[ip],
                peer: SocketAddr::new(ip.to_canonical(), 443),
            };
            assert!(literal.pin(policy).is_err());
        }
        let ipv6 = "2606:4700:4700::1111".parse().unwrap();
        let literal = Target {
            url: "https://[2606:4700:4700::1111]/",
            host: "[2606:4700:4700::1111]",
            answers: &[ipv6],
            peer: SocketAddr::new(ipv6, 443),
        };
        assert!(literal.pin(policy).is_ok());
        for target in [
            Target {
                host: "other.test",
                ..TARGET
            },
            Target {
                answers: &[],
                ..TARGET
            },
            Target {
                answers: &[IP; MAX_DNS_ANSWERS + 1],
                ..TARGET
            },
            Target {
                peer: SocketAddr::new(IP, 8443),
                ..TARGET
            },
        ] {
            assert!(target.pin(policy).is_err());
        }
    }

    #[test]
    fn live_limits_and_ports_are_never_clamped_or_cached() {
        let mut guard = PushSubPinGuard::new(3).unwrap();
        let target = Target {
            url: "https://push.example.test:8443/",
            peer: SocketAddr::new(IP, 8443),
            ..TARGET
        };
        assert_eq!(admit(&mut guard).register(target, digest()), Err(Denied));
        let policy = Policy {
            max_subscriptions_per_user: MAX_SUBSCRIPTIONS_PER_USER,
            extra_https_ports: &[8443],
        };
        let allowed = Live { policy, ..live() };
        guard
            .check(actor(), allowed, 2)
            .unwrap()
            .register(target, digest())
            .unwrap();
        for invalid in [
            Policy {
                max_subscriptions_per_user: 0,
                ..policy
            },
            Policy {
                max_subscriptions_per_user: MAX_SUBSCRIPTIONS_PER_USER + 1,
                ..policy
            },
            Policy {
                extra_https_ports: &[0],
                ..policy
            },
            Policy {
                extra_https_ports: &[8443; MAX_EXTRA_PORTS + 1],
                ..policy
            },
        ] {
            assert!(guard
                .check(
                    actor(),
                    Live {
                        policy: invalid,
                        ..live()
                    },
                    MAX_NOW
                )
                .is_err());
        }
        assert_eq!(admit(&mut guard).verify(target, &CODE), Err(Denied));
        guard
            .check(actor(), allowed, 3)
            .unwrap()
            .verify(target, &CODE)
            .unwrap();
        assert_eq!(admit(&mut guard).check_delivery(target), Err(Denied));
        guard
            .check(actor(), allowed, 4)
            .unwrap()
            .check_delivery(target)
            .unwrap();
    }

    #[test]
    fn terminal_evidence_precedes_authority_time_and_policy_even_before_registration() {
        for revoked in [true, false] {
            for mut guard in [PushSubPinGuard::new(3).unwrap(), registered()] {
                let terminal = Live {
                    revoked,
                    enabled: revoked,
                    authorized: false,
                    owner_generation: Generation(0),
                    policy: Policy {
                        max_subscriptions_per_user: 0,
                        ..live().policy
                    },
                    ..live()
                };
                assert!(guard
                    .check(
                        Actor {
                            guest: true,
                            ..actor()
                        },
                        terminal,
                        -1
                    )
                    .is_err());
                assert_eq!(guard.observe(live()), Err(Denied));
                assert!(guard.check(actor(), live(), 12).is_err());
                assert_eq!(guard.entries.len(), 1);
                assert!(guard.entries.first().unwrap().active.is_none());
            }
        }
    }

    #[test]
    fn fences_are_exact_and_do_not_consume_active_quota() {
        let mut guard = registered();
        let binding = live().binding;
        let other = ActorId::new(12).unwrap();
        for wrong in [
            Binding {
                tenant_id: 4,
                ..binding
            },
            Binding {
                generation: Generation(2),
                ..binding
            },
            Binding {
                owner: other,
                ..binding
            },
            Binding {
                subscription_id: 15,
                ..binding
            },
        ] {
            assert_eq!(
                guard.observe(Live {
                    binding: wrong,
                    revoked: true,
                    ..live()
                }),
                Err(Denied)
            );
        }
        let second = Live {
            binding: Binding {
                subscription_id: 12,
                ..binding
            },
            ..live()
        };
        assert_eq!(
            guard
                .check(actor(), second, 10)
                .unwrap()
                .register(TARGET, digest()),
            Err(Denied)
        );
        admit(&mut guard).verify(TARGET, &CODE).unwrap();
        assert_eq!(
            guard
                .check(actor(), second, 10)
                .unwrap()
                .register(TARGET, digest()),
            Err(Denied)
        );
        let unrelated = Live {
            binding: Binding {
                owner: other,
                ..second.binding
            },
            ..live()
        };
        guard
            .check(
                Actor {
                    owner: other,
                    ..actor()
                },
                unrelated,
                10,
            )
            .unwrap()
            .register(TARGET, digest())
            .unwrap();
        assert_eq!(
            guard.observe(Live {
                enabled: false,
                ..live()
            }),
            Err(Denied)
        );
        assert!(guard.check(actor(), live(), 11).is_err());
        guard
            .check(actor(), second, 11)
            .unwrap()
            .register(TARGET, digest())
            .unwrap();
        assert!(guard.check(actor(), live(), 12).is_err());
    }

    #[test]
    fn full_history_never_evicts_a_fence_or_blocks_an_existing_revocation() {
        let mut guard = registered();
        for index in 1..MAX_BINDINGS_PER_TENANT {
            let binding = Binding {
                owner: ActorId::new(5 + (index / MAX_BINDINGS_PER_USER) as i64).unwrap(),
                subscription_id: 11 + index as i64,
                ..live().binding
            };
            assert!(guard
                .observe(Live {
                    binding,
                    revoked: true,
                    ..live()
                })
                .is_err());
        }
        assert_eq!(guard.entries.len(), MAX_BINDINGS_PER_TENANT);
        let mut unseen = live();
        unseen.binding.subscription_id = i64::MAX;
        assert!(guard
            .observe(Live {
                revoked: true,
                ..unseen
            })
            .is_err());
        assert!(guard.observe(unseen).is_err());
        assert!(guard.check(actor(), unseen, 10).is_err());
        admit(&mut guard).verify(TARGET, &CODE).unwrap();
        assert!(guard
            .observe(Live {
                revoked: true,
                ..live()
            })
            .is_err());
        assert_eq!(guard.observe(live()), Err(Denied));
        assert!(guard.entries.iter().all(|e| e.active.is_none()));
    }
}
