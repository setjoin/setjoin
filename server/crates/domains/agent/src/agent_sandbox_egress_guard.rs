//! Process-local sandbox gate. Serialize dispatch and trusted session events
//! through one guard per tenant. Restore fences before reuse after state loss.
//! Session keys are never recycled. Only the server supplies the roster,
//! live policy, connection identity, clock and DNS evidence. Tool checks,
//! payload review and human approval remain separate. No runtime wiring.
#![forbid(unsafe_code)]

pub use crate::agent_egress_allow_pin_guard::{
    Origin, Resolution, MAX_DNS_ANSWERS, MAX_ORIGINS, MAX_URL_BYTES,
};
pub use crate::agent_tool_scope_pin_guard::{Binding, MAX_TENANT_SESSIONS};
pub use crate::agent_webhook_egress_guard::MAX_PAYLOAD_BYTES;
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::{
    principals::{AgentPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use url::{Host, Url};

pub const MAX_REDIRECTS: u8 = 3;

/// Every port, including 443, must be explicitly paired with its exact host.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub origins: &'a [Origin<'a>],
    pub max_redirects: u8,
    pub max_payload_bytes: usize,
}

impl Policy<'_> {
    fn validate(self, ceiling: Option<Self>) -> Result<(), Denial> {
        if !(1..=MAX_ORIGINS).contains(&self.origins.len())
            || self.max_redirects > MAX_REDIRECTS
            || !(1..=MAX_PAYLOAD_BYTES).contains(&self.max_payload_bytes)
            || ceiling.is_some_and(|cap| {
                self.max_redirects > cap.max_redirects
                    || self.max_payload_bytes > cap.max_payload_bytes
                    || self.origins.len() > cap.origins.len()
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        // Exact membership also proves the live spelling and port are valid.
        let mut rest = self.origins;
        while let Some((origin, others)) = rest.split_first() {
            let valid = match ceiling {
                Some(cap) => cap.origins.contains(origin),
                None => origin.port != 0 && valid_host(origin.host),
            };
            if !valid || others.contains(origin) {
                return Err(Denial::InvalidPolicy);
            }
            rest = others;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub binding: Binding<'a>,
    pub owner: ActorId,
    pub grant_id: &'a str,
    pub required_scope: &'a str,
    pub ceiling: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub kill_switch: bool,
    pub revoked: bool,
    /// Current account, session, grant lifetime and sandbox eligibility.
    pub eligible: bool,
    pub policy: Policy<'a>,
}

/// Keep these classifications internal. Return a uniform refusal to the agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    KillSwitch,
    Revoked,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Destination,
    RedirectLimit,
    PayloadTooLarge,
    Capacity,
    Transport,
}

struct Session<'a> {
    grant: Grant<'a>,
    terminal: Option<Denial>,
    last_now: i64,
}

pub struct AgentSandboxEgressGuard<'a> {
    tenant_id: i64,
    sessions: HashMap<u64, Session<'a>>,
}

/// Single-use continuation issued only after a successful transport handoff.
pub struct Redirect<'a> {
    binding: Binding<'a>,
    hops: u8,
    limit: u8,
    origin: Origin<'a>,
    sent_body: bool,
}

pub struct Request<'a> {
    /// Independently authenticated connection, never a tool argument.
    pub session_id: u64,
    /// Original absolute URL or raw absolute Location, before normalization.
    pub raw_url: &'a str,
    pub payload: &'a [u8],
    pub redirect: Option<Redirect<'a>>,
}

/// Carries the exact bounded bytes to the transport without exposing them in
/// diagnostics. The exclusive borrow serializes admission with observation.
pub struct Admission<'g, 'a> {
    session: &'g mut Session<'a>,
    chain: Redirect<'a>,
    url: Url,
    payload: Vec<u8>,
    now: i64,
}

// Private projection of the sealed owner and PolicyGate agent.
struct Caller<'a> {
    owner: ActorId,
    domain: Option<i64>,
    generation: Generation,
    direct: bool,
    agent_owner: ActorId,
    agent_domain: Option<i64>,
    agent_generation: Generation,
    client: &'a str,
    grant_id: &'a str,
    scopes: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(&self, grant: Grant<'_>) -> Result<(), Denial> {
        let key = grant.binding;
        if !self.direct
            || self.domain != Some(key.tenant_id)
            || self.owner != grant.owner
            || self.generation != key.generation
            || self.agent_domain != Some(key.tenant_id)
            || self.agent_owner != grant.owner
            || self.agent_generation != key.generation
            || self.client != key.agent_id
            || self.grant_id != grant.grant_id
            || self.scopes.len() > ALL_SUPPORTED_SCOPES.len()
            || self
                .scopes
                .iter()
                .any(|s| !ALL_SUPPORTED_SCOPES.contains(&s.as_str()))
            || !self.scopes.contains(grant.required_scope)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl<'a> AgentSandboxEgressGuard<'a> {
    /// Pin a bounded roster at issuance. A terminal event never allocates or
    /// competes with another session for space.
    pub fn new(tenant_id: i64, roster: &[Grant<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_SESSIONS {
            return Err(Denial::Capacity);
        }
        let mut sessions = HashMap::new();
        sessions
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &grant in roster {
            let key = grant.binding;
            if key.tenant_id != tenant_id
                || key.session_id == 0
                || key.generation == Generation(0)
                || !(1..=512).contains(&key.agent_id.len())
                || !key
                    .agent_id
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'*')
                || grant.grant_id.len() != 36
                || parse_nonzero_uuid(grant.grant_id).as_deref() != Some(grant.grant_id)
                || sessions.contains_key(&key.session_id)
            {
                return Err(Denial::WrongBinding);
            }
            if !ALL_SUPPORTED_SCOPES.contains(&grant.required_scope) {
                return Err(Denial::InvalidPolicy);
            }
            grant.ceiling.validate(None)?;
            sessions.insert(
                key.session_id,
                Session {
                    grant,
                    terminal: None,
                    last_now: 0,
                },
            );
        }
        Ok(Self {
            tenant_id,
            sessions,
        })
    }

    /// Apply trusted events even when no caller or usable clock exists.
    /// Observation alone never grants permission to dispatch.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_session(live).map(|_| ())
    }

    fn observe_session(&mut self, live: Live<'_>) -> Result<&mut Session<'a>, Denial> {
        let key = live.binding;
        if key.tenant_id != self.tenant_id
            || key.session_id == 0
            || key.generation == Generation(0)
            || !(1..=512).contains(&key.agent_id.len())
        {
            return Err(Denial::WrongBinding);
        }
        let session = self
            .sessions
            .get_mut(&key.session_id)
            .filter(|s| s.grant.binding == key)
            .ok_or(Denial::WrongBinding)?;
        if live.kill_switch {
            session.terminal = Some(Denial::KillSwitch);
        } else if live.revoked {
            session.terminal.get_or_insert(Denial::Revoked);
        }
        if let Some(reason) = session.terminal {
            return Err(reason);
        }
        Ok(session)
    }

    /// Reacquire both principals and live evidence for every hop.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        agent: &AgentPrincipal,
        live: Live<'_>,
        now: i64,
        request: Request<'_>,
    ) -> Result<Admission<'_, 'a>, Denial> {
        self.check(live, now, request, || Caller {
            owner: user.user(),
            domain: user.domain_id(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            agent_owner: agent.user(),
            agent_domain: agent.domain_id(),
            agent_generation: agent.generation(),
            client: agent.client_id(),
            grant_id: agent.grant_id(),
            scopes: agent.scopes(),
        })
    }

    fn check<'c>(
        &mut self,
        live: Live<'_>,
        now: i64,
        request: Request<'_>,
        caller: impl FnOnce() -> Caller<'c>,
    ) -> Result<Admission<'_, 'a>, Denial> {
        let session = self.observe_session(live)?;
        let grant = session.grant;
        if request.session_id != grant.binding.session_id {
            return Err(Denial::WrongBinding);
        }
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        caller().require_direct_user(grant)?;
        let policy = live.policy;
        policy.validate(Some(grant.ceiling))?;
        if !(0..i64::MAX).contains(&now) || now < session.last_now {
            return Err(Denial::InvalidTime);
        }
        if request.payload.len() > policy.max_payload_bytes {
            return Err(Denial::PayloadTooLarge);
        }
        let mut hops = 0;
        let mut limit = policy.max_redirects;
        if let Some(previous) = &request.redirect {
            if previous.binding != grant.binding {
                return Err(Denial::WrongBinding);
            }
            hops = previous.hops.checked_add(1).ok_or(Denial::RedirectLimit)?;
            limit = limit.min(previous.limit);
            if hops > limit {
                return Err(Denial::RedirectLimit);
            }
        }
        let url = destination(request.raw_url)?;
        let target = Origin {
            host: url.host_str().ok_or(Denial::Destination)?,
            port: url.port_or_known_default().ok_or(Denial::Destination)?,
        };
        // A stripped body must stay stripped on later redirects, even if the
        // next two Locations share an origin.
        let sent_body = !request.payload.is_empty();
        if !policy.origins.contains(&target)
            || request
                .redirect
                .is_some_and(|prev| sent_body && (!prev.sent_body || prev.origin != target))
        {
            return Err(Denial::Destination);
        }
        let origin = grant
            .ceiling
            .origins
            .iter()
            .copied()
            .find(|&origin| origin == target)
            .ok_or(Denial::Destination)?;
        let mut payload = Vec::new();
        payload
            .try_reserve(request.payload.len())
            .map_err(|_| Denial::Capacity)?;
        payload.extend_from_slice(request.payload);
        let chain = Redirect {
            binding: grant.binding,
            hops,
            limit,
            origin,
            sent_body,
        };
        Ok(Admission {
            session,
            chain,
            url,
            payload,
            now,
        })
    }
}

impl<'a> Admission<'_, 'a> {
    /// Resolve exactly this name without search suffixes. Supply a literal
    /// unchanged as the sole answer. Never log the host or resolver errors.
    pub fn host(&self) -> &str {
        self.chain.origin.host
    }

    /// Trusted transport only. Dial the supplied socket once, using the URL
    /// for Host and TLS verification. Disable proxies, DNS fallback, automatic
    /// redirects, retries and connection reuse. Never forward credentials.
    pub fn dispatch(
        self,
        dns: Resolution<'_>,
        send: impl FnOnce(&Url, SocketAddr, &[u8]) -> Result<(), Denial>,
    ) -> Result<Redirect<'a>, Denial> {
        let pin = dns.pinned.to_canonical();
        if dns.host != self.host()
            || !(1..=MAX_DNS_ANSWERS).contains(&dns.answers.len())
            || !dns.answers.iter().copied().all(public)
            || !dns.answers.iter().any(|ip| ip.to_canonical() == pin)
        {
            return Err(Denial::Destination);
        }
        let literal = match self.url.host().ok_or(Denial::Destination)? {
            Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            Host::Domain(_) => None,
        };
        if literal.is_some_and(|ip| dns.answers.len() != 1 || ip != pin) {
            return Err(Denial::Destination);
        }
        let peer = SocketAddr::new(pin, self.chain.origin.port);
        self.session.last_now = self.now;
        send(&self.url, peer, &self.payload).map_err(|_| Denial::Transport)?;
        Ok(self.chain)
    }
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform services are reachable outside link-local space.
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

fn valid_host(raw: &str) -> bool {
    if raw.len() > 253 || !raw.is_ascii() || raw.contains('%') {
        return false;
    }
    match Host::parse(raw) {
        Ok(Host::Ipv4(ip)) => raw.parse::<Ipv4Addr>() == Ok(ip) && public(ip.into()),
        Ok(Host::Ipv6(ip)) => Host::<String>::Ipv6(ip).to_string() == raw && public(ip.into()),
        Ok(Host::Domain(name)) => {
            name == raw
                && name.contains('.')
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
        Err(_) => false,
    }
}

// Limit escaped bytes to printable ASCII in the sandbox. Inspect each escape
// exactly once without passing decoded separators back to the URL parser.
fn valid_escapes(raw: &str) -> bool {
    raw.split('%').skip(1).all(|part| {
        let Some((hex, _)) = part.split_at_checked(2) else {
            return false;
        };
        hex.bytes().all(|b| b.is_ascii_hexdigit())
            && u8::from_str_radix(hex, 16)
                .is_ok_and(|b| (b == b' ' || b.is_ascii_graphic()) && b != b'\\')
    })
}

fn destination(raw: &str) -> Result<Url, Denial> {
    use Denial::Destination;
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
        || !valid_escapes(raw)
    {
        return Err(Destination);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Destination)?;
    let authority = rest.split(['/', '?']).next().ok_or(Destination)?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
    {
        return Err(Destination);
    }
    let raw_host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Destination);
            }
            host
        }
        _ => authority,
    };
    let url = Url::parse(raw).map_err(|_| Destination)?;
    // Preserve the original authority for comparison. WHATWG normalization
    // would otherwise let hex, octal, shortened and integer IPv4 through.
    if !raw_host.eq_ignore_ascii_case(url.host_str().ok_or(Destination)?)
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str().len() > MAX_URL_BYTES
    {
        return Err(Destination);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: Binding<'static> = Binding {
        tenant_id: 7,
        agent_id: "assistant",
        session_id: 1,
        generation: Generation(3),
    };
    const HOST: &str = "api.example.test";
    const URL: &str = "https://api.example.test/data";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const DNS: Resolution<'static> = Resolution {
        host: HOST,
        answers: &[IP],
        pinned: IP,
    };
    const API: Origin<'static> = Origin {
        host: HOST,
        port: 443,
    };
    const POLICY: Policy<'static> = Policy {
        origins: &[
            API,
            Origin {
                host: "cdn.example.test",
                port: 8443,
            },
            Origin {
                host: "8.8.8.8",
                port: 443,
            },
            Origin {
                host: "[2606:4700:4700::1111]",
                port: 443,
            },
        ],
        max_redirects: 3,
        max_payload_bytes: 4,
    };
    const LIVE: Live<'static> = Live {
        binding: KEY,
        eligible: true,
        kill_switch: false,
        revoked: false,
        policy: POLICY,
    };

    fn grant() -> Grant<'static> {
        Grant {
            binding: KEY,
            owner: ActorId::new(2).unwrap(),
            grant_id: "00000000-0000-4000-8000-000000000001",
            required_scope: "mail:read",
            ceiling: POLICY,
        }
    }

    fn guard() -> AgentSandboxEgressGuard<'static> {
        AgentSandboxEgressGuard::new(KEY.tenant_id, &[grant()]).unwrap()
    }

    fn owner(scopes: &BTreeSet<String>) -> Caller<'_> {
        Caller {
            domain: Some(KEY.tenant_id),
            owner: grant().owner,
            generation: KEY.generation,
            direct: true,
            agent_domain: Some(KEY.tenant_id),
            agent_owner: grant().owner,
            agent_generation: KEY.generation,
            client: KEY.agent_id,
            grant_id: grant().grant_id,
            scopes,
        }
    }

    fn request() -> Request<'static> {
        Request {
            session_id: KEY.session_id,
            raw_url: URL,
            payload: &[],
            redirect: None,
        }
    }

    fn admit<'g>(
        guard: &'g mut AgentSandboxEgressGuard<'static>,
        live: Live<'_>,
        now: i64,
        request: Request<'_>,
    ) -> Result<Admission<'g, 'static>, Denial> {
        let scopes = BTreeSet::from([grant().required_scope.to_owned()]);
        guard.check(live, now, request, || owner(&scopes))
    }

    fn send(
        guard: &mut AgentSandboxEgressGuard<'static>,
        live: Live<'_>,
        now: i64,
        redirect: Option<Redirect<'static>>,
    ) -> Result<Redirect<'static>, Denial> {
        let req = Request {
            session_id: live.binding.session_id,
            redirect,
            ..request()
        };
        admit(guard, live, now, req)?.dispatch(DNS, |_, _, _| Ok(()))
    }

    #[test]
    fn issuance_is_bounded_and_keys_are_nonzero_exact_and_unique() {
        let new = |binding| AgentSandboxEgressGuard::new(7, &[Grant { binding, ..grant() }]).err();
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                session_id: 0,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                agent_id: "",
                ..KEY
            },
            Binding {
                agent_id: "*",
                ..KEY
            },
            Binding {
                agent_id: "bad\u{115f}",
                ..KEY
            },
            Binding {
                agent_id: &"x".repeat(513),
                ..KEY
            },
        ] {
            assert_eq!(new(binding), Some(WrongBinding));
        }
        assert_eq!(
            AgentSandboxEgressGuard::new(7, &[grant(); 2]).err(),
            Some(WrongBinding)
        );
        assert_eq!(
            AgentSandboxEgressGuard::new(7, &[grant(); MAX_TENANT_SESSIONS + 1]).err(),
            Some(Capacity)
        );
        assert_eq!(
            AgentSandboxEgressGuard::new(
                7,
                &[Grant {
                    required_scope: "users.impersonate",
                    ..grant()
                }]
            )
            .err(),
            Some(InvalidPolicy)
        );
    }

    #[test]
    fn requires_current_direct_owner_and_matching_scoped_agent() {
        let scopes = BTreeSet::from(["mail:read".to_owned()]);
        let other = ActorId::new(9).unwrap();
        let wrong = BTreeSet::from(["mail:act".to_owned()]);
        let mut guard = guard();
        for caller in [
            Caller {
                domain: None,
                ..owner(&scopes)
            },
            Caller {
                domain: Some(8),
                ..owner(&scopes)
            },
            Caller {
                owner: other,
                ..owner(&scopes)
            },
            Caller {
                generation: Generation(0),
                ..owner(&scopes)
            },
            Caller {
                direct: false,
                ..owner(&scopes)
            },
            Caller {
                agent_domain: None,
                ..owner(&scopes)
            },
            Caller {
                agent_owner: other,
                ..owner(&scopes)
            },
            Caller {
                agent_generation: Generation(4),
                ..owner(&scopes)
            },
            Caller {
                client: "Assistant",
                ..owner(&scopes)
            },
            Caller {
                grant_id: "other",
                ..owner(&scopes)
            },
            owner(&wrong),
        ] {
            assert_eq!(
                guard.check(LIVE, 99, request(), || caller).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            admit(
                &mut guard,
                LIVE,
                99,
                Request {
                    session_id: 9,
                    ..request()
                }
            )
            .err(),
            Some(WrongBinding)
        );
        assert_eq!(
            send(
                &mut guard,
                Live {
                    eligible: false,
                    ..LIVE
                },
                99,
                None
            )
            .err(),
            Some(Forbidden)
        );
        assert!(send(&mut guard, LIVE, 0, None).is_ok());
    }

    #[test]
    fn terminal_evidence_precedes_principals_time_and_policy_and_stays_local() {
        let other = Binding {
            session_id: 2,
            ..KEY
        };
        for (kill_switch, revoked, reason) in [
            (true, false, KillSwitch),
            (false, true, Revoked),
            (true, true, KillSwitch),
        ] {
            let mut guard = AgentSandboxEgressGuard::new(
                7,
                &[
                    grant(),
                    Grant {
                        binding: other,
                        ..grant()
                    },
                ],
            )
            .unwrap();
            let stop = Live {
                kill_switch,
                revoked,
                policy: Policy {
                    max_redirects: 4,
                    ..POLICY
                },
                ..LIVE
            };
            let foreign = [
                Binding {
                    tenant_id: 8,
                    ..KEY
                },
                Binding {
                    agent_id: "Assistant",
                    ..KEY
                },
                Binding {
                    session_id: 3,
                    ..KEY
                },
                Binding {
                    generation: Generation(0),
                    ..KEY
                },
                Binding {
                    generation: Generation(4),
                    ..KEY
                },
            ];
            for binding in foreign {
                assert_eq!(guard.observe(Live { binding, ..stop }), Err(WrongBinding));
            }
            assert!(send(&mut guard, LIVE, 0, None).is_ok());
            assert_eq!(
                guard.check(stop, -1, request(), || unreachable!()).err(),
                Some(reason)
            );
            for binding in foreign {
                assert_eq!(guard.observe(Live { binding, ..LIVE }), Err(WrongBinding));
            }
            assert_eq!(guard.observe(LIVE), Err(reason));
            assert_eq!(
                send(
                    &mut guard,
                    Live {
                        eligible: false,
                        ..LIVE
                    },
                    i64::MAX,
                    None
                )
                .err(),
                Some(reason)
            );
            assert!(send(
                &mut guard,
                Live {
                    binding: other,
                    ..LIVE
                },
                0,
                None
            )
            .is_ok());
            assert_eq!(
                guard.observe(Live {
                    kill_switch: true,
                    ..LIVE
                }),
                Err(KillSwitch)
            );
            assert_eq!(
                guard.observe(Live {
                    revoked: true,
                    ..LIVE
                }),
                Err(KillSwitch)
            );
        }
    }

    #[test]
    fn invalid_policy_and_bad_clocks_never_poison_a_session() {
        let mut guard = guard();
        for policy in [
            Policy {
                origins: &[],
                ..POLICY
            },
            Policy {
                origins: &[API; MAX_ORIGINS + 1],
                ..POLICY
            },
            Policy {
                origins: &[API; 2],
                ..POLICY
            },
            Policy {
                origins: &[Origin {
                    host: HOST,
                    port: 0,
                }],
                ..POLICY
            },
            Policy {
                max_redirects: 4,
                ..POLICY
            },
            Policy {
                max_payload_bytes: 0,
                ..POLICY
            },
            Policy {
                max_payload_bytes: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(policy.validate(None), Err(InvalidPolicy));
            assert_eq!(
                send(&mut guard, Live { policy, ..LIVE }, 90, None).err(),
                Some(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                max_payload_bytes: 5,
                ..POLICY
            },
            Policy {
                origins: &[Origin {
                    host: HOST,
                    port: 8443,
                }],
                ..POLICY
            },
        ] {
            assert_eq!(
                send(&mut guard, Live { policy, ..LIVE }, 90, None).err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(send(&mut guard, LIVE, -1, None).err(), Some(InvalidTime));
        assert!(send(&mut guard, LIVE, 2, None).is_ok());
        assert_eq!(
            send(&mut guard, LIVE, i64::MAX, None).err(),
            Some(InvalidTime)
        );
        assert_eq!(send(&mut guard, LIVE, 1, None).err(), Some(InvalidTime));
        assert!(send(&mut guard, LIVE, 2, None).is_ok());
    }

    #[test]
    fn raw_public_ipv4_cannot_be_normalized_into_the_allowlist() {
        let mut guard = guard();
        for host in [
            "010.010.010.010",
            "0x08080808",
            "0x8.8.8.8",
            "134744072",
            "8.8.2056",
            "8.526344",
            "8.8.8.8.",
            "%38.8.8.8",
        ] {
            assert!(matches!(Host::parse(host), Ok(Host::Ipv4(ip)) if IpAddr::V4(ip) == IP));
            assert!(!valid_host(host));
            for suffix in ["", ":443/path", "?q=1"] {
                let raw_url = format!("https://{host}{suffix}");
                assert_eq!(
                    admit(
                        &mut guard,
                        LIVE,
                        0,
                        Request {
                            raw_url: &raw_url,
                            ..request()
                        }
                    )
                    .err(),
                    Some(Destination)
                );
            }
        }
        let req = Request {
            raw_url: "https://8.8.8.8:443",
            ..request()
        };
        let admission = admit(&mut guard, LIVE, 0, req).unwrap();
        assert!(admission
            .dispatch(
                Resolution {
                    host: "8.8.8.8",
                    ..DNS
                },
                |_, _, _| Ok(())
            )
            .is_ok());
    }

    #[test]
    fn exact_https_origins_only_and_no_ambiguous_authorities() {
        let mut guard = guard();
        for host in [
            "*",
            "*.example.test",
            "a..test",
            ".example.test",
            "host.local",
            "localhost",
            "metadata.google.internal",
            "-bad.test",
            "api.example.test.",
        ] {
            assert!(!valid_host(host));
        }
        for raw_url in [
            "http://api.example.test",
            "//api.example.test",
            "https:///api.example.test",
            "https://@api.example.test",
            "https://:@api.example.test",
            "https://x:y@api.example.test",
            "https://api.example.test#",
            "https://api.example.test/a#fragment",
            "https://api.example.test\\@other.test",
            "https://%61pi.example.test",
            "https://api.example.test.evil.test",
            "https://sub.api.example.test",
            "https://api.example.test:",
            "https://api.example.test:0",
            "https://api.example.test:0443",
            "https://api.example.test:8443",
            "https://cdn.example.test",
            "https://api.example.test/%",
            "https://api.example.test/%0C",
            "https://api.example.test/%E2%80%AE",
            "https://api.example.test/%C2%A0",
        ] {
            let req = Request {
                raw_url,
                ..request()
            };
            assert_eq!(admit(&mut guard, LIVE, 0, req).err(), Some(Destination));
        }
        for ch in [
            '\t',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(destination(&format!("{URL}{ch}")).is_err());
        }
        let full = format!("{URL}{}", "x".repeat(MAX_URL_BYTES - URL.len()));
        assert!(destination(&full).is_ok());
        assert!(destination(&format!("{full}x")).is_err());
        let req = Request {
            raw_url: "HTTPS://API.EXAMPLE.TEST:443/a%20b?q=1",
            ..request()
        };
        assert!(admit(&mut guard, LIVE, 0, req).is_ok());
    }

    #[test]
    fn reject_special_use_literals_and_even_one_unsafe_answer() {
        let mut guard = guard();
        for raw in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            let host = if ip.is_ipv6() {
                format!("[{raw}]")
            } else {
                raw.to_owned()
            };
            assert!(!valid_host(&host));
            let dns = Resolution {
                answers: &[IP, ip],
                ..DNS
            };
            let admission = admit(&mut guard, LIVE, 100, request()).unwrap();
            assert_eq!(
                admission.dispatch(dns, |_, _, _| unreachable!()).err(),
                Some(Destination)
            );
        }
        assert!(send(&mut guard, LIVE, 0, None).is_ok());
    }

    #[test]
    fn require_complete_matching_resolution_and_pin_the_canonical_peer() {
        let mut guard = guard();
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
                pinned: "1.1.1.1".parse().unwrap(),
                ..DNS
            },
        ] {
            let admission = admit(&mut guard, LIVE, 0, request()).unwrap();
            assert_eq!(
                admission.dispatch(dns, |_, _, _| unreachable!()).err(),
                Some(Destination)
            );
        }
        let host = "[2606:4700:4700::1111]";
        let req = Request {
            raw_url: "https://[2606:4700:4700::1111]/",
            ..request()
        };
        let admission = admit(&mut guard, LIVE, 0, req).unwrap();
        assert_eq!(admission.host(), host);
        assert_eq!(
            admission
                .dispatch(Resolution { host, ..DNS }, |_, _, _| unreachable!())
                .err(),
            Some(Destination)
        );
        let dns = Resolution {
            pinned: "::ffff:8.8.8.8".parse().unwrap(),
            ..DNS
        };
        let req = Request {
            payload: b"data",
            ..request()
        };
        let admission = admit(&mut guard, LIVE, 0, req).unwrap();
        assert!(admission
            .dispatch(dns, |url, peer, payload| {
                assert_eq!(url.host_str(), Some(HOST));
                assert_eq!(peer, SocketAddr::new(IP, 443));
                assert_eq!(payload, b"data");
                Ok(())
            })
            .is_ok());
    }

    #[test]
    fn redirect_cap_is_inclusive_and_live_changes_cannot_reset_it() {
        let mut guard = guard();
        let mut chain = send(&mut guard, LIVE, 0, None).unwrap();
        for _ in 0..3 {
            chain = send(&mut guard, LIVE, 0, Some(chain)).unwrap();
        }
        assert_eq!(
            send(&mut guard, LIVE, 0, Some(chain)).err(),
            Some(RedirectLimit)
        );
        let disabled = Live {
            policy: Policy {
                max_redirects: 0,
                ..POLICY
            },
            ..LIVE
        };
        let chain = send(&mut guard, disabled, 0, None).unwrap();
        assert_eq!(
            send(&mut guard, LIVE, 0, Some(chain)).err(),
            Some(RedirectLimit)
        );
        let chain = send(&mut guard, LIVE, 0, None).unwrap();
        assert_eq!(
            send(&mut guard, disabled, 0, Some(chain)).err(),
            Some(RedirectLimit)
        );
    }

    #[test]
    fn each_redirect_rechecks_authority_target_body_and_dns() {
        let other = Binding {
            session_id: 2,
            ..KEY
        };
        let mut guard = AgentSandboxEgressGuard::new(
            7,
            &[
                grant(),
                Grant {
                    binding: other,
                    ..grant()
                },
            ],
        )
        .unwrap();
        let chain = send(&mut guard, LIVE, 0, None).unwrap();
        assert_eq!(
            send(
                &mut guard,
                Live {
                    binding: other,
                    ..LIVE
                },
                1,
                Some(chain)
            )
            .err(),
            Some(WrongBinding)
        );

        let cdn = "https://cdn.example.test:8443/page";
        let narrow = Live {
            policy: Policy {
                origins: &[API],
                ..POLICY
            },
            ..LIVE
        };
        for (live, raw_url, payload, reason) in [
            (LIVE, "https://0x8080808/", b"".as_slice(), Destination),
            (LIVE, "http://api.example.test/", b"", Destination),
            (LIVE, cdn, b"data", Destination),
            (narrow, cdn, b"", Destination),
            (LIVE, URL, b"12345", PayloadTooLarge),
        ] {
            let redirect = Some(send(&mut guard, LIVE, 0, None).unwrap());
            let req = Request {
                redirect,
                raw_url,
                payload,
                ..request()
            };
            assert_eq!(admit(&mut guard, live, 1, req).err(), Some(reason));
        }
        let redirect = Some(send(&mut guard, LIVE, 0, None).unwrap());
        let req = Request {
            redirect,
            raw_url: cdn,
            ..request()
        };
        let admission = admit(&mut guard, LIVE, 1, req).unwrap();
        assert_eq!(
            admission.dispatch(DNS, |_, _, _| unreachable!()).err(),
            Some(Destination)
        );
        let redirect = Some(send(&mut guard, LIVE, 0, None).unwrap());
        let req = Request {
            redirect,
            raw_url: cdn,
            ..request()
        };
        let admission = admit(&mut guard, LIVE, 1, req).unwrap();
        let dns = Resolution {
            host: "cdn.example.test",
            ..DNS
        };
        let chain = admission
            .dispatch(dns, |_, peer, bytes| {
                assert_eq!(peer.port(), 8443);
                assert!(bytes.is_empty());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            send(
                &mut guard,
                Live {
                    revoked: true,
                    ..LIVE
                },
                -1,
                Some(chain)
            )
            .err(),
            Some(Revoked)
        );
        assert_eq!(send(&mut guard, LIVE, 2, None).err(), Some(Revoked));
    }

    #[test]
    fn redirects_cannot_restore_a_stripped_body_or_bypass_a_smaller_limit() {
        let mut guard = guard();
        let cdn = "https://cdn.example.test:8443/";
        for (live, raw_url, denial) in [
            (LIVE, cdn, Destination),
            (
                Live {
                    policy: Policy {
                        max_payload_bytes: 3,
                        ..POLICY
                    },
                    ..LIVE
                },
                URL,
                PayloadTooLarge,
            ),
        ] {
            let first = Request {
                payload: b"data",
                ..request()
            };
            let chain = admit(&mut guard, LIVE, 1, first)
                .unwrap()
                .dispatch(DNS, |_, _, _| Ok(()))
                .unwrap();
            let next = Request {
                raw_url,
                payload: b"data",
                redirect: Some(chain),
                ..request()
            };
            assert_eq!(admit(&mut guard, live, 2, next).err(), Some(denial));
        }
        let first = Request {
            payload: b"data",
            ..request()
        };
        let chain = admit(&mut guard, LIVE, 1, first)
            .unwrap()
            .dispatch(DNS, |_, _, _| Ok(()))
            .unwrap();
        let next = Request {
            raw_url: cdn,
            redirect: Some(chain),
            ..request()
        };
        let dns = Resolution {
            host: "cdn.example.test",
            ..DNS
        };
        let chain = admit(&mut guard, LIVE, 2, next)
            .unwrap()
            .dispatch(dns, |_, _, _| Ok(()))
            .unwrap();
        let replay = Request {
            raw_url: cdn,
            payload: b"data",
            redirect: Some(chain),
            ..request()
        };
        assert_eq!(admit(&mut guard, LIVE, 3, replay).err(), Some(Destination));
    }

    #[test]
    fn payload_limit_and_diagnostics_are_independent_of_content() {
        let mut guard = guard();
        let req = Request {
            raw_url: "https://api.example.test/?prompt=private",
            payload: b"12345",
            ..request()
        };
        let denial = admit(&mut guard, LIVE, 100, req).err().unwrap();
        assert_eq!(format!("{denial:?}"), "PayloadTooLarge");
        let req = Request {
            payload: b"data",
            ..request()
        };
        let admission = admit(&mut guard, LIVE, 1, req).unwrap();
        let denial = admission
            .dispatch(DNS, |_, _, _| Err(Forbidden))
            .err()
            .unwrap();
        assert_eq!(format!("{denial:?}"), "Transport");
        assert_eq!(send(&mut guard, LIVE, 0, None).err(), Some(InvalidTime));
    }
}
