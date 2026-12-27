//! RFC 8461 policy fetch admission. Keep one cache per authenticated tenant.
//! Provision the destination and generation from trusted routing state. Persist
//! terminal evidence and clock floors across restarts in the caller.
//!
//! Serialize discovery and fetches for each binding. TXT ids are opaque and
//! case sensitive (§3.1), so order them by a trusted discovery sequence. Never
//! renew a TTL from DNS. On failure, consult a still-fresh policy or defer.
//! Check the actual MX and SMTP TLS independently on every delivery attempt.
#![forbid(unsafe_code)]

use crate::mta_sts_enforcement_guard::{parse_policy, ParseError};
pub use crate::mta_sts_enforcement_guard::{
    Mode, Policy, MAX_AGE_SECONDS, MAX_DOMAINS_PER_TENANT, MAX_POLICY_BYTES,
};
pub use crate::mtasts_cache_guard::MAX_RETIRED_IDS;
use setjoin_authz::ssrf::blocked;
use setjoin_contracts::ids::Generation;
use std::net::{IpAddr, SocketAddr};

const MAX_ANSWERS: usize = 32;
const PREFIX: &str = "mta-sts.";
const PATH: &str = "/.well-known/mta-sts.txt";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Revoked,
    Disabled,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Disabled,
    InvalidClock,
    InvalidId,
    StaleRefresh,
    ConflictingId,
    UnsafeDns,
    WrongEndpoint,
    Redirect,
    InvalidResponse,
    InvalidPolicy,
    DowngradeBlocked,
    RefreshRequired,
    Capacity,
}

/// Trusted transport evidence for the complete GET. Supply the actual socket
/// and URL and the DNS name verified by a successful Web PKI check on it.
pub struct Response<'a> {
    pub url: &'a str,
    pub peer: SocketAddr,
    pub verified_for: Option<&'a str>,
    pub redirects: u32,
    pub status: u16,
    pub fetched_at: i64,
    pub body: &'a [u8],
}

fn check_clock(now: i64, floor: i64) -> Result<(), Denial> {
    let headroom = i64::try_from(MAX_AGE_SECONDS).map_err(|_| Denial::InvalidClock)?;
    if now < 0 || now < floor || now.checked_add(headroom).is_none() {
        return Err(Denial::InvalidClock);
    }
    Ok(())
}

fn policy_host(domain: &str) -> Result<String, Denial> {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    // Leave room for the discovery owner too. Reject URL syntax before
    // normalization, and all literal addresses including legacy IPv4 forms.
    if name.len() > 253 - "_mta-sts.".len()
        || !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidBinding);
    }
    let Ok(url::Host::Domain(mut host)) = url::Host::parse(name) else {
        return Err(Denial::InvalidBinding);
    };
    if !host.eq_ignore_ascii_case(name)
        || host
            .split('.')
            .any(|s| matches!(s, "localhost" | "metadata" | "instance-data"))
        || matches!(
            host.rsplit('.').next(),
            Some("local" | "internal" | "lan" | "home" | "onion")
        )
    {
        return Err(Denial::InvalidBinding);
    }
    host.try_reserve(PREFIX.len())
        .map_err(|_| Denial::Capacity)?;
    host.insert_str(0, PREFIX);
    Ok(host)
}

fn public_address(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        // Also exclude the platform virtual address and require native
        // global IPv6 unicast, excluding transition and special-use space.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

fn validated_policy(body: &[u8]) -> Result<Policy, Denial> {
    let policy = parse_policy(body).map_err(|error| match error {
        ParseError::Capacity => Denial::Capacity,
        _ => Denial::InvalidPolicy,
    })?;
    // The shared bounded parser permits an MX-less withdrawal. This profile
    // requires at least one validated pattern in every mode.
    if policy.mode() == Mode::None
        && !body
            .split(|&b| b == b'\n')
            .any(|line| line.starts_with(b"mx:"))
    {
        return Err(Denial::InvalidPolicy);
    }
    Ok(policy)
}

pub struct PolicyCache {
    tenant_id: i64,
    guards: Vec<Guard>,
    reclaimed_at: i64,
}

impl PolicyCache {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            guards: Vec::new(),
            reclaimed_at: 0,
        })
    }

    /// Admit only trusted destinations. The policy host cannot be changed
    /// by a response or by rebinding the same identity to a different name.
    pub fn bind(&mut self, binding: Binding, domain: &str) -> Result<&mut Guard, Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.domain_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        let host = policy_host(domain)?;
        if let Some(index) = self.guards.iter().position(|g| g.binding == binding) {
            return self
                .guards
                .get_mut(index)
                .filter(|g| g.host == host)
                .ok_or(Denial::InvalidBinding);
        }
        if self.guards.len() >= MAX_DOMAINS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        self.guards.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.guards.push(Guard {
            binding,
            host,
            terminal: None,
            last_now: self.reclaimed_at,
            enforce_until: 0,
            current: None,
            retired: Vec::new(),
        });
        self.guards.last_mut().ok_or(Denial::Capacity)
    }

    /// Discard expired history and release idle slots before admitting more
    /// destinations. Terminal evidence and unexpired downgrade pins survive.
    pub fn reclaim(&mut self, now: i64) -> Result<(), Denial> {
        check_clock(now, self.reclaimed_at)?;
        if self.guards.iter().any(|g| now < g.last_now) {
            return Err(Denial::InvalidClock);
        }
        self.reclaimed_at = now;
        self.guards.retain_mut(|g| {
            g.last_now = now;
            g.retired.retain(|(_, until)| now < *until);
            g.terminal.is_some()
                || now < g.enforce_until
                || g.current.as_ref().is_some_and(|p| now < p.expires_at)
                || !g.retired.is_empty()
        });
        Ok(())
    }
}

struct Entry {
    id: String,
    sequence: u64,
    expires_at: i64,
    policy: Policy,
}

pub struct Guard {
    binding: Binding,
    host: String,
    terminal: Option<Denial>,
    last_now: i64,
    enforce_until: i64,
    current: Option<Entry>,
    retired: Vec<(String, i64)>,
}

impl Guard {
    /// Record terminal evidence even when the fetch is abandoned or the
    /// clock is unavailable. Only the matching binding may see its latch.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.status {
            Status::Active => return Ok(()),
            Status::Revoked => Denial::Revoked,
            Status::Disabled => Denial::Disabled,
        };
        self.terminal = Some(reason);
        self.current = None;
        self.retired = Vec::new();
        Err(reason)
    }

    pub fn cached(&mut self, live: Live, now: i64) -> Result<&Policy, Denial> {
        self.observe(live)?;
        check_clock(now, self.last_now)?;
        self.last_now = now;
        self.current
            .as_ref()
            .filter(|p| now < p.expires_at)
            .map(|p| &p.policy)
            .ok_or(Denial::RefreshRequired)
    }

    /// Resolve the supplied absolute host without search suffixes. Return
    /// every A/AAAA answer, or an empty slice on failure. Sequence numbers
    /// are assigned before fetching, including on same-id revalidation.
    pub fn plan<'g, 'dns>(
        &'g mut self,
        live: Live,
        now: i64,
        id: &str,
        sequence: u64,
        resolve: impl FnOnce(&str) -> &'dns [IpAddr],
    ) -> Result<Plan<'g>, Denial> {
        self.observe(live)?;
        check_clock(now, self.last_now)?;
        if !(1..=32).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Denial::InvalidId);
        }
        if sequence == 0
            || self
                .current
                .as_ref()
                .is_some_and(|p| sequence <= p.sequence)
        {
            return Err(Denial::StaleRefresh);
        }
        if self
            .retired
            .iter()
            .any(|(other, until)| other == id && now < *until)
        {
            return Err(Denial::ConflictingId);
        }
        let answers = resolve(&self.host);
        if answers.len() > MAX_ANSWERS || !answers.iter().copied().all(public_address) {
            return Err(Denial::UnsafeDns);
        }
        let peer = *answers.first().ok_or(Denial::UnsafeDns)?;
        let mut owned_id = String::new();
        owned_id
            .try_reserve_exact(id.len())
            .map_err(|_| Denial::Capacity)?;
        owned_id.push_str(id);
        let mut url = String::new();
        url.try_reserve_exact("https://".len() + 253 + PATH.len())
            .map_err(|_| Denial::Capacity)?;
        url.push_str("https://");
        url.push_str(&self.host);
        url.push_str(PATH);
        Ok(Plan {
            guard: self,
            started_at: now,
            id: owned_id,
            sequence,
            url,
            peer: SocketAddr::new(peer, 443),
        })
    }
}

/// Single-use direct GET. Disable redirects, proxies, retries and further DNS
/// resolution. Pin the socket, use the URL host for SNI and verification, and
/// enforce MAX_POLICY_BYTES while reading, including after decompression.
pub struct Plan<'g> {
    guard: &'g mut Guard,
    started_at: i64,
    id: String,
    sequence: u64,
    url: String,
    peer: SocketAddr,
}

impl<'g> Plan<'g> {
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn connect_to(&self) -> SocketAddr {
        self.peer
    }

    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        self.guard.observe(live)
    }

    /// TTL runs from fetch completion, exclusive of the deadline. Zero age
    /// and authenticated withdrawal are valid only for the receiving attempt.
    pub fn finish(
        self,
        live: Live,
        now: i64,
        response: Response<'_>,
    ) -> Result<&'g Policy, Denial> {
        let guard = self.guard;
        guard.observe(live)?;
        check_clock(now, self.started_at)?;
        let at = response.fetched_at;
        if at < self.started_at || at > now {
            return Err(Denial::InvalidClock);
        }
        if response.redirects != 0 || (300..400).contains(&response.status) {
            return Err(Denial::Redirect);
        }
        if response.url != self.url
            || response.peer != self.peer
            || response.verified_for != Some(guard.host.as_str())
        {
            return Err(Denial::WrongEndpoint);
        }
        if response.status != 200 {
            return Err(Denial::InvalidResponse);
        }
        let policy = validated_policy(response.body)?;
        let ttl = i64::try_from(policy.max_age_seconds()).map_err(|_| Denial::InvalidPolicy)?;
        let deadline = at.checked_add(ttl).ok_or(Denial::InvalidClock)?;
        if now >= deadline && !(ttl == 0 && now == at) {
            return Err(Denial::StaleRefresh);
        }
        if policy.mode() != Mode::Enforce && at < guard.enforce_until {
            return Err(Denial::DowngradeBlocked);
        }
        if guard
            .current
            .as_ref()
            .is_some_and(|old| old.id == self.id && old.policy != policy)
        {
            return Err(Denial::ConflictingId);
        }
        let rotate = guard
            .current
            .as_ref()
            .is_some_and(|old| old.id != self.id && now < old.expires_at);
        if rotate {
            guard.retired.retain(|(_, until)| now < *until);
            if guard.retired.len() >= MAX_RETIRED_IDS {
                return Err(Denial::Capacity);
            }
            guard.retired.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        // A shorter enforce refresh must not erase the earlier protection.
        if policy.mode() == Mode::Enforce {
            guard.enforce_until = guard.enforce_until.max(deadline);
        }
        let expires_at = if policy.mode() == Mode::None {
            at
        } else {
            deadline
        };
        if let Some(old) = guard.current.take().filter(|_| rotate) {
            guard.retired.push((old.id, old.expires_at));
        }
        guard.last_now = now;
        let entry = guard.current.insert(Entry {
            id: self.id,
            sequence: self.sequence,
            expires_at,
            policy,
        });
        Ok(&entry.policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Denial::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        domain_id: 11,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: KEY,
        status: Status::Active,
    };
    const DOMAIN: &str = "recipient.example";
    const HOST: &str = "mta-sts.recipient.example";
    const URL: &str = "https://mta-sts.recipient.example/.well-known/mta-sts.txt";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    const STRONG: &str = "version: STSv1\nmode: enforce\nmx: *.relay.example\nmax_age: 10";
    const TEST: &str = "version: STSv1\nmode: testing\nmx: mail.relay.example\nmax_age: 10";
    const NONE: &str = "version: STSv1\nmode: none\nmx: mail.relay.example\nmax_age: 10";

    fn cache() -> PolicyCache {
        PolicyCache::new(KEY.tenant_id).unwrap()
    }

    fn plan<'g>(guard: &'g mut Guard, now: i64, id: &str, seq: u64) -> Result<Plan<'g>, Denial> {
        guard.plan(LIVE, now, id, seq, |host| {
            assert_eq!(host, HOST);
            &[IP]
        })
    }

    fn response(at: i64, body: &str) -> Response<'_> {
        Response {
            url: URL,
            peer: SocketAddr::new(IP, 443),
            verified_for: Some(HOST),
            redirects: 0,
            status: 200,
            fetched_at: at,
            body: body.as_bytes(),
        }
    }

    fn fetch(guard: &mut Guard, now: i64, id: &str, seq: u64, body: &str) -> Result<Mode, Denial> {
        plan(guard, now, id, seq)?
            .finish(LIVE, now, response(now, body))
            .map(Policy::mode)
    }

    #[test]
    fn binding_before_latch_and_latch_before_clock_or_transport() {
        assert!(matches!(PolicyCache::new(0), Err(InvalidBinding)));
        let foreign = [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                domain_id: 12,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ];
        for (status, reason) in [(Status::Revoked, Revoked), (Status::Disabled, Disabled)] {
            let mut cache = cache();
            for binding in [
                foreign[0],
                foreign[3],
                Binding {
                    domain_id: 0,
                    ..KEY
                },
            ] {
                assert!(matches!(cache.bind(binding, DOMAIN), Err(InvalidBinding)));
            }
            let g = cache.bind(KEY, DOMAIN).unwrap();
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, status }), Err(InvalidBinding));
            }
            fetch(g, 1, "A", 1, STRONG).unwrap();
            let evidence = Live { status, ..LIVE };
            assert_eq!(
                g.plan(evidence, -1, "", 0, |_| unreachable!()).err(),
                Some(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(g.cached(LIVE, i64::MAX), Err(reason));
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, status }), Err(InvalidBinding));
            }
            cache.reclaim(25).unwrap();
            assert!(matches!(
                cache.bind(KEY, "other.example"),
                Err(InvalidBinding)
            ));
            let same = cache.bind(KEY, "RECIPIENT.Example.").unwrap();
            assert_eq!(same.cached(LIVE, 25), Err(reason));
            let other = cache.bind(foreign[1], "other.example").unwrap();
            assert_eq!(
                other.observe(Live {
                    binding: foreign[1],
                    ..LIVE
                }),
                Ok(())
            );
        }
    }

    #[test]
    fn terminal_evidence_during_fetch_survives_invalid_completion_or_cancellation() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        let p = plan(g, 0, "A", 1).unwrap();
        let revoked = Live {
            status: Status::Revoked,
            ..LIVE
        };
        assert_eq!(p.finish(revoked, -1, response(-1, "")), Err(Revoked));
        assert_eq!(g.observe(LIVE), Err(Revoked));

        let mut second = PolicyCache::new(KEY.tenant_id).unwrap();
        let g = second.bind(KEY, DOMAIN).unwrap();
        {
            let mut p = plan(g, 1, "A", 1).unwrap();
            assert_eq!(
                p.observe(Live {
                    status: Status::Disabled,
                    ..LIVE
                }),
                Err(Disabled)
            );
        }
        assert_eq!(g.observe(LIVE), Err(Disabled));
    }

    #[test]
    fn reject_ambiguous_names_and_unsafe_or_mixed_answers_before_connect() {
        let mut cache = cache();
        for domain in [
            "",
            "example",
            ".a.example",
            "a..example",
            "-a.example",
            "a.example..",
            "evil@example.org",
            "a.example:443",
            "a.example/path",
            "a%2eexample",
            "127.1",
            "0177.0.0.1",
            "0x7f.1",
            "2130706433",
            "8.8.8.8",
            "[::1]",
            "metadata.google.internal",
            "instance-data.example",
            "a.localhost",
            "a\u{000c}.example",
            "a\u{115f}.example",
            "a\u{e0100}.example",
            &format!("{}.example", "a".repeat(64)),
        ] {
            assert!(matches!(cache.bind(KEY, domain), Err(InvalidBinding)));
        }
        let g = cache.bind(KEY, DOMAIN).unwrap();
        for addr in [
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "192.168.0.1",
            "::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "fe80::1",
            "2001:db8::1",
        ] {
            let mixed = [IP, addr.parse().unwrap()];
            assert_eq!(g.plan(LIVE, 1, "A", 1, |_| &mixed).err(), Some(UnsafeDns));
        }
        assert_eq!(g.plan(LIVE, 1, "A", 1, |_| &[]).err(), Some(UnsafeDns));
        assert_eq!(
            g.plan(LIVE, 1, "A", 1, |_| &[IP; MAX_ANSWERS + 1]).err(),
            Some(UnsafeDns)
        );
        let ipv6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
        let answers = [ipv6, IP];
        let p = g.plan(LIVE, 1, "A", 1, |_| &answers).unwrap();
        assert_eq!(p.url(), URL);
        assert_eq!(p.connect_to(), SocketAddr::new(ipv6, 443));
        assert_eq!(p.finish(LIVE, 1, response(1, STRONG)), Err(WrongEndpoint));
    }

    #[test]
    fn only_the_exact_direct_authenticated_https_200_can_refresh() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        fetch(g, 0, "A", 1, STRONG).unwrap();
        for url in [
            "http://mta-sts.recipient.example/.well-known/mta-sts.txt",
            "https://recipient.example/.well-known/mta-sts.txt",
            "https://mta-sts.recipient.example.evil/.well-known/mta-sts.txt",
            "https://mta-sts.recipient.example@evil.example/.well-known/mta-sts.txt",
            "https://mta-sts.recipient.example:444/.well-known/mta-sts.txt",
            "https://mta-sts.recipient.example/a/../.well-known/mta-sts.txt",
            "https://169.254.169.254/.well-known/mta-sts.txt",
            &format!("{URL}?q"),
            &format!("{URL}#fragment"),
            &format!("{URL}/"),
        ] {
            let r = Response {
                url,
                ..response(20, STRONG)
            };
            assert_eq!(
                plan(g, 20, "B", 2).unwrap().finish(LIVE, 20, r),
                Err(WrongEndpoint)
            );
        }
        for (r, error) in [
            (
                Response {
                    peer: SocketAddr::new(IP, 80),
                    ..response(20, STRONG)
                },
                WrongEndpoint,
            ),
            (
                Response {
                    verified_for: None,
                    ..response(20, STRONG)
                },
                WrongEndpoint,
            ),
            (
                Response {
                    verified_for: Some(DOMAIN),
                    ..response(20, STRONG)
                },
                WrongEndpoint,
            ),
            (
                Response {
                    status: 302,
                    ..response(20, STRONG)
                },
                Redirect,
            ),
            (
                Response {
                    redirects: 1,
                    ..response(20, STRONG)
                },
                Redirect,
            ),
            (
                Response {
                    status: 206,
                    ..response(20, STRONG)
                },
                InvalidResponse,
            ),
        ] {
            assert_eq!(plan(g, 20, "B", 2).unwrap().finish(LIVE, 20, r), Err(error));
        }
        assert_eq!(g.cached(LIVE, 9).unwrap().mode(), Mode::Enforce);
        assert_eq!(g.cached(LIVE, 10), Err(RefreshRequired));
    }

    #[test]
    fn invalid_clock_and_policy_cannot_advance_time_or_install_ids() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        fetch(g, 2, "A", 1, STRONG).unwrap();
        for now in [-1, 1, i64::MAX, i64::MAX - 1] {
            assert_eq!(g.cached(LIVE, now), Err(InvalidClock));
            assert_eq!(
                g.plan(LIVE, now, "B", 2, |_| unreachable!()).err(),
                Some(InvalidClock)
            );
        }
        for (at, now) in [(2, 5), (6, 5), (3, i64::MAX), (i64::MAX, i64::MAX)] {
            let p = plan(g, 3, "B", 2).unwrap();
            assert_eq!(p.finish(LIVE, now, response(at, STRONG)), Err(InvalidClock));
        }
        for body in [
            STRONG.replace("STSv1", "STSv2"),
            STRONG.replace("STSv1", "stsv1"),
            STRONG.replace("version:", "Version:"),
            STRONG.replace("10", "31557601"),
            TEST.replace("10", "4294967296"),
            NONE.replace("10", "31557601"),
            STRONG.replace("10", "-0"),
            STRONG.replace("10", "+1"),
            STRONG.replace("10", "0.5"),
            STRONG.replace("10", "00000000000"),
            format!("{STRONG}\nversion: STSv1"),
            format!("{STRONG}\nmx: 0177.0.0.1"),
            format!("{STRONG}\nmx: *.*.relay.example"),
            "x".repeat(MAX_POLICY_BYTES + 1),
        ] {
            assert_eq!(fetch(g, 100, "B", 2, &body), Err(InvalidPolicy));
        }
        for mode in ["none", "enforce", "testing"] {
            let no_mx = format!("version: STSv1\nmode: {mode}\nx-note: mx: a.example\nmax_age: 1");
            assert_eq!(fetch(g, 100, "B", 2, &no_mx), Err(InvalidPolicy));
        }
        for c in [
            '\x0c',
            '\u{85}',
            '\u{a0}',
            '\u{202e}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe0f}',
            '\u{e0100}',
        ] {
            let bad = format!("{STRONG}\nx-note: ok{c}");
            assert_eq!(fetch(g, 100, "B", 2, &bad), Err(InvalidPolicy));
        }
        assert_eq!(g.cached(LIVE, 3).unwrap().max_age_seconds(), 10);
        let max = STRONG.replace("10", "31557600").replace('\n', "\r\n");
        assert_eq!(fetch(g, 3, "B", 2, &max), Ok(Mode::Enforce));
        assert_eq!(
            g.cached(LIVE, 3).unwrap().max_age_seconds(),
            MAX_AGE_SECONDS
        );
    }

    #[test]
    fn completion_anchors_exclusive_ttl_and_zero_age_is_single_use() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        let p = plan(g, 1, "A", 1).unwrap();
        let policy = p.finish(LIVE, 8, response(3, STRONG)).unwrap();
        assert!(policy.matches_mx("MAIL.relay.example."));
        assert!(!policy.matches_mx("a.b.relay.example"));
        assert_eq!(g.cached(LIVE, 12).unwrap().mode(), Mode::Enforce);
        assert_eq!(g.cached(LIVE, 13), Err(RefreshRequired));
        assert_eq!(g.cached(LIVE, 12), Err(InvalidClock));
        let zero = STRONG.replace("10", "0");
        for body in [STRONG, &zero] {
            let p = plan(g, 13, "B", 2).unwrap();
            assert_eq!(p.finish(LIVE, 23, response(13, body)), Err(StaleRefresh));
        }
        assert_eq!(fetch(g, 13, "B", 2, &zero), Ok(Mode::Enforce));
        assert_eq!(g.cached(LIVE, 13), Err(RefreshRequired));
    }

    #[test]
    fn shorter_refresh_cannot_erase_enforcement_or_allow_delayed_downgrade() {
        for weaker in [TEST, NONE] {
            let mut cache = cache();
            let g = cache.bind(KEY, DOMAIN).unwrap();
            fetch(g, 0, "A", 1, STRONG).unwrap();
            assert_eq!(fetch(g, 1, "B", 2, weaker), Err(DowngradeBlocked));
            assert_eq!(g.cached(LIVE, 1).unwrap().mode(), Mode::Enforce);
            fetch(g, 2, "B", 2, &STRONG.replace("10", "1")).unwrap();
            cache.reclaim(3).unwrap();
            let g = cache.bind(KEY, DOMAIN).unwrap();
            assert_eq!(g.cached(LIVE, 3), Err(RefreshRequired));
            let p = plan(g, 9, "C", 3).unwrap();
            assert_eq!(
                p.finish(LIVE, 10, response(9, weaker)),
                Err(DowngradeBlocked)
            );
            if weaker == NONE {
                assert_eq!(fetch(g, 10, "C", 3, weaker), Ok(Mode::None));
                assert_eq!(g.cached(LIVE, 10), Err(RefreshRequired));
            } else {
                assert_eq!(fetch(g, 10, "C", 3, weaker), Ok(Mode::Testing));
                assert_eq!(g.cached(LIVE, 10).unwrap().mode(), Mode::Testing);
            }
        }
    }

    #[test]
    fn opaque_ids_require_ordered_discovery_and_cannot_rebind_or_replay() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        for id in ["", "a.b", "a-b", "A\n", "a\u{fe00}", &"A".repeat(33)] {
            assert_eq!(
                g.plan(LIVE, 0, id, 1, |_| unreachable!()).err(),
                Some(InvalidId)
            );
        }
        fetch(g, 0, "z", 3, TEST).unwrap();
        for seq in [0, 1, 3] {
            assert_eq!(plan(g, 1, "Z", seq).err(), Some(StaleRefresh));
        }
        for body in [
            STRONG,
            &TEST.replace("mail.", "other."),
            &TEST.replace("10", "9"),
        ] {
            assert_eq!(fetch(g, 1, "z", 4, body), Err(ConflictingId));
        }
        fetch(g, 1, "z", 4, TEST).unwrap();
        fetch(g, 1, "Z", 5, TEST).unwrap();
        assert_eq!(plan(g, 10, "z", 6).err(), Some(ConflictingId));
        assert_eq!(fetch(g, 11, "z", 6, STRONG), Ok(Mode::Enforce));
    }

    #[test]
    fn full_replay_history_is_local_and_expired_slots_are_reclaimed() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        for n in 0..=MAX_RETIRED_IDS {
            fetch(g, 0, &n.to_string(), n as u64 + 1, STRONG).unwrap();
        }
        let next = MAX_RETIRED_IDS as u64 + 2;
        assert_eq!(fetch(g, 1, "new", next, STRONG), Err(Capacity));
        assert_eq!(g.cached(LIVE, 1).unwrap().mode(), Mode::Enforce);
        let other = Live {
            binding: Binding {
                domain_id: 20,
                ..KEY
            },
            ..LIVE
        };
        let g = cache.bind(other.binding, "other.example").unwrap();
        assert!(g.plan(other, 1, "0", 1, |_| &[IP]).is_ok());
        let g = cache.bind(KEY, DOMAIN).unwrap();
        assert_eq!(fetch(g, 10, "new", next, STRONG), Ok(Mode::Enforce));
        assert_eq!(fetch(g, 10, "0", next + 1, STRONG), Ok(Mode::Enforce));
        for n in 2..MAX_DOMAINS_PER_TENANT {
            let binding = Binding {
                domain_id: 100 + n as i64,
                ..KEY
            };
            cache.bind(binding, &format!("d{n}.example")).unwrap();
        }
        let extra = Binding {
            domain_id: 99,
            ..KEY
        };
        assert!(matches!(cache.bind(extra, "next.example"), Err(Capacity)));
        assert_eq!(cache.reclaim(i64::MAX), Err(InvalidClock));
        assert_eq!(cache.reclaim(9), Err(InvalidClock));
        cache.reclaim(10).unwrap();
        assert!(cache.bind(extra, "next.example").is_ok());
        assert_eq!(
            cache
                .bind(KEY, DOMAIN)
                .unwrap()
                .cached(LIVE, 19)
                .unwrap()
                .mode(),
            Mode::Enforce
        );
        cache.reclaim(20).unwrap();
        assert!(cache.guards.is_empty());
    }

    #[test]
    fn diagnostics_omit_domain_id_mx_and_body() {
        let mut cache = cache();
        let g = cache.bind(KEY, DOMAIN).unwrap();
        let body = format!("{STRONG}\nx-note: confidential");
        let policy = plan(g, 0, "sensitiveId", 1)
            .unwrap()
            .finish(LIVE, 0, response(0, &body));
        assert_eq!(format!("{policy:?}"), "Ok(Policy([redacted]))");
        let bad = fetch(g, 1, "sensitiveId", 2, "confidential");
        assert_eq!(format!("{bad:?}"), "Err(InvalidPolicy)");
    }
}
