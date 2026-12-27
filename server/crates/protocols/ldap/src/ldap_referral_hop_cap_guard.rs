//! RFC 4511 referral admission for one direct user's search. Share the guard
//! across all continuations, siblings and retries. Serialize observations and
//! dispatch, and discard on rebind or completion. Never reset a running chase.
//!
//! Disable automatic chasing. Supply the exact target from trusted tenant
//! inventory. On success connect only to its canonical peer on port 636, with
//! fresh anonymous implicit TLS verified against its DNS name. No DNS lookup,
//! proxy, credential forwarding or reuse of the original Bind. Discard the
//! URL and authorize the continuation search separately. Never log inputs.
#![forbid(unsafe_code)]

pub use crate::ldap_modify_dn_move_guard::{DnDigest, Generation, State};
pub use crate::referral_chase_block_guard::MAX_ALLOWED_HOSTS;
pub use crate::referral_ssrf_guard::{MAX_HOPS, MAX_URI_BYTES};
use setjoin_authz::principals::UserPrincipal;
use setjoin_authz::ssrf::blocked;
use std::net::IpAddr;
use Denial::*;

/// A fresh server-issued ID for every successful Bind.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub bind_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct HostPin<'a> {
    pub host: &'a str,
    pub peer: IpAddr,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Exact DNS identities, each paired with one configured socket IP.
    pub allowed_hosts: &'a [HostPin<'a>],
    pub max_hops: usize,
    pub max_uri_bytes: usize,
    /// Restricted addresses additionally require this explicit opt-in.
    pub allow_pinned_non_public: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub quarantined: bool,
    pub policy: Policy<'a>,
    pub target_tenant_id: i64,
    pub target: HostPin<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// Capture at enqueue, before any rebind can occur.
    pub binding: Binding,
    pub uri: &'a str,
}

/// Internal categories only. Use a uniform refusal with empty diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Disabled,
    Revoked,
    Aborted,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidUri,
    LdapsRequired,
    HostDenied,
    Cycle,
    HopLimit,
    Unavailable,
}

/// Use ldap_referral_host! in the server host with url and sha2. The existing
/// LDAP digest adapter supplies SHA-256 with CtOutput equality.
pub trait HostDigest: DnDigest {
    fn valid_domain(name: &str) -> bool;
}

#[macro_export]
macro_rules! ldap_referral_host {
    ($name:ident) => {
        $crate::ldap_dn_digest!($name);

        impl $crate::ldap_referral_hop_cap_guard::HostDigest for $name {
            fn valid_domain(name: &str) -> bool {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(domain)) if domain == name)
            }
        }
    };
}

#[derive(Clone, Copy)]
struct Actor {
    id: i64,
    domain: Option<i64>,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user().get(),
            domain: user.domain_id(),
            generation: Generation(user.generation().0),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(binding.tenant_id)
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, owner: i64) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if self.id != owner {
            return Err(Forbidden);
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Pin<D> {
    name: D,
    peer: IpAddr,
    min_uri_bytes: usize,
}

impl<D: HostDigest> Pin<D> {
    fn parse(input: HostPin<'_>, invalid: Denial) -> Result<Self, Denial> {
        let peer = input.peer.to_canonical();
        let raw = input.host;
        if peer.is_unspecified() || peer.is_multicast() || raw.len() > 253 || !raw.is_ascii() {
            return Err(invalid);
        }
        let mut host = String::new();
        host.try_reserve_exact(raw.len()).map_err(|_| Unavailable)?;
        host.push_str(raw);
        host.make_ascii_lowercase();
        // URL syntax, literal addresses (including legacy IPv4 forms), empty
        // labels and IDNA mappings cannot create a second spelling of a pin.
        let (_, tld) = host.rsplit_once('.').ok_or(invalid)?;
        if tld.len() < 2
            || !tld.bytes().all(|b| b.is_ascii_alphabetic())
            || host.split('.').any(|label| {
                !(1..=63).contains(&label.len())
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || label.starts_with("xn--")
                    || matches!(
                        label,
                        "localhost" | "loopback" | "metadata" | "instance-data"
                    )
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !D::valid_domain(&host)
        {
            return Err(invalid);
        }
        let name = D::digest(host.as_bytes());
        if name == D::zero() {
            return Err(Unavailable);
        }
        let min_uri_bytes = "ldaps://".len().checked_add(host.len()).ok_or(invalid)?;
        Ok(Self {
            name,
            peer,
            min_uri_bytes,
        })
    }
}

// Extend the shared SSRF policy with platform services and special IPv6
// assignments, including 6to4, AS112, retired 6bone and documentation space.
fn public_address(peer: IpAddr) -> bool {
    if blocked(peer) {
        return false;
    }
    match peer {
        IpAddr::V4(ip) => ip.octets() != [168, 63, 129, 16],
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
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

struct Floor<D> {
    allowed_hosts: Vec<Pin<D>>,
    max_hops: usize,
    max_uri_bytes: usize,
    allow_pinned_non_public: bool,
}

impl<D: HostDigest> Floor<D> {
    fn intersection(policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if !(1..=MAX_ALLOWED_HOSTS).contains(&policy.allowed_hosts.len())
            || !(1..=MAX_HOPS).contains(&policy.max_hops)
            || !(1..=MAX_URI_BYTES).contains(&policy.max_uri_bytes)
        {
            return Err(InvalidPolicy);
        }
        let mut floor = Self {
            allowed_hosts: Vec::new(),
            max_hops: policy.max_hops,
            max_uri_bytes: policy.max_uri_bytes,
            allow_pinned_non_public: policy.allow_pinned_non_public,
        };
        if let Some(old) = held {
            floor.max_hops = floor.max_hops.min(old.max_hops);
            floor.max_uri_bytes = floor.max_uri_bytes.min(old.max_uri_bytes);
            floor.allow_pinned_non_public &= old.allow_pinned_non_public;
        }
        floor
            .allowed_hosts
            .try_reserve_exact(policy.allowed_hosts.len())
            .map_err(|_| Unavailable)?;
        for &entry in policy.allowed_hosts {
            let pin = Pin::parse(entry, InvalidPolicy)?;
            if floor
                .allowed_hosts
                .iter()
                .any(|prior| prior.name == pin.name)
            {
                return Err(InvalidPolicy);
            }
            floor.allowed_hosts.push(pin);
        }
        // A common pin must remain usable under the intersected caps.
        floor.allowed_hosts.retain(|pin| {
            pin.min_uri_bytes <= floor.max_uri_bytes
                && (floor.allow_pinned_non_public || public_address(pin.peer))
                && held.is_none_or(|old| old.allowed_hosts.contains(pin))
        });
        if floor.allowed_hosts.is_empty() {
            return Err(InvalidPolicy);
        }
        Ok(floor)
    }
}

pub struct LdapReferralHopCapGuard<D: HostDigest> {
    binding: Binding,
    owner: i64,
    state: State,
    held_floor: Floor<D>,
    last_now: i64,
    origin: Pin<D>,
    visited: Vec<Pin<D>>,
}

impl<D: HostDigest> LdapReferralHopCapGuard<D> {
    pub fn new(
        binding: Binding,
        user: &UserPrincipal,
        policy: Policy<'_>,
        origin: HostPin<'_>,
    ) -> Result<Self, Denial> {
        Self::bind(binding, user.into(), policy, origin)
    }

    fn bind(
        binding: Binding,
        actor: Actor,
        policy: Policy<'_>,
        origin: HostPin<'_>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.bind_id == 0 || binding.generation == Generation(0) {
            return Err(InvalidBinding);
        }
        actor.require_direct_user(binding)?;
        Ok(Self {
            binding,
            owner: actor.id,
            state: State::Active,
            held_floor: Floor::intersection(policy, None)?,
            last_now: 0,
            origin: Pin::parse(origin, InvalidBinding)?,
            visited: Vec::new(),
        })
    }

    /// Supply trusted lifecycle evidence even without a clock or principal.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(BindingMismatch);
        }
        self.state = self.state.max(state);
        Err(match self.state {
            State::Active => return Ok(()),
            State::Disabled => Disabled,
            State::Revoked => Revoked,
            State::Aborted => Aborted,
            State::Compromised => Compromised,
            State::Locked => Locked,
            State::Immutable => Immutable,
            State::LegalHold => LegalHold,
        })
    }

    /// Charge before dispatch, including a failed or cancelled connection.
    /// Returns only the one-based hop number. Supply monotonic seconds.
    pub fn admit(
        &mut self,
        request: Request<'_>,
        live: Live<'_>,
        user: Option<&UserPrincipal>,
        now: i64,
    ) -> Result<usize, Denial> {
        self.admit_as(request, live, || user.map(Actor::from), now)
    }

    fn admit_as(
        &mut self,
        request: Request<'_>,
        live: Live<'_>,
        actor: impl FnOnce() -> Option<Actor>,
        now: i64,
    ) -> Result<usize, Denial> {
        if request.binding != self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.state)?;
        actor()
            .ok_or(Forbidden)?
            .authorize(self.binding, self.owner)?;
        if live.quarantined {
            return Err(Quarantined);
        }
        let floor = Floor::intersection(live.policy, Some(&self.held_floor))?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(InvalidClock);
        }
        // Even a refused referral cannot undo a valid policy or time sample.
        self.held_floor = floor;
        self.last_now = now;
        let hop = self.visited.len().checked_add(1).ok_or(HopLimit)?;
        if hop > self.held_floor.max_hops {
            return Err(HopLimit);
        }
        let host = referral_host(request.uri, self.held_floor.max_uri_bytes)?;
        if live.target_tenant_id != self.binding.tenant_id
            || !host.eq_ignore_ascii_case(live.target.host)
        {
            return Err(HostDenied);
        }
        let pin = Pin::parse(live.target, HostDenied)?;
        if !self.held_floor.allowed_hosts.contains(&pin) {
            return Err(HostDenied);
        }
        if std::iter::once(&self.origin)
            .chain(&self.visited)
            .any(|prior| prior.name == pin.name || prior.peer == pin.peer)
        {
            return Err(Cycle);
        }
        self.visited.try_reserve(1).map_err(|_| Unavailable)?;
        self.visited.push(pin);
        Ok(hop)
    }
}

// Accept the sibling guard's ASCII search profile. Never follow extensions
// (including bindname), decode a second time or use the DN for authorization.
fn referral_host(uri: &str, cap: usize) -> Result<&str, Denial> {
    if uri.len() > cap || !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(InvalidUri);
    }
    let (scheme, rest) = uri.split_once("://").ok_or(InvalidUri)?;
    if !scheme.eq_ignore_ascii_case("ldaps") {
        return Err(LdapsRequired);
    }
    let (authority, search) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.strip_suffix(":636").unwrap_or(authority);
    if host.is_empty()
        || host.len() > 253
        || host.contains([':', '@', '%', '#', '?', '\\'])
        || search.contains([
            '/', '\\', '#', '"', '<', '>', '[', ']', '^', '`', '{', '|', '}',
        ])
    {
        return Err(InvalidUri);
    }
    let mut fields = search.split('?');
    let _dn = fields.next();
    let attributes = fields.next().unwrap_or_default();
    let scope = fields.next().unwrap_or_default();
    let filter = fields.next().unwrap_or_default();
    if fields.next().is_some()
        || !attributes
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-,.;*+".contains(&b))
        || !matches!(scope, "" | "base" | "one" | "sub")
        || (!filter.is_empty() && !(filter.starts_with('(') && filter.ends_with(')')))
    {
        return Err(InvalidUri);
    }
    for escape in search.split('%').skip(1) {
        let byte = escape
            .get(..2)
            .filter(|pair| pair.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or(InvalidUri)?;
        if !matches!(byte, b' '..=b'~') || matches!(byte, b'%' | b'/' | b'\\' | b'#' | b'?') {
            return Err(InvalidUri);
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    // Exercise exact identity matching without trusting a lossy test hash.
    #[derive(Eq, PartialEq)]
    struct TestDigest(Vec<u8>);

    impl DnDigest for TestDigest {
        fn digest(bytes: &[u8]) -> Self {
            Self(bytes.to_vec())
        }

        fn zero() -> Self {
            Self(Vec::new())
        }
    }

    impl HostDigest for TestDigest {
        fn valid_domain(name: &str) -> bool {
            setjoin_authz::ssrf::valid_url(&format!("https://{name}"))
        }
    }

    type Guard = LdapReferralHopCapGuard<TestDigest>;
    const BIND: Binding = Binding {
        tenant_id: 7,
        bind_id: 21,
        generation: Generation(3),
    };
    const USER: Actor = Actor {
        id: 17,
        domain: Some(7),
        generation: Generation(3),
        direct: true,
    };
    const ORIGIN: HostPin<'static> = HostPin {
        host: "origin.example.org",
        peer: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    };
    const A: HostPin<'static> = HostPin {
        host: "a.example.org",
        peer: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    };
    const B: HostPin<'static> = HostPin {
        host: "b.example.org",
        peer: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    };
    const LOCAL: HostPin<'static> = HostPin {
        host: "d.example.org",
        peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    const POLICY: Policy<'static> = Policy {
        allowed_hosts: &[A, B, LOCAL],
        max_hops: MAX_HOPS,
        max_uri_bytes: MAX_URI_BYTES,
        allow_pinned_non_public: true,
    };
    const LIVE: Live<'static> = Live {
        binding: BIND,
        state: State::Active,
        quarantined: false,
        policy: POLICY,
        target_tenant_id: 7,
        target: A,
    };
    const REQUEST: Request<'static> = Request {
        binding: BIND,
        uri: "ldaps://a.example.org",
    };

    fn guard() -> Result<Guard, Denial> {
        Guard::bind(BIND, USER, POLICY, ORIGIN)
    }

    fn follow(g: &mut Guard, live: Live<'_>, now: i64) -> Result<usize, Denial> {
        let uri = format!("ldaps://{}", live.target.host);
        g.admit_as(
            Request {
                uri: &uri,
                ..REQUEST
            },
            live,
            || Some(USER),
            now,
        )
    }

    #[test]
    fn invalid_bind_and_direct_user_checks_precede_policy() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BIND
            },
            Binding { bind_id: 0, ..BIND },
            Binding {
                generation: Generation(0),
                ..BIND
            },
        ] {
            assert_eq!(
                Guard::bind(binding, USER, POLICY, ORIGIN).err(),
                Some(InvalidBinding)
            );
        }
        let mut g = guard()?;
        let bad = Live {
            policy: Policy {
                allowed_hosts: &[],
                ..POLICY
            },
            quarantined: true,
            ..LIVE
        };
        for actor in [
            Actor { id: 0, ..USER },
            Actor { id: 23, ..USER },
            Actor {
                direct: false,
                ..USER
            },
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                generation: Generation(0),
                ..USER
            },
            Actor {
                generation: Generation(4),
                ..USER
            },
        ] {
            for quarantined in [false, true] {
                assert_eq!(
                    g.admit_as(REQUEST, Live { quarantined, ..bad }, || Some(actor), -1),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.admit(REQUEST, bad, None, i64::MAX), Err(Forbidden));
        assert_eq!(follow(&mut g, bad, -1), Err(Quarantined));
        assert_eq!(follow(&mut g, LIVE, 0), Ok(1));
        Ok(())
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_set_latches() -> Result<(), Denial> {
        let mut g = guard()?;
        let bad = Live {
            state: State::LegalHold,
            quarantined: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BIND
            },
            Binding {
                bind_id: 22,
                ..BIND
            },
            Binding {
                generation: Generation(4),
                ..BIND
            },
        ] {
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(g.admit(foreign, bad, None, -1), Err(BindingMismatch));
            assert_eq!(
                g.admit(REQUEST, Live { binding, ..bad }, None, -1),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(binding, State::Compromised), Err(BindingMismatch));
        }
        assert_eq!(follow(&mut g, LIVE, 1), Ok(1));
        let revoked = Live {
            state: State::Revoked,
            ..bad
        };
        assert_eq!(g.admit(REQUEST, revoked, None, -1), Err(Revoked));
        let other = Binding {
            bind_id: 22,
            ..BIND
        };
        assert_eq!(
            g.admit(
                Request {
                    binding: other,
                    ..REQUEST
                },
                bad,
                None,
                -1
            ),
            Err(BindingMismatch)
        );
        assert_eq!(g.observe(other, State::LegalHold), Err(BindingMismatch));
        assert_eq!(g.observe(BIND, State::Active), Err(Revoked));
        assert_eq!(g.observe(BIND, State::Disabled), Err(Revoked));
        for (state, reason) in [
            (State::Aborted, Aborted),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(g.observe(BIND, state), Err(reason));
            assert_eq!(g.admit(REQUEST, revoked, None, i64::MAX), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn tightening_survives_denial_and_stale_looser_policy() -> Result<(), Denial> {
        let mut g = guard()?;
        let tight = Policy {
            allowed_hosts: &[A, LOCAL],
            max_hops: 1,
            max_uri_bytes: REQUEST.uri.len(),
            allow_pinned_non_public: false,
        };
        let downgrade = Request {
            uri: "ldap://a.example.org",
            ..REQUEST
        };
        assert_eq!(
            g.admit_as(
                downgrade,
                Live {
                    policy: tight,
                    ..LIVE
                },
                || Some(USER),
                3
            ),
            Err(LdapsRequired)
        );
        assert_eq!(follow(&mut g, LIVE, 2), Err(InvalidClock));
        for target in [B, LOCAL] {
            assert_eq!(follow(&mut g, Live { target, ..LIVE }, 3), Err(HostDenied));
        }
        let long = Request {
            uri: "ldaps://a.example.org/",
            ..REQUEST
        };
        assert_eq!(g.admit_as(long, LIVE, || Some(USER), 3), Err(InvalidUri));
        assert_eq!(follow(&mut g, LIVE, 3), Ok(1));
        assert_eq!(follow(&mut g, LIVE, 3), Err(HopLimit));
        Ok(())
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_after_a_hop() -> Result<(), Denial> {
        let mut g = guard()?;
        let policy = Policy {
            allowed_hosts: &[A, B],
            ..POLICY
        };
        assert_eq!(follow(&mut g, Live { policy, ..LIVE }, 1), Ok(1));
        let changed = HostPin { peer: A.peer, ..B };
        for allowed_hosts in [&[LOCAL][..], &[changed][..]] {
            let disjoint = Policy {
                allowed_hosts,
                max_hops: 1,
                ..POLICY
            };
            assert_eq!(
                follow(
                    &mut g,
                    Live {
                        policy: disjoint,
                        ..LIVE
                    },
                    99
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(follow(&mut g, LIVE, 2), Err(Cycle));
        assert_eq!(follow(&mut g, Live { target: B, ..LIVE }, 2), Ok(2));
        Ok(())
    }

    #[test]
    fn common_host_must_fit_the_intersected_uri_cap() -> Result<(), Denial> {
        let mut g = guard()?;
        let short = HostPin { host: "s.org", ..B };
        let hosts = [short, A];
        let policy = Policy {
            allowed_hosts: &hosts,
            max_uri_bytes: "ldaps://s.org".len(),
            ..POLICY
        };
        // Valid on its own, but only A is common and its URI cannot fit.
        assert!(Guard::bind(BIND, USER, policy, ORIGIN).is_ok());
        assert_eq!(
            follow(&mut g, Live { policy, ..LIVE }, 99),
            Err(InvalidPolicy)
        );
        assert_eq!(follow(&mut g, LIVE, 0), Ok(1));
        Ok(())
    }

    #[test]
    fn invalid_samples_do_not_poison_clock_floor_or_history() -> Result<(), Denial> {
        let mut g = guard()?;
        let tight = Policy {
            allowed_hosts: &[B],
            max_hops: 1,
            ..POLICY
        };
        for now in [-1, i64::MAX] {
            assert_eq!(
                follow(
                    &mut g,
                    Live {
                        policy: tight,
                        ..LIVE
                    },
                    now
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            Policy {
                allowed_hosts: &[],
                ..POLICY
            },
            Policy {
                allowed_hosts: &[A; MAX_ALLOWED_HOSTS + 1],
                ..POLICY
            },
            Policy {
                allowed_hosts: &[
                    A,
                    HostPin {
                        host: "A.Example.org",
                        ..B
                    },
                ],
                ..POLICY
            },
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..POLICY
            },
            Policy {
                max_uri_bytes: 0,
                ..tight
            },
            Policy {
                max_uri_bytes: MAX_URI_BYTES + 1,
                ..tight
            },
        ] {
            assert_eq!(
                follow(&mut g, Live { policy, ..LIVE }, 99),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(follow(&mut g, LIVE, 0), Ok(1));
        assert_eq!(follow(&mut g, Live { target: B, ..LIVE }, 1), Ok(2));
        Ok(())
    }

    #[test]
    fn restricted_peers_need_both_opt_in_and_the_exact_pin() -> Result<(), Denial> {
        for address in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "fc00::1",
            "fe80::1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "3ffe::1",
            "2620:4f:8000::1",
            "192.31.196.1",
            "192.175.48.1",
            "2002::1",
            "64:ff9b::1",
        ] {
            let peer = address.parse::<IpAddr>().unwrap();
            let target = HostPin { peer, ..B };
            let pins = [A, target];
            let policy = Policy {
                allowed_hosts: &pins,
                ..POLICY
            };
            let mut g = Guard::bind(BIND, USER, policy, ORIGIN)?;
            let restricted = Policy {
                allow_pinned_non_public: false,
                ..policy
            };
            let live = Live {
                target,
                policy,
                ..LIVE
            };
            assert_eq!(
                follow(
                    &mut g,
                    Live {
                        policy: restricted,
                        ..live
                    },
                    1
                ),
                Err(HostDenied)
            );
            assert_eq!(follow(&mut g, live, 2), Err(HostDenied));
            let mut fresh = Guard::bind(BIND, USER, policy, ORIGIN)?;
            assert_eq!(
                follow(&mut fresh, Live { target: B, ..live }, 1),
                Err(HostDenied)
            );
            assert_eq!(follow(&mut fresh, live, 2), Ok(1));
        }
        Ok(())
    }

    #[test]
    fn origin_and_visited_cycles_include_aliases_and_mapped_peers() -> Result<(), Denial> {
        let alias = HostPin {
            host: "alias.example.org",
            peer: "::ffff:1.1.1.1".parse().unwrap(),
        };
        let back = HostPin {
            host: "back.example.org",
            ..ORIGIN
        };
        let pins = [ORIGIN, A, alias, back, B];
        let policy = Policy {
            allowed_hosts: &pins,
            max_hops: 2,
            ..POLICY
        };
        let mut g = Guard::bind(BIND, USER, policy, ORIGIN)?;
        for target in [ORIGIN, back] {
            assert_eq!(
                follow(
                    &mut g,
                    Live {
                        policy,
                        target,
                        ..LIVE
                    },
                    1
                ),
                Err(Cycle)
            );
        }
        let live = Live { policy, ..LIVE };
        let request = Request {
            uri: "LDAPS://A.Example.org:636/ou=One%20Two?cn?sub?(cn=*)",
            ..REQUEST
        };
        assert_eq!(g.admit_as(request, live, || Some(USER), 1), Ok(1));
        for target in [alias, A] {
            assert_eq!(follow(&mut g, Live { target, ..live }, 1), Err(Cycle));
        }
        assert_eq!(follow(&mut g, Live { target: B, ..live }, 1), Ok(2));
        assert_eq!(follow(&mut g, live, 1), Err(HopLimit));
        Ok(())
    }

    #[test]
    fn exact_authority_and_search_framing_only() -> Result<(), Denial> {
        let mut g = guard()?;
        for uri in [
            "ldap://a.example.org",
            "https://a.example.org",
            "ldaps://",
            "ldaps://@a.example.org",
            "ldaps://a.example.org@b.example.org",
            "ldaps://sub.a.example.org",
            "ldaps://a.example.org.evil.org",
            "ldaps://a.example.org.",
            "ldaps://a.example.org:389",
            "ldaps://a.example.org:0636",
            "ldaps://a%2eexample.org",
            "ldaps://a.example.org//b.example.org",
            "ldaps://a.example.org/dc=x#fragment",
            "ldaps://a.example.org/dc=x????bindname=cn",
            "ldaps://a.example.org/dc=x??other",
            "ldaps://a.example.org/dc=x???broken",
            "ldaps://a.example.org/dc=%",
            "ldaps://a.example.org/dc=%0a",
            "ldaps://a.example.org/dc=%252f",
            "ldaps://a.example.org/dc=%5C",
        ] {
            assert!(g
                .admit_as(Request { uri, ..REQUEST }, LIVE, || Some(USER), 0)
                .is_err());
        }
        assert_eq!(
            follow(
                &mut g,
                Live {
                    target_tenant_id: 8,
                    ..LIVE
                },
                0
            ),
            Err(HostDenied)
        );
        assert_eq!(
            g.admit_as(REQUEST, Live { target: B, ..LIVE }, || Some(USER), 0),
            Err(HostDenied)
        );
        let prefix = "ldaps://a.example.org/cn=";
        let mut uri = format!("{prefix}{}", "x".repeat(MAX_URI_BYTES - prefix.len()));
        assert_eq!(
            g.admit_as(
                Request {
                    uri: &uri,
                    ..REQUEST
                },
                LIVE,
                || Some(USER),
                0
            ),
            Ok(1)
        );
        uri.push('x');
        let refusal = g.admit_as(
            Request {
                uri: &uri,
                ..REQUEST
            },
            LIVE,
            || Some(USER),
            0,
        );
        assert_eq!(format!("{refusal:?}"), "Err(InvalidUri)");
        Ok(())
    }

    #[test]
    fn numeric_and_ambiguous_policy_names_are_never_pins() {
        for host in [
            "localhost",
            "metadata.google.internal",
            "*.example.org",
            "a..example.org",
            "a.example.org.",
            "xn--a.example.org",
            "a.example.org:636",
            "127.0.0.1",
            "[::1]",
            "2130706433",
            "0x7f000001",
            "0177.1",
            "a.0xff",
            "a\u{3164}.example.org",
        ] {
            let pins = [HostPin { host, ..A }];
            let policy = Policy {
                allowed_hosts: &pins,
                ..POLICY
            };
            assert_eq!(
                Guard::bind(BIND, USER, policy, ORIGIN).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn reject_raw_and_escaped_invisible_characters() -> Result<(), Denial> {
        use std::fmt::Write;
        let mut g = guard()?;
        for ch in [
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let mut encoded = String::new();
            for byte in ch.to_string().bytes() {
                write!(encoded, "%{byte:02X}").unwrap();
            }
            for value in [ch.to_string(), encoded] {
                let uri = format!("ldaps://a.example.org/cn={value}");
                let request = Request {
                    uri: &uri,
                    ..REQUEST
                };
                assert_eq!(g.admit_as(request, LIVE, || Some(USER), 0), Err(InvalidUri));
            }
        }
        Ok(())
    }

    #[test]
    fn zero_digest_fails_closed() {
        #[derive(PartialEq, Eq)]
        struct Zero;
        impl DnDigest for Zero {
            fn digest(_: &[u8]) -> Self {
                Self
            }
            fn zero() -> Self {
                Self
            }
        }
        impl HostDigest for Zero {
            fn valid_domain(_: &str) -> bool {
                true
            }
        }
        assert_eq!(
            LdapReferralHopCapGuard::<Zero>::bind(BIND, USER, POLICY, ORIGIN).err(),
            Some(Unavailable)
        );
    }
}
