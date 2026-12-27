//! In-memory screening for tenant-scoped administrative password resets.
//! Serialize one guard per tenant generation. Restore terminal evidence, policy
//! floor, clock and unexpired attempts before reuse (including after restart).
//! Supply fresh server authority, Unix seconds and a locally computed SHA-1.
//! Never log the candidate, range URL, response, or transport diagnostics.
//! Keep denials internal. Screening alone grants no authority to write a credential.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use subtle::{Choice, ConstantTimeEq};

pub const RANGE_ENDPOINT: &str = "https://api.pwnedpasswords.com/range/";
pub const MAX_RESPONSE_BYTES: usize = 128 * 1024;
pub const MAX_ANSWERS: usize = 32;
pub const MAX_ATTEMPTS: usize = 1024;
pub const ATTEMPT_TTL_SECS: i64 = 60;
const RESET: &str = "users.password_reset";

// Security column of roles::PERM_CLASSES, including shared permissions.
// Only RESET authorizes the operation.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    RESET,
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub mandatory: bool,
    pub require_padding: bool,
    pub max_response_bytes: usize,
    /// Inclusive maximum tolerated occurrences. Zero refuses any positive hit.
    pub max_breach_count: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mandatory: true,
            require_padding: true,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_breach_count: 0,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_RESPONSE_BYTES).contains(&self.max_response_bytes)
            || self.max_breach_count == u32::MAX
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Ok(Self {
            mandatory: self.mandatory || live.mandatory,
            require_padding: self.require_padding || live.require_padding,
            max_response_bytes: self.max_response_bytes.min(live.max_response_bytes),
            max_breach_count: self.max_breach_count.min(live.max_breach_count),
        })
    }
}

/// Ordered by increasing severity for this tenant generation. Only Active
/// and Quarantined are reversible. Never supply an individual account's state.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Status {
    Active,
    Quarantined,
    Revoked,
    Disabled,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Complete trusted DNS answer set and the socket selected for this lookup.
#[derive(Clone, Copy)]
pub struct Route<'a> {
    pub endpoint: &'a str,
    pub answers: &'a [IpAddr],
    pub peer: SocketAddr,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Uppercase hex of the exact candidate computed locally, never a client claim.
    pub local_sha1_hex: &'a str,
    pub route: Route<'a>,
    pub add_padding: bool,
    /// Digest of a fresh server operation nonce, independent of the password.
    /// Its original issuance time must be authenticated together with the nonce.
    pub attempt_digest: [u8; 32],
    pub issued_at: i64,
}

/// The entire transport input. GET RANGE_ENDPOINT followed by just prefix,
/// with Add-Padding: true when requested. Connect directly to peer with TLS
/// hostname verification for the pinned host. No redirects, proxies, second
/// resolution, credentials, cookies, tracing of request paths or retries.
pub struct RangeQuery<'a> {
    prefix: &'a str,
    pub peer: SocketAddr,
    pub add_padding: bool,
    pub max_response_bytes: usize,
}

impl RangeQuery<'_> {
    /// Only for the path segment of the pinned request.
    pub fn prefix(&self) -> &str {
        self.prefix
    }
}

/// Bound decoded bytes while reading. Only a complete HTTP 200 body is Complete.
/// Use Outage only for genuine unavailability. Redirects, TLS or pin failures,
/// partial reads, and overflow are Invalid even when screening is optional.
pub enum Reply<'a> {
    Complete(&'a [u8]),
    Outage,
    Invalid,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub enum Outcome {
    Screened,
    OptionalOutage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    Revoked,
    Disabled,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidAttempt,
    Replay,
    Capacity,
    UnsafeRoute,
    PaddingRequired,
    InvalidDigest,
    InvalidResponse,
    ResponseTooLarge,
    Unavailable,
    Breached,
}

struct Actor<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Actor<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<ActorId, Denial> {
        self.require_direct_user(tenant)?;
        // A union of roles cannot prove that RESET itself has OU-wide reach.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(RESET)
            || self.permissions.contains("users.impersonate")
            || !self
                .permissions
                .iter()
                .all(|p| SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

fn public_peer(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if setjoin_authz::ssrf::blocked(ip) {
        return false;
    }
    // Also exclude the Azure platform address and special/transition IPv6.
    match ip {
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

impl Route<'_> {
    fn check(self) -> Result<(), Denial> {
        let ip = self.peer.ip().to_canonical();
        if self.peer.port() != 443
            || matches!(self.peer, SocketAddr::V6(v6) if v6.scope_id() != 0)
            || !(1..=MAX_ANSWERS).contains(&self.answers.len())
            || !self.answers.iter().copied().all(public_peer)
            || !self.answers.iter().any(|a| a.to_canonical() == ip)
            || self.endpoint.len() != RANGE_ENDPOINT.len()
            || !self.endpoint.is_ascii()
        {
            return Err(Denial::UnsafeRoute);
        }
        let host = self
            .endpoint
            .strip_prefix("https://")
            .and_then(|s| s.strip_suffix("/range/"))
            .ok_or(Denial::UnsafeRoute)?;
        if !matches!(url::Host::parse(host), Ok(url::Host::Domain(name)) if name == host)
            || self.endpoint != RANGE_ENDPOINT
        {
            return Err(Denial::UnsafeRoute);
        }
        Ok(())
    }
}

fn upper_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

fn split_digest(hex: &str) -> Result<(&str, &str), Denial> {
    let (prefix, suffix) = hex.split_at_checked(5).ok_or(Denial::InvalidDigest)?;
    if !upper_hex(prefix, 5)
        || !upper_hex(suffix, 35)
        || bool::from(hex.as_bytes().ct_eq(&[b'0'; 40]))
    {
        return Err(Denial::InvalidDigest);
    }
    Ok((prefix, suffix))
}

fn check_range(body: &[u8], suffix: &str, policy: Policy) -> Result<Outcome, Denial> {
    if body.len() > policy.max_response_bytes {
        return Err(Denial::ResponseTooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| Denial::InvalidResponse)?;
    let mut seen = HashSet::new();
    let mut real = false;
    let mut breached = Choice::from(0);
    for row in text.lines() {
        let (candidate, raw) = row.split_once(':').ok_or(Denial::InvalidResponse)?;
        if !upper_hex(candidate, 35)
            || !(1..=10).contains(&raw.len())
            || !raw.bytes().all(|b| b.is_ascii_digit())
            || (raw.len() > 1 && raw.starts_with('0'))
        {
            return Err(Denial::InvalidResponse);
        }
        let count = raw.parse::<u32>().map_err(|_| Denial::InvalidResponse)?;
        seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if !seen.insert(candidate) {
            return Err(Denial::InvalidResponse);
        }
        real |= count != 0;
        // Scan the whole range, including padding and rows after a match.
        breached |= candidate.as_bytes().ct_eq(suffix.as_bytes())
            & Choice::from(u8::from(count > policy.max_breach_count));
    }
    if !real {
        return Err(Denial::InvalidResponse);
    }
    if bool::from(breached) {
        return Err(Denial::Breached);
    }
    Ok(Outcome::Screened)
}

struct Attempt {
    actor: ActorId,
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct PasswordHibpKAnonGuard {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Status>,
    last_now: i64,
    attempts: Vec<Attempt>,
}

impl PasswordHibpKAnonGuard {
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        floor.validate()?;
        Ok(Self {
            binding,
            held_floor: floor,
            terminal: None,
            last_now: 0,
            attempts: Vec::new(),
        })
    }

    /// Clockless trusted lifecycle evidence only. Disabled supersedes Revoked.
    /// Quarantine is checked against fresh authority after authorization.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let strongest = self.terminal.map_or(status, |held| held.max(status));
        let denial = match strongest {
            Status::Active | Status::Quarantined => return Ok(()),
            Status::Revoked => Denial::Revoked,
            Status::Disabled => Denial::Disabled,
            Status::Compromised => Denial::Compromised,
            Status::Locked => Denial::Locked,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        };
        self.terminal = Some(strongest);
        Err(denial)
    }

    pub fn screen<'a>(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
        lookup: impl FnOnce(RangeQuery<'_>) -> Reply<'a>,
    ) -> Result<Outcome, Denial> {
        self.evaluate(
            live,
            request,
            now,
            |tenant| {
                Actor {
                    user: (user.user(), user.generation()),
                    admin: (admin.actor(), admin.generation()),
                    domain: user.domain_id(),
                    direct: !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    unconfined: admin.is_unconfined(),
                    roles: admin.role_group_ids().len(),
                    global: admin.global_any(&[RESET]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
                .authorize(tenant)
            },
            lookup,
        )
    }

    fn evaluate<'a>(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<ActorId, Denial>,
        lookup: impl FnOnce(RangeQuery<'_>) -> Reply<'a>,
    ) -> Result<Outcome, Denial> {
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.status)?;
        let actor = authorize(self.binding.tenant_id)?;
        if live.status == Status::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if now < 0 || now < self.last_now || now.checked_add(ATTEMPT_TTL_SECS).is_none() {
            return Err(Denial::InvalidTime);
        }
        self.held_floor = floor;
        self.last_now = now;
        self.attempts.retain(|entry| entry.expires_at > now);
        if (floor.mandatory || floor.require_padding) && !request.add_padding {
            return Err(Denial::PaddingRequired);
        }
        request.route.check()?;
        let (prefix, suffix) = split_digest(request.local_sha1_hex)?;
        self.claim(actor, &request, now)?;
        match lookup(RangeQuery {
            prefix,
            peer: request.route.peer,
            add_padding: request.add_padding,
            max_response_bytes: floor.max_response_bytes,
        }) {
            Reply::Complete(body) => check_range(body, suffix, floor),
            Reply::Outage if !floor.mandatory => Ok(Outcome::OptionalOutage),
            Reply::Outage => Err(Denial::Unavailable),
            Reply::Invalid => Err(Denial::InvalidResponse),
        }
    }

    // Burn before egress, including on outage. Never store candidate material.
    fn claim(&mut self, actor: ActorId, request: &Request<'_>, now: i64) -> Result<(), Denial> {
        let expires_at = request
            .issued_at
            .checked_add(ATTEMPT_TTL_SECS)
            .ok_or(Denial::InvalidAttempt)?;
        let digest = CtOutput::<Sha256>::new(request.attempt_digest.into());
        if request.issued_at < 0
            || request.issued_at > now
            || expires_at <= now
            || digest == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidAttempt);
        }
        if self
            .attempts
            .iter()
            .any(|entry| entry.actor == actor && entry.digest == digest)
        {
            return Err(Denial::Replay);
        }
        if self.attempts.len() >= MAX_ATTEMPTS {
            return Err(Denial::Capacity);
        }
        self.attempts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.attempts.push(Attempt {
            actor,
            digest,
            expires_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(3),
    };
    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const ANSWERS: &[IpAddr] = &[PEER];
    const LOCAL: &str = "1234ABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const OTHER: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC:1";
    const HIT: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:2";
    const OPTIONAL: Policy = Policy {
        mandatory: false,
        require_padding: false,
        max_response_bytes: MAX_RESPONSE_BYTES,
        max_breach_count: 2,
    };

    fn guard() -> PasswordHibpKAnonGuard {
        PasswordHibpKAnonGuard::new(BINDING, OPTIONAL).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            status: Status::Active,
            policy: OPTIONAL,
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            local_sha1_hex: LOCAL,
            route: Route {
                endpoint: RANGE_ENDPOINT,
                answers: ANSWERS,
                peer: SocketAddr::new(PEER, 443),
            },
            add_padding: true,
            attempt_digest: [7; 32],
            issued_at: 0,
        }
    }

    fn allow(tenant: i64) -> Result<ActorId, Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(ActorId::new(1).unwrap())
    }

    fn no_lookup(_: RangeQuery<'_>) -> Reply<'static> {
        panic!("unexpected egress")
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let catalog: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(catalog, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn exact_security_subset_and_direct_tenant_role_required() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions: BTreeSet<_> = SECURITY_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        let tenant = BINDING.tenant_id;
        let principal = (allow(tenant).unwrap(), Generation(1));
        let actor = Actor {
            user: principal,
            admin: principal,
            domain: Some(tenant),
            direct: true,
            admin_scope: Some(tenant),
            unconfined: true,
            roles: 1,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(actor.authorize(tenant), Ok(principal.0));
        let zero = (principal.0, Generation(0));
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let wrong = BTreeSet::from(["Security".to_owned()]);
        for invalid in [
            Actor {
                direct: false,
                ..actor
            },
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                user: zero,
                admin: zero,
                ..actor
            },
            Actor {
                admin: (principal.0, Generation(2)),
                ..actor
            },
            Actor {
                admin: (ActorId::new(2).unwrap(), Generation(1)),
                ..actor
            },
            Actor {
                admin_scope: None,
                ..actor
            },
            Actor {
                admin_scope: Some(8),
                ..actor
            },
            Actor {
                unconfined: false,
                ..actor
            },
            Actor { roles: 0, ..actor },
            Actor { roles: 2, ..actor },
            Actor {
                global: true,
                ..actor
            },
            Actor {
                classes: None,
                ..actor
            },
            Actor {
                classes: Some(&mixed),
                ..actor
            },
            Actor {
                classes: Some(&wrong),
                ..actor
            },
        ] {
            assert_eq!(invalid.authorize(tenant), Err(Denial::Forbidden));
        }
        for keys in [
            vec!["identity.write"],
            vec!["users.password_reset.extra"],
            vec![RESET, "users.impersonate"],
            vec![RESET, "audit.read"],
            vec![RESET, "system.config"],
            vec![RESET, "unknown"],
        ] {
            let keys = keys.into_iter().map(String::from).collect();
            assert_eq!(
                Actor {
                    permissions: &keys,
                    ..actor
                }
                .authorize(tenant),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_clockless_latches_and_disabled_dominates() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                PasswordHibpKAnonGuard::new(invalid, OPTIONAL).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let mut g = guard();
        let revoked = Live {
            status: Status::Revoked,
            ..live()
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            assert_eq!(
                g.evaluate(
                    revoked,
                    Request {
                        binding: foreign,
                        ..request()
                    },
                    -1,
                    |_| unreachable!(),
                    no_lookup
                ),
                Err(Denial::WrongBinding)
            );
            assert_eq!(
                g.observe(foreign, Status::Disabled),
                Err(Denial::WrongBinding)
            );
            assert_eq!(g.observe(BINDING, Status::Active), Ok(()));
        }
        assert_eq!(
            g.evaluate(revoked, request(), i64::MAX, |_| unreachable!(), no_lookup),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(BINDING, Status::Active), Err(Denial::Revoked));
        assert_eq!(g.observe(BINDING, Status::Disabled), Err(Denial::Disabled));
        assert_eq!(g.observe(BINDING, Status::Revoked), Err(Denial::Disabled));
        for (status, denial) in [
            (Status::Compromised, Denial::Compromised),
            (Status::Locked, Denial::Locked),
            (Status::Immutable, Denial::Immutable),
            (Status::LegalHold, Denial::LegalHold),
        ] {
            assert_eq!(g.observe(BINDING, status), Err(denial));
            assert_eq!(g.observe(BINDING, Status::Disabled), Err(denial));
        }
        let foreign = Binding {
            tenant_id: 8,
            ..BINDING
        };
        assert_eq!(
            g.evaluate(
                live(),
                Request {
                    binding: foreign,
                    ..request()
                },
                0,
                allow,
                no_lookup
            ),
            Err(Denial::WrongBinding)
        );
        assert_eq!(
            g.observe(foreign, Status::Active),
            Err(Denial::WrongBinding)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_egress() {
        let mut g = guard();
        for status in [Status::Active, Status::Quarantined] {
            let invalid = Live {
                status,
                policy: Policy {
                    max_response_bytes: 0,
                    ..Policy::default()
                },
                ..live()
            };
            assert_eq!(
                g.evaluate(
                    invalid,
                    request(),
                    -1,
                    |_| Err(Denial::Forbidden),
                    no_lookup
                ),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                g.evaluate(
                    invalid,
                    Request {
                        binding: Binding {
                            tenant_id: 9,
                            ..BINDING
                        },
                        ..request()
                    },
                    -1,
                    |_| unreachable!(),
                    no_lookup
                ),
                Err(Denial::WrongBinding)
            );
        }
        let quarantined = Live {
            status: Status::Quarantined,
            ..live()
        };
        assert_eq!(
            g.evaluate(quarantined, request(), 5, allow, no_lookup),
            Err(Denial::Quarantined)
        );
        let stricter = Live {
            policy: Policy::default(),
            ..live()
        };
        assert_eq!(
            g.evaluate(
                stricter,
                request(),
                5,
                |_| Err(Denial::Forbidden),
                no_lookup
            ),
            Err(Denial::Forbidden)
        );
        assert!(g.held_floor == OPTIONAL && g.attempts.is_empty());
        assert_eq!(
            g.evaluate(live(), request(), 0, allow, |_| Reply::Outage),
            Ok(Outcome::OptionalOutage)
        );
    }

    #[test]
    fn invalid_limits_and_clocks_do_not_poison_floor_or_watermark() {
        let mut g = guard();
        for policy in [
            Policy {
                max_response_bytes: 0,
                ..Policy::default()
            },
            Policy {
                max_response_bytes: MAX_RESPONSE_BYTES + 1,
                ..Policy::default()
            },
            Policy {
                max_response_bytes: usize::MAX,
                ..Policy::default()
            },
            Policy {
                max_breach_count: u32::MAX,
                ..Policy::default()
            },
        ] {
            assert_eq!(
                PasswordHibpKAnonGuard::new(BINDING, policy).err(),
                Some(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.evaluate(Live { policy, ..live() }, request(), 10, allow, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(
                g.evaluate(
                    Live {
                        policy: Policy::default(),
                        ..live()
                    },
                    request(),
                    now,
                    allow,
                    no_lookup
                ),
                Err(Denial::InvalidTime)
            );
        }
        assert!(g.held_floor == OPTIONAL);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            g.evaluate(live(), request(), 1, allow, |_| Reply::Invalid),
            Err(Denial::InvalidResponse)
        );
        assert_eq!(
            g.evaluate(live(), request(), 0, allow, no_lookup),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn only_the_uppercase_prefix_reaches_transport_and_cap_is_exact() {
        let mut g = guard();
        let policy = Policy {
            max_response_bytes: OTHER.len(),
            ..Policy::default()
        };
        let strict = Live { policy, ..live() };
        let no_padding = || Request {
            add_padding: false,
            ..request()
        };
        assert_eq!(
            g.evaluate(strict, no_padding(), 0, allow, no_lookup),
            Err(Denial::PaddingRequired)
        );
        assert_eq!(
            g.evaluate(live(), no_padding(), 0, allow, no_lookup),
            Err(Denial::PaddingRequired)
        );
        assert_eq!(
            g.evaluate(live(), request(), 0, allow, |query| {
                assert!(query.prefix() == "1234A" && query.add_padding);
                assert_eq!(query.max_response_bytes, OTHER.len());
                assert!(query.peer == request().route.peer);
                Reply::Complete(OTHER.as_bytes())
            }),
            Ok(Outcome::Screened)
        );
        let next = |tag| Request {
            attempt_digest: [tag; 32],
            ..request()
        };
        let oversized = format!("{OTHER}\n");
        assert_eq!(
            g.evaluate(live(), next(2), 1, allow, |_| Reply::Complete(
                oversized.as_bytes()
            )),
            Err(Denial::ResponseTooLarge)
        );
        assert_eq!(
            g.evaluate(live(), next(3), 1, allow, |_| Reply::Complete(
                HIT.as_bytes()
            )),
            Err(Denial::Breached)
        );
        assert_eq!(
            g.evaluate(live(), next(4), 1, allow, |_| Reply::Outage),
            Err(Denial::Unavailable)
        );
        assert_eq!(
            g.evaluate(live(), next(4), 1, allow, no_lookup),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn malformed_or_zero_local_digests_cannot_egress() {
        for invalid in [
            "",
            "ABCD",
            "ABCDEF",
            "abcde",
            "1234a",
            "1234G",
            "1234 ",
            "1234\u{000c}",
            "1234\u{a0}",
            "1234\u{115f}",
            "1234\u{1160}",
            "1234\u{3164}",
            "1234\u{ffa0}",
            "1234\u{fe00}",
            "1234\u{fe0f}",
            "1234\u{e0100}",
            "1234\u{e01ef}",
        ] {
            assert!(!upper_hex(invalid, 5));
            let malformed = format!("{invalid}{}", "B".repeat(35));
            assert_eq!(
                guard().evaluate(
                    live(),
                    Request {
                        local_sha1_hex: &malformed,
                        ..request()
                    },
                    0,
                    allow,
                    no_lookup
                ),
                Err(Denial::InvalidDigest)
            );
        }
        for invalid in [
            "0".repeat(40),
            "A".repeat(39),
            "A".repeat(41),
            "a".repeat(40),
            format!("{}g", "A".repeat(39)),
        ] {
            assert!(split_digest(&invalid).is_err());
        }
    }

    #[test]
    fn endpoint_and_resolved_peer_must_both_match() {
        let route = request().route;
        assert_eq!(route.check(), Ok(()));
        for endpoint in [
            "http://api.pwnedpasswords.com/range/",
            "https://localhost/range/",
            "https://api.pwnedpasswords.com@evil.example/range/",
            "https://metadata.google.internal/range/",
            "https://0x7f000001/range/",
            "https://api.pwnedpasswords.com:443/range/",
            "https://api.pwnedpasswords.com/range/?x",
            "https://api.pwnedpasswords.com/range/#",
            "https://api.pwnedpasswords.com/range/../",
            "https://api.pwnedpasswords.com/range/\u{c}",
        ] {
            assert_eq!(
                Route { endpoint, ..route }.check(),
                Err(Denial::UnsafeRoute)
            );
        }
        for raw in [
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "192.168.0.1",
            "100.100.100.200",
            "192.0.2.1",
            "::1",
            "::ffff:169.254.169.254",
            "fd00::1",
            "fe80::1",
            "64:ff9b::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            let ip = raw.parse().unwrap();
            let answers = [PEER, ip];
            assert_eq!(
                Route {
                    answers: &answers,
                    ..route
                }
                .check(),
                Err(Denial::UnsafeRoute)
            );
            assert_eq!(
                Route {
                    answers: &[ip],
                    peer: SocketAddr::new(ip, 443),
                    ..route
                }
                .check(),
                Err(Denial::UnsafeRoute)
            );
        }
        let mapped = Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped();
        assert_eq!(
            Route {
                answers: &[mapped.into()],
                ..route
            }
            .check(),
            Ok(())
        );
        for invalid in [
            Route {
                answers: &[],
                ..route
            },
            Route {
                answers: &[PEER; MAX_ANSWERS + 1],
                ..route
            },
            Route {
                peer: SocketAddr::new(PEER, 80),
                ..route
            },
            Route {
                peer: SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443),
                ..route
            },
            Route {
                peer: "8.8.8.8:443".parse().unwrap(),
                ..route
            },
        ] {
            assert_eq!(
                guard().evaluate(
                    live(),
                    Request {
                        route: invalid,
                        ..request()
                    },
                    0,
                    allow,
                    no_lookup
                ),
                Err(Denial::UnsafeRoute)
            );
        }
    }

    #[test]
    fn full_range_checked_including_padding_and_malformed_tail() {
        let (_, suffix) = split_digest(LOCAL).unwrap();
        let check = |text: &str| check_range(text.as_bytes(), suffix, OPTIONAL);
        assert_eq!(
            check(&format!("{OTHER}\r\n{HIT}\r\n")),
            Ok(Outcome::Screened)
        );
        assert_eq!(
            check(&format!("{OTHER}\n{suffix}:3")),
            Err(Denial::Breached)
        );
        assert_eq!(
            check(&format!("{suffix}:0\r\n{OTHER}")),
            Ok(Outcome::Screened)
        );
        for count in [
            "",
            "00",
            "+1",
            "-0.0",
            "-1",
            "1 ",
            "1:0",
            "4294967296",
            "1\r",
        ] {
            assert_eq!(
                check(&format!("{OTHER}\n{suffix}:{count}")),
                Err(Denial::InvalidResponse)
            );
        }
        for bad in [
            String::new(),
            format!("{suffix}:0"),
            format!("{HIT}\n{suffix}:0"),
            format!("{HIT}\n\n"),
            format!("{HIT}\nmalformed"),
            format!("{OTHER}\n{}", HIT.to_lowercase()),
        ] {
            assert_eq!(check(&bad), Err(Denial::InvalidResponse));
        }
        assert_eq!(
            check_range(&[0xff], suffix, OPTIONAL),
            Err(Denial::InvalidResponse)
        );
    }

    #[test]
    fn replay_is_scoped_bounded_and_expires_without_rearming_old_attempts() {
        let mut g = guard();
        for invalid in [
            Request {
                attempt_digest: [0; 32],
                ..request()
            },
            Request {
                issued_at: -1,
                ..request()
            },
            Request {
                issued_at: 1,
                ..request()
            },
            Request {
                issued_at: i64::MAX,
                ..request()
            },
        ] {
            assert_eq!(
                g.evaluate(live(), invalid, 0, allow, no_lookup),
                Err(Denial::InvalidAttempt)
            );
        }
        for id in 1..=MAX_ATTEMPTS {
            let actor = ActorId::new(i64::try_from(id).unwrap()).unwrap();
            assert_eq!(
                g.evaluate(live(), request(), 0, |_| Ok(actor), |_| Reply::Outage),
                Ok(Outcome::OptionalOutage)
            );
        }
        assert_eq!(
            g.evaluate(live(), request(), 1, allow, no_lookup),
            Err(Denial::Replay)
        );
        let fresh = || Request {
            issued_at: 1,
            attempt_digest: [2; 32],
            ..request()
        };
        assert_eq!(
            g.evaluate(live(), fresh(), 1, allow, no_lookup),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.evaluate(live(), request(), ATTEMPT_TTL_SECS, allow, no_lookup),
            Err(Denial::InvalidAttempt)
        );
        assert_eq!(
            g.evaluate(live(), fresh(), ATTEMPT_TTL_SECS, allow, |_| Reply::Outage),
            Ok(Outcome::OptionalOutage)
        );
        assert_eq!(g.attempts.len(), 1);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256, max_shrink_iters: 1024, failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x91b0_0713_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_trailing_bytes_cannot_hide_a_breach(tail in proptest::collection::vec(any::<u8>(), 0..512)) {
            let (_, suffix) = split_digest(LOCAL).unwrap();
            let mut bytes = format!("{HIT}\n").into_bytes();
            bytes.extend(tail);
            prop_assert!(check_range(&bytes, suffix, Policy::default()).is_err());
        }
    }
}
