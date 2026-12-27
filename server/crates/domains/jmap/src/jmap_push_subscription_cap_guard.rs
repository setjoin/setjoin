//! Process-local RFC 8620 §7.2 PushSubscription/set preflight. Share one
//! roster per tenant across transports. Serialize decisions with the writer
//! and restore live subscriptions and terminal evidence before resuming.
//!
//! Registration permits only the challenge. Recheck the complete resolution
//! before every send, dial only the pinned peer with the original TLS host,
//! and disable redirects, proxies and further resolution. Never log inputs.
#![forbid(unsafe_code)]

pub use crate::push_sub_pin_guard::MAX_SUBSCRIPTIONS_PER_USER;
pub use crate::push_sub_url_pin_guard::{
    Binding, State, Target, MAX_DNS_ANSWERS, MAX_MAILBOXES_PER_TENANT, MAX_URL_BYTES,
};
use setjoin_authz::{
    principals::{MailboxPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use url::{Host, Url};

// Last whole Unix second of a four-digit UTCDate.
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
pub const MAX_TYPES: usize = TYPES.len();

/// Fixed internal categories only. Return opaque errors at the wire boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    Suspended,
    InvalidPolicy,
    InvalidTime,
    InvalidTarget,
    InvalidPin,
    InvalidTypes,
    UserLimit,
    Capacity,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Counts pending and verified pins across accounts. When over a
    /// reduced limit, only expiry or removal can restore admission.
    pub max_subscriptions_per_user: usize,
    pub max_types: usize,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_SUBSCRIPTIONS_PER_USER).contains(&self.max_subscriptions_per_user)
            || !(1..=MAX_TYPES).contains(&self.max_types)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    // The adapter expands defaults to the effective authorized types first.
    fn types(self, requested: &[&str]) -> Result<Vec<&'static str>, Denial> {
        if requested.is_empty() || requested.len() > self.max_types {
            return Err(Denial::InvalidTypes);
        }
        let mut types = Vec::new();
        types
            .try_reserve(requested.len())
            .map_err(|_| Denial::Capacity)?;
        for name in requested {
            let known = TYPES
                .iter()
                .copied()
                .find(|t| t == name)
                .ok_or(Denial::InvalidTypes)?;
            if types.contains(&known) {
                return Err(Denial::InvalidTypes);
            }
            types.push(known);
        }
        Ok(types)
    }
}

/// Independent, current server evidence. Never take the binding from the request.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Positive, non-reused server subscription ID, fresh trusted resolution
/// and the decoded 16-byte Web Push keys.auth secret used for this send.
#[derive(Clone, Copy)]
pub struct Endpoint<'a> {
    pub subscription_id: i64,
    pub target: Target<'a>,
    pub auth: &'a [u8; 16],
}

struct Access {
    domain: Option<i64>,
    actor: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
}

impl From<(&UserPrincipal, &MailboxPrincipal)> for Access {
    fn from((user, mailbox): (&UserPrincipal, &MailboxPrincipal)) -> Self {
        Self {
            domain: user.domain_id(),
            actor: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
        }
    }
}

impl Access {
    fn require_direct_user(self, b: Binding, requested: MailboxId) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(b.tenant_id)
            || self.actor != (b.user_id, b.generation)
            || self.mailbox_actor != self.actor
            || self.account != b.account_id
            || requested != b.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn public(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ip != canonical || ssrf::blocked(canonical) {
        return false;
    }
    match canonical {
        // Azure platform address outside the link-local metadata range.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Global unicast excluding protocol assignments, 6to4 and documentation.
            let [first, second, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !(first == 0x2001 && second < 0x200)
                && first != 0x2002
                && !(first == 0x3fff && second < 0x1000)
        }
    }
}

fn dns_name(name: &str) -> bool {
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

fn check_target(target: Target<'_>) -> Result<(), Denial> {
    let raw = target.url;
    if raw.len() > MAX_URL_BYTES
        || target.host.len() > 253
        || !(1..=MAX_DNS_ANSWERS).contains(&target.answers.len())
        || !raw.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#'))
        || raw.split('%').skip(1).any(|s| {
            !matches!(s.as_bytes(), [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
        })
    {
        return Err(Denial::InvalidTarget);
    }

    // Inspect the original authority before WHATWG can silently rewrite
    // numeric aliases, erase userinfo or normalize port spellings.
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidTarget)?;
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidTarget)?;
    if !scheme.eq_ignore_ascii_case("https") || authority.contains(['@', '%']) {
        return Err(Denial::InvalidTarget);
    }
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let literal = match Host::parse(host).map_err(|_| Denial::InvalidTarget)? {
        Host::Domain(name) if dns_name(&name) => None,
        Host::Ipv4(ip) if host.parse::<Ipv4Addr>() == Ok(ip) => Some(IpAddr::V4(ip)),
        Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        _ => return Err(Denial::InvalidTarget),
    };
    let url = Url::parse(raw).map_err(|_| Denial::InvalidTarget)?;
    let ip = target.peer.ip();
    if url.scheme() != "https"
        || url.port_or_known_default() != Some(443)
        || url.host_str() != Some(target.host)
        || url.as_str().len() > MAX_URL_BYTES
        || target.peer != SocketAddr::new(ip, 443)
        || !target.answers.contains(&ip)
        || !target.answers.iter().copied().all(public)
        || literal.is_some_and(|addr| addr != ip || target.answers.len() != 1)
    {
        return Err(Denial::InvalidTarget);
    }
    Ok(())
}

type Pin = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let pin = Pin::new(bytes.into());
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidPin);
    }
    Ok(pin)
}

struct Pins {
    url: Pin,
    peer: SocketAddr,
    auth: Pin,
}

impl Endpoint<'_> {
    fn pins(self) -> Result<Pins, Denial> {
        if self.subscription_id <= 0 {
            return Err(Denial::Forbidden);
        }
        check_target(self.target)?;
        let auth = nonzero(Sha256::digest(self.auth).into())?;
        if auth == Pin::new(Sha256::digest([0; 16])) {
            return Err(Denial::InvalidPin);
        }
        Ok(Pins {
            url: nonzero(Sha256::digest(self.target.url.as_bytes()).into())?,
            peer: self.target.peer,
            auth,
        })
    }
}

struct Subscription {
    account: MailboxId,
    id: i64,
    pins: Pins,
    challenge: Pin,
    verified: bool,
    types: Vec<&'static str>,
    expires_at: i64,
}

#[derive(Default)]
struct User {
    last_now: i64,
    subscriptions: Vec<Subscription>,
}

struct Account {
    binding: Binding,
    closed: Option<Denial>,
}

pub struct PushSubscriptionCapGuard {
    tenant_id: i64,
    accounts: HashMap<MailboxId, Account>,
    users: HashMap<ActorId, User>,
}

/// An exclusive decision for one operation. Re-admit for every subsequent use.
pub struct Admission<'g> {
    user: &'g mut User,
    account: MailboxId,
    policy: Policy,
}

impl PushSubscriptionCapGuard {
    /// Only a trusted roster can allocate buckets. All accounts of the same
    /// user share the limit, expiry sweep and clock.
    pub fn new(tenant_id: i64, roster: &[Binding]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::Forbidden);
        }
        if roster.len() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut accounts = HashMap::new();
        let mut users = HashMap::new();
        accounts
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        users
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            if binding.tenant_id != tenant_id || binding.generation == Generation(0) {
                return Err(Denial::Forbidden);
            }
            let account = Account {
                binding,
                closed: None,
            };
            if accounts.insert(binding.account_id, account).is_some() {
                return Err(Denial::Forbidden);
            }
            users.entry(binding.user_id).or_default();
        }
        Ok(Self {
            tenant_id,
            accounts,
            users,
        })
    }

    /// Feed trusted evidence even without principals, a clock or policy.
    /// An active observation alone grants no authority.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        let account = self
            .accounts
            .get_mut(&binding.account_id)
            .filter(|a| a.binding == binding)
            .ok_or(Denial::Forbidden)?;
        if let Some(reason) = account.closed {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Forbidden),
            State::Revoked => Denial::Revoked,
            State::Suspended => Denial::Suspended,
        };
        account.closed = Some(reason);
        if let Some(user) = self.users.get_mut(&binding.user_id) {
            user.subscriptions
                .retain(|sub| sub.account != binding.account_id);
        }
        Err(reason)
    }

    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        requested: MailboxId,
        live: Live,
        now: i64,
    ) -> Result<Admission<'_>, Denial> {
        self.check((user, mailbox), requested, live, now)
    }

    fn check(
        &mut self,
        access: impl Into<Access>,
        requested: MailboxId,
        live: Live,
        now: i64,
    ) -> Result<Admission<'_>, Denial> {
        self.observe(live.binding, live.state)?;
        access.into().require_direct_user(live.binding, requested)?;
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(self.tenant_id)?;
        let user = self
            .users
            .get_mut(&live.binding.user_id)
            .ok_or(Denial::Forbidden)?;
        if now < user.last_now {
            return Err(Denial::InvalidTime);
        }
        // Expired pins must stay expired even if this operation later fails.
        user.subscriptions.retain(|sub| sub.expires_at > now);
        user.last_now = now;
        Ok(Admission {
            user,
            account: requested,
            policy: live.policy,
        })
    }
}

impl<'g> Admission<'g> {
    /// Pass SHA-256 of a fresh random 32-byte server challenge and the
    /// effective exclusive expiry in Unix seconds. Pending pins consume quota.
    pub fn register(
        self,
        endpoint: Endpoint<'_>,
        verification_sha256: [u8; 32],
        types: &[&str],
        expires_at: i64,
    ) -> Result<(), Denial> {
        if expires_at <= self.user.last_now || expires_at > MAX_TIME {
            return Err(Denial::InvalidTime);
        }
        let subscriptions = &mut self.user.subscriptions;
        if subscriptions.len() >= self.policy.max_subscriptions_per_user {
            return Err(Denial::UserLimit);
        }
        let challenge = nonzero(verification_sha256)?;
        if challenge == Pin::new(Sha256::digest([0; 32])) {
            return Err(Denial::InvalidPin);
        }
        let pins = endpoint.pins()?;
        let types = self.policy.types(types)?;
        if subscriptions.iter().any(|s| {
            s.challenge == challenge
                || (s.account == self.account
                    && (s.id == endpoint.subscription_id || s.pins.url == pins.url))
        }) {
            return Err(Denial::InvalidPin);
        }
        subscriptions.try_reserve(1).map_err(|_| Denial::Capacity)?;
        subscriptions.push(Subscription {
            account: self.account,
            id: endpoint.subscription_id,
            pins,
            challenge,
            verified: false,
            types,
            expires_at,
        });
        Ok(())
    }

    fn subscription(self, endpoint: Endpoint<'_>) -> Result<&'g mut Subscription, Denial> {
        if self.user.subscriptions.len() > self.policy.max_subscriptions_per_user {
            return Err(Denial::UserLimit);
        }
        let pins = endpoint.pins()?;
        let sub = self
            .user
            .subscriptions
            .iter_mut()
            .find(|s| s.account == self.account && s.id == endpoint.subscription_id)
            .ok_or(Denial::InvalidPin)?;
        if sub.pins.peer != pins.peer || sub.pins.url != pins.url || sub.pins.auth != pins.auth {
            return Err(Denial::InvalidPin);
        }
        Ok(sub)
    }

    /// A successful challenge can only be consumed once for this exact pin.
    pub fn verify(self, endpoint: Endpoint<'_>, code: &[u8; 32]) -> Result<(), Denial> {
        let supplied = nonzero(Sha256::digest(code).into())?;
        let policy = self.policy;
        let sub = self.subscription(endpoint)?;
        if sub.verified || sub.challenge != supplied {
            return Err(Denial::InvalidPin);
        }
        if sub.types.len() > policy.max_types {
            return Err(Denial::InvalidTypes);
        }
        sub.verified = true;
        Ok(())
    }

    /// Replace the effective filter and expiry. URL or key changes require
    /// a fresh registration and challenge.
    pub fn update(
        self,
        endpoint: Endpoint<'_>,
        types: &[&str],
        expires_at: i64,
    ) -> Result<(), Denial> {
        if expires_at <= self.user.last_now || expires_at > MAX_TIME {
            return Err(Denial::InvalidTime);
        }
        let types = self.policy.types(types)?;
        let sub = self.subscription(endpoint)?;
        if !sub.verified {
            return Err(Denial::InvalidPin);
        }
        sub.types = types;
        sub.expires_at = expires_at;
        Ok(())
    }

    /// Check the exact outgoing set against both the stored and live limits.
    pub fn check_delivery(self, endpoint: Endpoint<'_>, types: &[&str]) -> Result<(), Denial> {
        let policy = self.policy;
        let outgoing = policy.types(types)?;
        let sub = self.subscription(endpoint)?;
        if !sub.verified {
            return Err(Denial::InvalidPin);
        }
        if sub.types.len() > policy.max_types || !outgoing.iter().all(|t| sub.types.contains(t)) {
            return Err(Denial::InvalidTypes);
        }
        Ok(())
    }

    /// Removal needs no working DNS or key. It cannot authorize any send.
    pub fn destroy(self, subscription_id: i64) -> Result<(), Denial> {
        let subscriptions = &mut self.user.subscriptions;
        let before = subscriptions.len();
        subscriptions.retain(|s| s.account != self.account || s.id != subscription_id);
        if before == subscriptions.len() {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const TARGET: Target<'static> = Target {
        url: "https://push.example.test/a?x=%20",
        host: "push.example.test",
        answers: &[IP, OTHER],
        peer: SocketAddr::new(IP, 443),
    };
    const FIRST: Endpoint<'static> = Endpoint {
        subscription_id: 1,
        target: TARGET,
        auth: &[5; 16],
    };
    const SECOND: Endpoint<'static> = Endpoint {
        subscription_id: 2,
        target: Target {
            url: "https://push.example.test/b",
            ..TARGET
        },
        ..FIRST
    };
    const CODE: [u8; 32] = [7; 32];
    const MAIL: &[&str] = &["Email", "Mailbox"];
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_subscriptions_per_user: 2,
        max_types: 2,
    };

    fn digest(code: [u8; 32]) -> [u8; 32] {
        Sha256::digest(code).into()
    }

    fn binding(account: i64, user: i64) -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(account).unwrap(),
            user_id: ActorId::new(user).unwrap(),
            generation: Generation(4),
        }
    }

    fn access(b: Binding) -> Access {
        Access {
            domain: Some(b.tenant_id),
            actor: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct_owner: true,
        }
    }

    fn live(binding: Binding) -> Live {
        Live {
            binding,
            state: State::Active,
            policy: POLICY,
        }
    }

    fn admit(guard: &mut PushSubscriptionCapGuard, b: Binding, now: i64) -> Admission<'_> {
        guard.check(access(b), b.account_id, live(b), now).unwrap()
    }

    #[test]
    fn roster_and_direct_owner_must_match() {
        let b = binding(2, 3);
        let other = binding(5, 6);
        for roster in [
            &[][..],
            &[b, b],
            &[Binding { tenant_id: 2, ..b }],
            &[Binding {
                generation: Generation(0),
                ..b
            }],
        ] {
            assert_eq!(
                PushSubscriptionCapGuard::new(1, roster).err(),
                Some(Denial::Forbidden)
            );
        }
        assert!(PushSubscriptionCapGuard::new(0, &[b]).is_err());
        assert_eq!(
            PushSubscriptionCapGuard::new(1, &[b; MAX_MAILBOXES_PER_TENANT + 1]).err(),
            Some(Denial::Capacity)
        );
        let mut guard = PushSubscriptionCapGuard::new(1, &[b, other]).unwrap();
        for proof in [
            Access {
                domain: None,
                ..access(b)
            },
            Access {
                domain: Some(2),
                ..access(b)
            },
            Access {
                actor: (b.user_id, Generation(0)),
                ..access(b)
            },
            Access {
                actor: (other.user_id, b.generation),
                ..access(b)
            },
            Access {
                mailbox_actor: (b.user_id, Generation(5)),
                ..access(b)
            },
            Access {
                account: other.account_id,
                ..access(b)
            },
            Access {
                direct_owner: false,
                ..access(b)
            },
        ] {
            assert_eq!(
                guard.check(proof, b.account_id, live(b), 10).err(),
                Some(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.check(access(b), other.account_id, live(b), 10).err(),
            Some(Denial::Forbidden)
        );
        assert!(guard.check(access(b), b.account_id, live(b), 0).is_ok());
    }

    #[test]
    fn matching_terminal_evidence_precedes_auth_clock_policy_and_quarantine() {
        let b = binding(2, 3);
        let other = binding(5, 3);
        let mismatches = [
            Binding { tenant_id: 2, ..b },
            binding(9, 3),
            binding(2, 7),
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ];
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Suspended, Denial::Suspended),
        ] {
            let mut guard = PushSubscriptionCapGuard::new(1, &[b, other]).unwrap();
            for wrong in mismatches {
                assert_eq!(guard.observe(wrong, state), Err(Denial::Forbidden));
            }
            admit(&mut guard, b, 0)
                .register(FIRST, digest(CODE), MAIL, 10)
                .unwrap();
            admit(&mut guard, other, 0)
                .register(SECOND, digest([2; 32]), MAIL, 10)
                .unwrap();
            assert_eq!(guard.observe(b, State::Quarantined), Err(Denial::Forbidden));
            admit(&mut guard, b, 0).verify(FIRST, &CODE).unwrap();
            let mut invalid = live(b);
            invalid.state = state;
            invalid.policy.max_types = 0;
            assert_eq!(
                guard
                    .check(access(other), other.account_id, invalid, -1)
                    .err(),
                Some(reason)
            );
            for wrong in mismatches {
                assert_eq!(guard.observe(wrong, State::Active), Err(Denial::Forbidden));
            }
            assert_eq!(guard.observe(b, State::Quarantined), Err(reason));
            assert_eq!(
                guard
                    .check(access(b), b.account_id, live(b), i64::MAX)
                    .err(),
                Some(reason)
            );
            assert_eq!(guard.observe(b, State::Active), Err(reason));
            admit(&mut guard, other, 0)
                .verify(SECOND, &[2; 32])
                .unwrap();
            admit(&mut guard, other, 0)
                .register(FIRST, digest([3; 32]), MAIL, 10)
                .unwrap();
            assert_eq!(guard.observe(other, state), Err(reason));
            assert_eq!(guard.observe(other, State::Active), Err(reason));
        }
    }

    #[test]
    fn bad_policy_and_clock_do_not_advance_time_or_expire_pins() {
        let b = binding(2, 3);
        let mut guard = PushSubscriptionCapGuard::new(1, &[b]).unwrap();
        admit(&mut guard, b, 1)
            .register(FIRST, digest(CODE), MAIL, 10)
            .unwrap();
        for now in [-1, 0, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(access(b), b.account_id, live(b), now).err(),
                Some(Denial::InvalidTime)
            );
        }
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_subscriptions_per_user: 0,
                ..POLICY
            },
            Policy {
                max_subscriptions_per_user: MAX_SUBSCRIPTIONS_PER_USER + 1,
                ..POLICY
            },
            Policy {
                max_types: 0,
                ..POLICY
            },
            Policy {
                max_types: MAX_TYPES + 1,
                ..POLICY
            },
            Policy {
                max_types: usize::MAX,
                ..POLICY
            },
        ] {
            let bad = Live { policy, ..live(b) };
            assert_eq!(
                guard.check(access(b), b.account_id, bad, MAX_TIME).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        admit(&mut guard, b, 2).verify(FIRST, &CODE).unwrap();
        for expiry in [2, i64::MAX] {
            assert_eq!(
                admit(&mut guard, b, 2).register(SECOND, digest([2; 32]), MAIL, expiry),
                Err(Denial::InvalidTime)
            );
        }
    }

    #[test]
    fn pending_and_verified_share_user_slots_and_expire_across_accounts() {
        let b = binding(2, 3);
        let same = binding(4, 3);
        let other = binding(5, 6);
        let mut guard = PushSubscriptionCapGuard::new(1, &[b, same, other]).unwrap();
        admit(&mut guard, b, 0)
            .register(FIRST, digest(CODE), MAIL, 5)
            .unwrap();
        assert!(admit(&mut guard, same, 0).verify(FIRST, &CODE).is_err());
        assert!(admit(&mut guard, same, 0).destroy(1).is_err());
        admit(&mut guard, same, 1)
            .register(SECOND, digest([2; 32]), MAIL, 10)
            .unwrap();
        admit(&mut guard, same, 1).verify(SECOND, &[2; 32]).unwrap();
        assert_eq!(
            admit(&mut guard, b, 4).register(SECOND, digest([3; 32]), MAIL, 10),
            Err(Denial::UserLimit)
        );
        admit(&mut guard, other, 0)
            .register(FIRST, digest(CODE), MAIL, 10)
            .unwrap();
        admit(&mut guard, same, 5)
            .register(FIRST, digest([4; 32]), MAIL, 10)
            .unwrap();
        assert_eq!(
            guard.check(access(b), b.account_id, live(b), 4).err(),
            Some(Denial::InvalidTime)
        );
        assert!(admit(&mut guard, b, 5).verify(FIRST, &CODE).is_err());
        assert!(admit(&mut guard, same, 5).verify(FIRST, &CODE).is_err());
        admit(&mut guard, same, 5).destroy(1).unwrap();
        admit(&mut guard, b, 5)
            .register(SECOND, digest([3; 32]), MAIL, 10)
            .unwrap();
        assert!(admit(&mut guard, same, 10)
            .check_delivery(SECOND, MAIL)
            .is_err());
        admit(&mut guard, other, 1).verify(FIRST, &CODE).unwrap();
    }

    #[test]
    fn reduced_user_limit_blocks_use_but_allows_recovery() {
        let b = binding(2, 3);
        let mut guard = PushSubscriptionCapGuard::new(1, &[b]).unwrap();
        admit(&mut guard, b, 0)
            .register(FIRST, digest(CODE), MAIL, 10)
            .unwrap();
        admit(&mut guard, b, 0).verify(FIRST, &CODE).unwrap();
        admit(&mut guard, b, 0)
            .register(SECOND, digest([2; 32]), MAIL, 10)
            .unwrap();

        let mut tighter = live(b);
        tighter.policy.max_subscriptions_per_user = 1;
        let check = |guard: &mut PushSubscriptionCapGuard| {
            guard
                .check(access(b), b.account_id, tighter, 1)
                .unwrap()
                .check_delivery(FIRST, MAIL)
        };
        assert_eq!(check(&mut guard), Err(Denial::UserLimit));
        assert_eq!(
            guard
                .check(access(b), b.account_id, tighter, 1)
                .unwrap()
                .verify(SECOND, &[2; 32]),
            Err(Denial::UserLimit)
        );
        guard
            .check(access(b), b.account_id, tighter, 1)
            .unwrap()
            .destroy(2)
            .unwrap();
        assert_eq!(check(&mut guard), Ok(()));
        assert_eq!(
            guard
                .check(access(b), b.account_id, tighter, 1)
                .unwrap()
                .register(SECOND, digest([3; 32]), MAIL, 10),
            Err(Denial::UserLimit)
        );
    }

    #[test]
    fn challenge_is_single_use_and_bound_to_the_exact_endpoint_and_key() {
        let b = binding(2, 3);
        let mut guard = PushSubscriptionCapGuard::new(1, &[b]).unwrap();
        let zero = Endpoint {
            auth: &[0; 16],
            ..FIRST
        };
        assert_eq!(
            admit(&mut guard, b, 0).register(FIRST, digest([0; 32]), MAIL, 10),
            Err(Denial::InvalidPin)
        );
        assert_eq!(
            admit(&mut guard, b, 0).register(zero, digest(CODE), MAIL, 10),
            Err(Denial::InvalidPin)
        );
        assert_eq!(
            admit(&mut guard, b, 0).register(FIRST, [0; 32], MAIL, 10),
            Err(Denial::InvalidPin)
        );
        admit(&mut guard, b, 0)
            .register(FIRST, digest(CODE), MAIL, 10)
            .unwrap();
        assert!(admit(&mut guard, b, 1)
            .register(SECOND, digest(CODE), MAIL, 10)
            .is_err());
        assert!(admit(&mut guard, b, 1).check_delivery(FIRST, MAIL).is_err());
        assert!(admit(&mut guard, b, 1).update(FIRST, MAIL, 20).is_err());
        for code in [[0; 32], [3; 32]] {
            assert_eq!(
                admit(&mut guard, b, 1).verify(FIRST, &code),
                Err(Denial::InvalidPin)
            );
        }
        let changed = [
            zero,
            Endpoint {
                auth: &[6; 16],
                ..FIRST
            },
            Endpoint {
                subscription_id: 2,
                ..FIRST
            },
            Endpoint {
                target: SECOND.target,
                ..FIRST
            },
            Endpoint {
                target: Target {
                    peer: SocketAddr::new(OTHER, 443),
                    ..TARGET
                },
                ..FIRST
            },
            Endpoint {
                target: Target {
                    answers: &[OTHER],
                    ..TARGET
                },
                ..FIRST
            },
            Endpoint {
                target: Target {
                    answers: &[IP, IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    ..TARGET
                },
                ..FIRST
            },
        ];
        for endpoint in changed {
            assert!(admit(&mut guard, b, 1).verify(endpoint, &CODE).is_err());
        }
        admit(&mut guard, b, 1).verify(FIRST, &CODE).unwrap();
        assert_eq!(
            admit(&mut guard, b, 1).verify(FIRST, &CODE),
            Err(Denial::InvalidPin)
        );
        for endpoint in changed {
            assert!(admit(&mut guard, b, 1)
                .check_delivery(endpoint, MAIL)
                .is_err());
            assert!(admit(&mut guard, b, 1).update(endpoint, MAIL, 20).is_err());
        }
        admit(&mut guard, b, 1).check_delivery(FIRST, MAIL).unwrap();
        assert_eq!(format!("{:?}", Denial::InvalidPin), "InvalidPin");
    }

    #[test]
    fn effective_types_are_bounded_exact_and_rechecked_on_use() {
        let b = binding(2, 3);
        let mut guard = PushSubscriptionCapGuard::new(1, &[b]).unwrap();
        for types in [
            &[][..],
            &["Email", "Email"],
            &["Email", "Task", "Mailbox"],
            &[""],
            &["*"],
            &["email"],
            &["Email\u{c}"],
            &["Email\u{fe0f}"],
        ] {
            assert_eq!(
                admit(&mut guard, b, 0).register(FIRST, digest(CODE), types, 10),
                Err(Denial::InvalidTypes)
            );
        }
        admit(&mut guard, b, 0)
            .register(FIRST, digest(CODE), MAIL, 10)
            .unwrap();
        let mut tighter = live(b);
        tighter.policy.max_types = 1;
        assert_eq!(
            guard
                .check(access(b), b.account_id, tighter, 0)
                .unwrap()
                .verify(FIRST, &CODE),
            Err(Denial::InvalidTypes)
        );
        admit(&mut guard, b, 0).verify(FIRST, &CODE).unwrap();
        assert_eq!(
            guard
                .check(access(b), b.account_id, tighter, 0)
                .unwrap()
                .check_delivery(FIRST, &["Email"]),
            Err(Denial::InvalidTypes)
        );
        assert!(admit(&mut guard, b, 0)
            .update(FIRST, &["Task", "Task"], 20)
            .is_err());
        assert!(admit(&mut guard, b, 0)
            .check_delivery(FIRST, &["Task"])
            .is_err());
        admit(&mut guard, b, 0)
            .check_delivery(FIRST, &["Email"])
            .unwrap();
        guard
            .check(access(b), b.account_id, tighter, 1)
            .unwrap()
            .update(FIRST, &["Task"], 20)
            .unwrap();
        assert!(admit(&mut guard, b, 10)
            .check_delivery(FIRST, &["Email"])
            .is_err());
        admit(&mut guard, b, 10)
            .check_delivery(FIRST, &["Task"])
            .unwrap();
        assert!(admit(&mut guard, b, 20)
            .check_delivery(FIRST, &["Task"])
            .is_err());
    }

    #[test]
    fn original_authority_and_resolution_are_strict() {
        assert!(check_target(TARGET).is_ok());
        for url in [
            "http://push.example.test:443/",
            "https:///push.example.test/",
            "https://@push.example.test/",
            "https://name@push.example.test/",
            "https://push.example.test/#",
            "https://push.example.test:/",
            "https://push.example.test:0443/",
            "https://push.example.test:8443/",
            "https://push.example.test\\other.test/",
            "https://%70ush.example.test/",
            "https://push.example.test/%",
            "https://push.example.test/\u{c}",
            "https://push.example.test/\u{a0}",
            "https://push.example.test/\u{202e}",
            "https://push.example.test/\u{115f}",
            "https://push.example.test/\u{e0100}",
        ] {
            assert_eq!(
                check_target(Target { url, ..TARGET }),
                Err(Denial::InvalidTarget)
            );
        }
        for host in [
            "localhost",
            "a.localhost",
            "metadata.google.internal",
            "a.local",
            "a..test",
        ] {
            let url = format!("https://{host}/");
            assert!(check_target(Target {
                url: &url,
                host,
                ..TARGET
            })
            .is_err());
        }
        let long = format!("{}{}", TARGET.url, "x".repeat(MAX_URL_BYTES));
        for target in [
            Target {
                url: &long,
                ..TARGET
            },
            Target {
                host: "wrong.test",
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
            assert!(check_target(target).is_err());
        }
    }

    #[test]
    fn public_literal_requires_exact_ip_and_no_numeric_ipv4_aliases() {
        let v4 = Target {
            url: "https://8.8.8.8:443/",
            host: "8.8.8.8",
            answers: &[IP],
            ..TARGET
        };
        assert!(check_target(v4).is_ok());
        for raw in [
            "010.010.010.010",
            "0x08080808",
            "134744072",
            "8.526344",
            "8.8.8.8.",
            "%38.8.8.8",
        ] {
            let url = format!("https://{raw}/");
            assert_eq!(Url::parse(&url).unwrap().host_str(), Some(v4.host));
            assert!(check_target(Target { url: &url, ..v4 }).is_err());
        }
        assert!(check_target(Target {
            answers: &[OTHER],
            peer: SocketAddr::new(OTHER, 443),
            ..v4
        })
        .is_err());
        assert!(check_target(Target {
            answers: &[IP, OTHER],
            ..v4
        })
        .is_err());
        let ip = "2606:4700:4700::1111".parse().unwrap();
        assert!(check_target(Target {
            url: "https://[2606:4700:4700::1111]/",
            host: "[2606:4700:4700::1111]",
            answers: &[ip],
            peer: SocketAddr::new(ip, 443),
        })
        .is_ok());
    }

    #[test]
    fn special_or_mapped_addresses_block_literals_and_mixed_dns() {
        for raw in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(check_target(Target {
                answers: &[IP, ip],
                ..TARGET
            })
            .is_err());
            let peer = SocketAddr::new(ip, 443);
            let url = format!("https://{peer}/");
            let parsed = Url::parse(&url).unwrap();
            let literal = Target {
                url: &url,
                host: parsed.host_str().unwrap(),
                answers: &[ip],
                peer,
            };
            assert!(check_target(literal).is_err());
            let v4 = ip.to_canonical();
            assert!(check_target(Target {
                answers: &[v4],
                peer: SocketAddr::new(v4, 443),
                ..literal
            })
            .is_err());
        }
    }
}
