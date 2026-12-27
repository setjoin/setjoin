//! Account-scoped RFC 8620 §7.2 PushSubscription preflight. Share a tenant
//! roster across transports, serialize with the writer and restore live pins
//! and terminal evidence from authority before serving after restart.
//!
//! Registration permits only a verification challenge. For each send, dial
//! exactly the checked peer with the original HTTPS authority for TLS. Disable
//! proxies, redirects and further resolution. Never log the target or code.
#![forbid(unsafe_code)]

pub use crate::mailbox_import_quota_guard::MAX_MAILBOXES_PER_TENANT;
pub use crate::push_sub_pin_guard::{Target, MAX_DNS_ANSWERS, MAX_EXTRA_PORTS, MAX_URL_BYTES};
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

pub const MAX_SUBSCRIPTIONS_PER_ACCOUNT: usize =
    crate::push_sub_pin_guard::MAX_SUBSCRIPTIONS_PER_USER;
// Last whole Unix second representable by a four-digit JMAP UTCDate.
const MAX_TIME: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Suspended,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_subscriptions_per_account: usize,
    /// Additional HTTPS ports besides 443.
    pub extra_https_ports: &'a [u16],
}

/// Current server evidence independent of the request's account selector.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy<'a>,
}

/// Fixed internal categories. Map failures to opaque wire errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    Suspended,
    InvalidTime,
    InvalidPolicy,
    InvalidTarget,
    InvalidChallenge,
    AccountLimit,
    Capacity,
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_SUBSCRIPTIONS_PER_ACCOUNT).contains(&self.max_subscriptions_per_account)
            || self.extra_https_ports.len() > MAX_EXTRA_PORTS
            || self.extra_https_ports.contains(&0)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

struct Access {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
}

impl From<(&UserPrincipal, &MailboxPrincipal)> for Access {
    fn from((user, mailbox): (&UserPrincipal, &MailboxPrincipal)) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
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
    fn require_direct_user(self, binding: Binding, requested: MailboxId) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
            || requested != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform services outside the link-local metadata range.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Global unicast excluding special assignments, 6to4 and documentation.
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

// WHATWG parsing erases empty userinfo and rewrites numeric IPv4 aliases.
// Inspect the original bytes before either host or URL normalization.
fn raw_host(url: &str) -> Result<&str, Denial> {
    if url.len() > MAX_URL_BYTES
        || !url.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#'))
        || url.split('%').skip(1).any(|s| {
            !matches!(s.as_bytes(), [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
        })
    {
        return Err(Denial::InvalidTarget);
    }
    let (scheme, rest) = url.split_once("://").ok_or(Denial::InvalidTarget)?;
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

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Fingerprint, Denial> {
    let digest = Fingerprint::new(bytes.into());
    if digest == Fingerprint::new([0; 32].into()) {
        return Err(Denial::InvalidChallenge);
    }
    Ok(digest)
}

struct Pin {
    url: Fingerprint,
    peer: SocketAddr,
}

impl Pin {
    fn check(target: Target<'_>, policy: Policy<'_>) -> Result<Self, Denial> {
        let raw = raw_host(target.url)?;
        let literal = match Host::parse(raw).map_err(|_| Denial::InvalidTarget)? {
            Host::Domain(name) if dns_name(&name) => None,
            Host::Ipv4(ip) if raw.parse::<Ipv4Addr>() == Ok(ip) => Some(IpAddr::V4(ip)),
            Host::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
            _ => return Err(Denial::InvalidTarget),
        };
        let url = Url::parse(target.url).map_err(|_| Denial::InvalidTarget)?;
        let port = url.port_or_known_default().ok_or(Denial::InvalidTarget)?;
        let peer = target.peer.ip().to_canonical();
        if url.scheme() != "https"
            || url.host_str() != Some(target.host)
            || url.as_str().len() > MAX_URL_BYTES
            || (port != 443 && !policy.extra_https_ports.contains(&port))
            || target.peer != SocketAddr::new(peer, port)
            || !(1..=MAX_DNS_ANSWERS).contains(&target.answers.len())
            || !target.answers.iter().all(|ip| public(*ip))
            || !target.answers.iter().any(|ip| ip.to_canonical() == peer)
            || literal.is_some_and(|ip| ip != peer || target.answers.len() != 1)
        {
            return Err(Denial::InvalidTarget);
        }
        Ok(Self {
            url: nonzero(Sha256::digest(target.url.as_bytes()).into())?,
            peer: target.peer,
        })
    }
}

struct Subscription {
    pin: Pin,
    challenge: Fingerprint,
    verified: bool,
    expires_at: i64,
}

struct Account {
    binding: Binding,
    closed: Option<Denial>,
    last_now: i64,
    subscriptions: Vec<Subscription>,
}

pub struct PushSubUrlPinGuard {
    tenant_id: i64,
    accounts: HashMap<MailboxId, Account>,
}

/// Exclusive, single-operation admission under current policy.
pub struct Admission<'g, 'p> {
    account: &'g mut Account,
    policy: Policy<'p>,
}

impl PushSubUrlPinGuard {
    /// Provision from trusted owner bindings. Request traffic cannot create
    /// accounts, swap generations or consume another account's slots.
    pub fn new(tenant_id: i64, roster: &[Binding]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::Forbidden);
        }
        if roster.len() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut accounts = HashMap::new();
        accounts
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            if binding.tenant_id != tenant_id || binding.generation == Generation(0) {
                return Err(Denial::Forbidden);
            }
            let account = Account {
                binding,
                closed: None,
                last_now: 0,
                subscriptions: Vec::new(),
            };
            if accounts.insert(binding.account_id, account).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        Ok(Self {
            tenant_id,
            accounts,
        })
    }

    /// Feed terminal evidence even without a usable principal, clock or policy.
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
        account.subscriptions.clear();
        Err(reason)
    }

    pub fn admit<'g, 'p>(
        &'g mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        requested: MailboxId,
        live: Live<'p>,
        now: i64,
    ) -> Result<Admission<'g, 'p>, Denial> {
        self.check((user, mailbox), requested, live, now)
    }

    fn check<'g, 'p>(
        &'g mut self,
        access: impl Into<Access>,
        requested: MailboxId,
        live: Live<'p>,
        now: i64,
    ) -> Result<Admission<'g, 'p>, Denial> {
        self.observe(live.binding, live.state)?;
        access.into().require_direct_user(live.binding, requested)?;
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate()?;
        let account = self.accounts.get_mut(&requested).ok_or(Denial::Forbidden)?;
        if now < account.last_now {
            return Err(Denial::InvalidTime);
        }
        // Never resurrect expired pins on rollback, even after a failed challenge.
        account.subscriptions.retain(|sub| sub.expires_at > now);
        account.last_now = now;
        Ok(Admission {
            account,
            policy: live.policy,
        })
    }
}

impl<'g> Admission<'g, '_> {
    /// Supply SHA-256 of a fresh server-generated random 32-byte code and
    /// the effective exclusive expiry in Unix seconds. Pending pins count.
    pub fn register(
        self,
        target: Target<'_>,
        verification_digest: [u8; 32],
        expires_at: i64,
    ) -> Result<(), Denial> {
        if expires_at <= self.account.last_now || expires_at > MAX_TIME {
            return Err(Denial::InvalidTime);
        }
        let subscriptions = &mut self.account.subscriptions;
        if subscriptions.len() >= self.policy.max_subscriptions_per_account {
            return Err(Denial::AccountLimit);
        }
        let challenge = nonzero(verification_digest)?;
        let pin = Pin::check(target, self.policy)?;
        if subscriptions
            .iter()
            .any(|sub| sub.pin.url == pin.url || sub.challenge == challenge)
        {
            return Err(Denial::InvalidChallenge);
        }
        subscriptions.try_reserve(1).map_err(|_| Denial::Capacity)?;
        subscriptions.push(Subscription {
            pin,
            challenge,
            verified: false,
            expires_at,
        });
        Ok(())
    }

    fn subscription(self, target: Target<'_>) -> Result<&'g mut Subscription, Denial> {
        let pin = Pin::check(target, self.policy)?;
        self.account
            .subscriptions
            .iter_mut()
            .find(|sub| sub.pin.url == pin.url && sub.pin.peer == pin.peer)
            .ok_or(Denial::InvalidTarget)
    }

    /// Verify the decoded code once, exclusively for the original URL and peer.
    pub fn verify(self, target: Target<'_>, code: &[u8; 32]) -> Result<(), Denial> {
        nonzero(*code)?;
        let supplied = nonzero(Sha256::digest(code).into())?;
        let sub = self.subscription(target)?;
        if sub.verified || sub.challenge != supplied {
            return Err(Denial::InvalidChallenge);
        }
        sub.verified = true;
        Ok(())
    }

    pub fn check_delivery(self, target: Target<'_>) -> Result<(), Denial> {
        if !self.subscription(target)?.verified {
            return Err(Denial::InvalidChallenge);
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
    const SECOND: Target<'static> = Target {
        url: "https://push.example.test/b",
        ..TARGET
    };
    const CODE: [u8; 32] = [7; 32];
    const POLICY: Policy<'static> = Policy {
        max_subscriptions_per_account: 2,
        extra_https_ports: &[],
    };

    fn digest(code: [u8; 32]) -> [u8; 32] {
        Sha256::digest(code).into()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn live(binding: Binding) -> Live<'static> {
        Live {
            binding,
            state: State::Active,
            policy: POLICY,
        }
    }

    fn access(b: Binding) -> Access {
        Access {
            domain: Some(b.tenant_id),
            account: b.account_id,
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            direct_owner: true,
        }
    }

    fn guard() -> PushSubUrlPinGuard {
        PushSubUrlPinGuard::new(1, &[binding()]).unwrap()
    }

    fn admit(guard: &mut PushSubUrlPinGuard, b: Binding, now: i64) -> Admission<'_, 'static> {
        guard.check(access(b), b.account_id, live(b), now).unwrap()
    }

    #[test]
    fn roster_and_direct_principals_must_match_in_full() {
        let b = binding();
        let other = MailboxId::new(5).unwrap();
        assert!(PushSubUrlPinGuard::new(0, &[b]).is_err());
        assert!(PushSubUrlPinGuard::new(2, &[b]).is_err());
        assert!(PushSubUrlPinGuard::new(1, &[]).is_err());
        assert!(PushSubUrlPinGuard::new(1, &[b, b]).is_err());
        assert!(PushSubUrlPinGuard::new(
            1,
            &[Binding {
                generation: Generation(0),
                ..b
            }]
        )
        .is_err());
        assert_eq!(
            PushSubUrlPinGuard::new(1, &[b; MAX_MAILBOXES_PER_TENANT + 1]).err(),
            Some(Denial::Capacity)
        );

        let mut guard = guard();
        for actor in [
            Access {
                domain: None,
                ..access(b)
            },
            Access {
                domain: Some(2),
                ..access(b)
            },
            Access {
                user: (b.user_id, Generation(0)),
                ..access(b)
            },
            Access {
                user: (ActorId::new(7).unwrap(), b.generation),
                ..access(b)
            },
            Access {
                mailbox_actor: (b.user_id, Generation(5)),
                ..access(b)
            },
            Access {
                account: other,
                ..access(b)
            },
            Access {
                direct_owner: false,
                ..access(b)
            },
        ] {
            assert_eq!(
                guard.check(actor, b.account_id, live(b), 50).err(),
                Some(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.check(access(b), other, live(b), 50).err(),
            Some(Denial::Forbidden)
        );
        assert!(guard.check(access(b), b.account_id, live(b), 0).is_ok());
    }

    #[test]
    fn only_matching_terminal_evidence_latches_before_any_other_check() {
        let b = binding();
        let mismatches = [
            Binding { tenant_id: 2, ..b },
            Binding {
                account_id: MailboxId::new(6).unwrap(),
                ..b
            },
            Binding {
                user_id: ActorId::new(7).unwrap(),
                ..b
            },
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
            (State::Suspended, Denial::Suspended),
            (State::Revoked, Denial::Revoked),
        ] {
            let mut guard = guard();
            for other in mismatches {
                assert_eq!(guard.observe(other, state), Err(Denial::Forbidden));
            }
            assert_eq!(guard.observe(b, State::Quarantined), Err(Denial::Forbidden));
            admit(&mut guard, b, 1)
                .register(TARGET, digest(CODE), 10)
                .unwrap();
            let mut bad = live(b);
            bad.state = state;
            bad.policy.max_subscriptions_per_account = 0;
            let unauthorized = Access {
                domain: None,
                ..access(b)
            };
            assert_eq!(
                guard.check(unauthorized, b.account_id, bad, -1).err(),
                Some(reason)
            );
            for other in mismatches {
                assert_eq!(guard.observe(other, State::Active), Err(Denial::Forbidden));
            }
            assert_eq!(guard.observe(b, State::Quarantined), Err(reason));
            assert_eq!(
                guard
                    .check(access(b), b.account_id, live(b), i64::MAX)
                    .err(),
                Some(reason)
            );
            assert_eq!(guard.observe(b, State::Active), Err(reason));
        }
    }

    #[test]
    fn invalid_clocks_and_policies_cannot_expire_pins_or_advance_time() {
        let mut guard = guard();
        let b = binding();
        admit(&mut guard, b, 1)
            .register(TARGET, digest(CODE), 10)
            .unwrap();
        for now in [-1, 0, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(access(b), b.account_id, live(b), now).err(),
                Some(Denial::InvalidTime)
            );
        }
        for policy in [
            Policy {
                max_subscriptions_per_account: 0,
                ..POLICY
            },
            Policy {
                max_subscriptions_per_account: MAX_SUBSCRIPTIONS_PER_ACCOUNT + 1,
                ..POLICY
            },
            Policy {
                max_subscriptions_per_account: usize::MAX,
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
            let bad = Live { policy, ..live(b) };
            assert_eq!(
                guard.check(access(b), b.account_id, bad, MAX_TIME).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        admit(&mut guard, b, 2).verify(TARGET, &CODE).unwrap();
        for expiry in [2, i64::MAX] {
            assert_eq!(
                admit(&mut guard, b, 2).register(SECOND, digest([3; 32]), expiry),
                Err(Denial::InvalidTime)
            );
        }
    }

    #[test]
    fn quota_counts_pending_and_verified_pins_and_reclaims_at_exclusive_expiry() {
        let b = binding();
        let other = Binding {
            account_id: MailboxId::new(9).unwrap(),
            ..b
        };
        let mut guard = PushSubUrlPinGuard::new(1, &[b, other]).unwrap();
        admit(&mut guard, b, 0)
            .register(TARGET, digest(CODE), 10)
            .unwrap();
        admit(&mut guard, b, 1).verify(TARGET, &CODE).unwrap();
        let mut tighter = live(b);
        tighter.policy.max_subscriptions_per_account = 1;
        assert_eq!(
            guard
                .check(access(b), b.account_id, tighter, 1)
                .unwrap()
                .register(SECOND, digest([2; 32]), 20),
            Err(Denial::AccountLimit)
        );
        admit(&mut guard, b, 1)
            .register(SECOND, digest([2; 32]), 20)
            .unwrap();
        let third = Target {
            url: "https://push.example.test/c",
            ..TARGET
        };
        assert_eq!(
            admit(&mut guard, b, 9).register(third, digest([3; 32]), 20),
            Err(Denial::AccountLimit)
        );
        admit(&mut guard, b, 10)
            .register(third, digest([3; 32]), 20)
            .unwrap();
        assert!(admit(&mut guard, b, 10).check_delivery(TARGET).is_err());
        assert!(guard.check(access(b), b.account_id, live(b), 9).is_err());
        assert_eq!(guard.observe(b, State::Revoked), Err(Denial::Revoked));
        admit(&mut guard, other, 0)
            .register(TARGET, digest([4; 32]), 20)
            .unwrap();
        assert!(admit(&mut guard, other, 1).verify(TARGET, &CODE).is_err());
        admit(&mut guard, other, 1)
            .verify(TARGET, &[4; 32])
            .unwrap();
        assert!(admit(&mut guard, other, 20).check_delivery(TARGET).is_err());
    }

    #[test]
    fn first_clockless_stop_closes_even_an_empty_account() {
        let b = binding();
        let mut guard = guard();
        assert_eq!(guard.observe(b, State::Suspended), Err(Denial::Suspended));
        assert_eq!(guard.observe(b, State::Revoked), Err(Denial::Suspended));
        assert_eq!(
            guard.check(access(b), b.account_id, live(b), 0).err(),
            Some(Denial::Suspended)
        );
    }

    #[test]
    fn full_account_recovers_pending_slots_without_replaying_old_challenges() {
        let b = binding();
        let mut guard = guard();
        let mut max = live(b);
        max.policy.max_subscriptions_per_account = MAX_SUBSCRIPTIONS_PER_ACCOUNT;
        for id in 1..=MAX_SUBSCRIPTIONS_PER_ACCOUNT {
            let url = format!("https://push.example.test/{id}");
            let target = Target {
                url: &url,
                ..TARGET
            };
            let code = [u8::try_from(id).unwrap(); 32];
            guard
                .check(access(b), b.account_id, max, 0)
                .unwrap()
                .register(target, digest(code), 1)
                .unwrap();
        }
        assert_eq!(
            guard
                .check(access(b), b.account_id, max, 0)
                .unwrap()
                .register(TARGET, digest([255; 32]), 2),
            Err(Denial::AccountLimit)
        );
        let target = Target {
            url: "https://push.example.test/1",
            ..TARGET
        };
        let fresh = [254; 32];
        admit(&mut guard, b, 1)
            .register(target, digest(fresh), 2)
            .unwrap();
        assert_eq!(
            admit(&mut guard, b, 1).verify(target, &[1; 32]),
            Err(Denial::InvalidChallenge)
        );
        admit(&mut guard, b, 1).verify(target, &fresh).unwrap();
    }

    #[test]
    fn one_use_challenge_binds_exact_url_and_peer_and_rechecks_dns() {
        let b = binding();
        let mut guard = guard();
        assert_eq!(
            admit(&mut guard, b, 0).register(TARGET, [0; 32], 10),
            Err(Denial::InvalidChallenge)
        );
        admit(&mut guard, b, 0)
            .register(TARGET, digest(CODE), 10)
            .unwrap();
        assert!(admit(&mut guard, b, 1)
            .register(SECOND, digest(CODE), 10)
            .is_err());
        assert!(admit(&mut guard, b, 1)
            .register(TARGET, digest([4; 32]), 10)
            .is_err());
        assert!(admit(&mut guard, b, 1).check_delivery(TARGET).is_err());
        for code in [[0; 32], [8; 32]] {
            assert_eq!(
                admit(&mut guard, b, 1).verify(TARGET, &code),
                Err(Denial::InvalidChallenge)
            );
        }
        let changed = [
            Target {
                url: "https://push.example.test/a?x=%21",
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
                answers: &[IP, IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ..TARGET
            },
        ];
        for target in changed {
            assert!(admit(&mut guard, b, 1).verify(target, &CODE).is_err());
        }
        admit(&mut guard, b, 1).verify(TARGET, &CODE).unwrap();
        assert_eq!(
            admit(&mut guard, b, 1).verify(TARGET, &CODE),
            Err(Denial::InvalidChallenge)
        );
        for target in changed {
            assert!(admit(&mut guard, b, 1).check_delivery(target).is_err());
        }
        admit(&mut guard, b, 1).check_delivery(TARGET).unwrap();
        assert_eq!(
            format!("{:?}", Denial::InvalidChallenge),
            "InvalidChallenge"
        );
    }

    #[test]
    fn strict_https_authority_and_live_port_allowlist() {
        for url in [
            "http://push.example.test:443/",
            "https:///push.example.test/",
            "https://@push.example.test/",
            "https://name@push.example.test/",
            "https://push.example.test/#",
            "https://push.example.test:/",
            "https://push.example.test:0443/",
            "https://push.example.test:0/",
            "https://push.example.test:65536/",
            "https://push.example.test\\other.test/",
            "https://%70ush.example.test/",
            "https://push.example.test/?bad=%1",
            "https://push.example.test/\t",
            "https://push.example.test/\u{c}",
            "https://push.example.test/\u{a0}",
            "https://push.example.test/\u{202e}",
            "https://push.example.test/\u{3164}",
            "https://push.example.test/\u{e0100}",
        ] {
            assert!(Pin::check(Target { url, ..TARGET }, POLICY).is_err());
        }
        let long = format!("{}{}", TARGET.url, "x".repeat(MAX_URL_BYTES));
        for target in [
            Target {
                url: &long,
                ..TARGET
            },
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
            assert!(Pin::check(target, POLICY).is_err());
        }
        for host in [
            "localhost",
            "a.local",
            "metadata.google.internal",
            "-a.test",
            "a..test",
        ] {
            let url = format!("https://{host}/");
            assert!(Pin::check(
                Target {
                    url: &url,
                    host,
                    ..TARGET
                },
                POLICY
            )
            .is_err());
        }
        let alt = Target {
            url: "https://push.example.test:8443/",
            peer: SocketAddr::new(IP, 8443),
            ..TARGET
        };
        let mut guard = guard();
        let b = binding();
        let mut allowed = live(b);
        allowed.policy.extra_https_ports = &[8443];
        assert!(admit(&mut guard, b, 0)
            .register(alt, digest(CODE), 10)
            .is_err());
        guard
            .check(access(b), b.account_id, allowed, 0)
            .unwrap()
            .register(alt, digest(CODE), 10)
            .unwrap();
        assert_eq!(
            admit(&mut guard, b, 1).verify(alt, &CODE),
            Err(Denial::InvalidTarget)
        );
    }

    #[test]
    fn ipv4_aliases_fail_even_with_matching_public_dns_and_peer() {
        let target = Target {
            url: "https://8.8.8.8:443/",
            host: "8.8.8.8",
            answers: &[IP],
            ..TARGET
        };
        assert!(Pin::check(target, POLICY).is_ok());
        for raw in [
            "010.010.010.010",
            "0x08080808",
            "134744072",
            "8.526344",
            "8.8.8.8.",
            "%38.8.8.8",
        ] {
            let url = format!("https://{raw}:443/");
            assert_eq!(Url::parse(&url).unwrap().host_str(), Some(target.host));
            assert!(Pin::check(
                Target {
                    url: &url,
                    ..target
                },
                POLICY
            )
            .is_err());
        }
        assert!(Pin::check(
            Target {
                answers: &[OTHER],
                peer: SocketAddr::new(OTHER, 443),
                ..target
            },
            POLICY
        )
        .is_err());
        assert!(Pin::check(
            Target {
                answers: &[IP, OTHER],
                ..target
            },
            POLICY
        )
        .is_err());
    }

    #[test]
    fn rejects_nonpublic_literals_and_mixed_dns_including_mapped_metadata() {
        for text in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
        ] {
            let ip: IpAddr = text.parse().unwrap();
            assert!(Pin::check(
                Target {
                    answers: &[IP, ip],
                    ..TARGET
                },
                POLICY
            )
            .is_err());
            let url = format!("https://{}/", SocketAddr::new(ip, 443));
            let parsed = Url::parse(&url).unwrap();
            let literal = Target {
                url: &url,
                host: parsed.host_str().unwrap(),
                answers: &[ip],
                peer: SocketAddr::new(ip.to_canonical(), 443),
            };
            assert!(Pin::check(literal, POLICY).is_err());
        }
        let ipv6 = "2606:4700:4700::1111".parse().unwrap();
        let target = Target {
            url: "https://[2606:4700:4700::1111]/",
            host: "[2606:4700:4700::1111]",
            answers: &[ipv6],
            peer: SocketAddr::new(ipv6, 443),
        };
        assert!(Pin::check(target, POLICY).is_ok());
    }
}
