//! RFC 4954 mechanism admission for one tenant's submission listener generation.
//! Serialize policy approval, observations, EHLO and AUTH across its sockets.
//! Restore authoritative fences and the strongest approved floor before serving
//! after restart. The local peer budget does not survive a restart.
//!
//! Pass only the exact mechanism token, split at SMTP SP without trimming.
//! The listener owns sequencing, SASL framing, continuation and field checks,
//! credential verification, shared threat limits and post-auth authorization.
//! Admission permits one exchange and never authenticates an account.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::{MinimumVersion, Transport};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

pub const MAX_BUCKETS: usize = 16_384;
pub const MAX_PER_IP: u32 = 1_024;
pub const MAX_WINDOW_SECS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub listener_id: u64,
    pub generation: Generation,
}

/// Only mechanisms implemented by submission can be configured. There is
/// no catch-all, alias, or fallback to a different mechanism on failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mechanism {
    Plain,
    Login,
    XOAuth2,
    OAuthBearer,
}

impl Mechanism {
    const ALL: [Self; 4] = [Self::Plain, Self::Login, Self::XOAuth2, Self::OAuthBearer];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::Login => "LOGIN",
            Self::XOAuth2 => "XOAUTH2",
            Self::OAuthBearer => "OAUTHBEARER",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Allowlist {
    pub plain: bool,
    pub login: bool,
    pub xoauth2: bool,
    pub oauthbearer: bool,
}

impl Allowlist {
    fn contains(self, mechanism: Mechanism) -> bool {
        match mechanism {
            Mechanism::Plain => self.plain,
            Mechanism::Login => self.login,
            Mechanism::XOAuth2 => self.xoauth2,
            Mechanism::OAuthBearer => self.oauthbearer,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub allowed: Allowlist,
    pub minimum_version: MinimumVersion,
    /// All AUTH attempts from one canonical socket peer share a fixed window.
    pub per_ip: u32,
    pub window_secs: i64,
    pub max_buckets: usize,
}

impl Policy {
    fn validate(self, ceiling: Option<Self>) -> Result<(), Rejection> {
        if !(1..=MAX_PER_IP).contains(&self.per_ip)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_BUCKETS).contains(&self.max_buckets)
            || !Mechanism::ALL.into_iter().any(|m| self.allowed.contains(m))
        {
            return Err(Rejection::InvalidPolicy);
        }
        // Keep expiry order and outstanding charges intact across refreshes.
        if let Some(limit) = ceiling {
            if self.window_secs != limit.window_secs
                || self.max_buckets != limit.max_buckets
                || self.per_ip > limit.per_ip
                || Mechanism::ALL
                    .into_iter()
                    .any(|m| self.allowed.contains(m) && !limit.allowed.contains(m))
            {
                return Err(Rejection::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Trusted listener lifecycle evidence. Never translate a single socket
/// disconnect or a SASL cancellation into a listener abort.
#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub aborted: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy,
}

/// From the current socket after the handshake, never the offered version.
#[derive(Clone, Copy)]
pub struct Connection {
    pub binding: Binding,
    pub transport: Transport,
    pub oauth_verifier_available: bool,
    pub peer: IpAddr,
}

pub struct Request<'a> {
    pub connection: Connection,
    pub mechanism: &'a str,
}

/// Internal policy and lifecycle diagnostics only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
}

/// The only client-visible AUTH refusal, including malformed or limited attempts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticationFailed;

impl AuthenticationFailed {
    pub const fn reply(self) -> &'static str {
        "535 5.7.8 Authentication failed\r\n"
    }
}

// Listener policy is tenant-local. A single unconfined, tenant-scoped grant
// avoids combining separate OU and domain assignments. PERM_CLASSES assigns
// mail.security exclusively to security.
fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Rejection> {
    let admin_scope = admin.enforced_domain_scope();
    let classes = admin.active_sod_classes();
    if user.domain_id() != Some(tenant)
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.user() != admin.actor()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || admin_scope.is_some_and(|id| id != tenant)
        || admin.role_group_ids().len() != 1
        || !admin.is_unconfined()
        || !admin.sod_enforced()
        || classes.len() != 1
        || !classes.contains("security")
        || !admin.has_permission("mail.security")
        || admin.has_permission("users.impersonate")
        || admin.global_any(&["mail.security"])
    {
        return Err(Rejection::Forbidden);
    }
    Ok(())
}

type Key = [u8; 32];

fn peer_key(peer: IpAddr) -> Result<Key, AuthenticationFailed> {
    let peer = peer.to_canonical();
    if peer.is_unspecified()
        || peer.is_multicast()
        || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(AuthenticationFailed);
    }
    // No hostname input, DNS lookup, raw address or port in the ledger.
    let digest = CtOutput::<Sha256>::new(match peer {
        IpAddr::V4(ip) => Sha256::digest(ip.octets()),
        IpAddr::V6(ip) => Sha256::digest(ip.octets()),
    });
    if digest == CtOutput::new([0; 32].into()) {
        return Err(AuthenticationFailed);
    }
    Ok(digest.into_bytes().into())
}

pub struct SmtpAuthMechFloorGuard {
    binding: Binding,
    terminal: Option<Rejection>,
    approved: Option<Policy>,
    held_floor: MinimumVersion,
    last_now: i64,
    buckets: HashMap<Key, u32>,
    // Exactly one entry per live bucket, in nondecreasing expiry order.
    expiries: VecDeque<(i64, Key)>,
}

impl SmtpAuthMechFloorGuard {
    pub fn new(binding: Binding) -> Result<Self, Rejection> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            approved: None,
            held_floor: MinimumVersion::Tls12,
            last_now: 0,
            buckets: HashMap::new(),
            expiries: VecDeque::new(),
        })
    }

    /// Clockless, independent of policy. Higher priority evidence supersedes
    /// an earlier fence. No later observation can clear a terminal fence.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Rejection> {
        if binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        for (present, reason) in [
            (evidence.legal_hold, Rejection::LegalHold),
            (evidence.immutable, Rejection::Immutable),
            (evidence.locked, Rejection::Locked),
            (evidence.compromised, Rejection::Compromised),
            (evidence.revoked, Rejection::Revoked),
            (evidence.disabled, Rejection::Disabled),
            (evidence.aborted, Rejection::Aborted),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Provision with fresh sealed principals from the same admin request.
    /// A new generation is required to widen an approved allowlist or budget.
    pub fn approve(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Result<(), Rejection> {
        self.provision(live, now, |tenant| require_direct_user(tenant, user, admin))
    }

    fn provision(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Rejection>,
    ) -> Result<(), Rejection> {
        self.refresh(live, now, |guard| authorize(guard.binding.tenant_id))?;
        self.approved = Some(live.policy);
        Ok(())
    }

    fn refresh(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(&Self) -> Result<(), Rejection>,
    ) -> Result<i64, Rejection> {
        self.observe(live.binding, live.evidence)?;
        authorize(self)?;
        if live.evidence.quarantined {
            return Err(Rejection::Quarantined);
        }
        live.policy.validate(self.approved)?;
        if now < 0 || now < self.last_now {
            return Err(Rejection::InvalidClock);
        }
        let expires = now
            .checked_add(live.policy.window_secs)
            .ok_or(Rejection::InvalidClock)?;

        // A valid floor applies even on a denied attempt. A single socket
        // negotiating TLS 1.3 does not change policy for other clients.
        if live.policy.minimum_version == MinimumVersion::Tls13 {
            self.held_floor = MinimumVersion::Tls13;
        }
        self.last_now = now;
        while self.expiries.front().is_some_and(|(end, _)| *end <= now) {
            if let Some((_, key)) = self.expiries.pop_front() {
                self.buckets.remove(&key);
            }
        }
        Ok(expires)
    }

    fn check(
        &mut self,
        live: Live,
        connection: Connection,
        now: i64,
    ) -> Result<(Key, i64), AuthenticationFailed> {
        if connection.binding != self.binding {
            return Err(AuthenticationFailed);
        }
        let expires = self
            .refresh(live, now, |guard| {
                guard.approved.map(|_| ()).ok_or(Rejection::Forbidden)
            })
            .map_err(|_| AuthenticationFailed)?;
        Ok((peer_key(connection.peer)?, expires))
    }

    fn offer(&self, policy: Policy, connection: Connection) -> Allowlist {
        match connection.transport {
            Transport::Verified(0x0304) => {}
            Transport::Verified(0x0303) if self.held_floor == MinimumVersion::Tls12 => {}
            _ => return Allowlist::default(),
        }
        let mut allowed = policy.allowed;
        if !connection.oauth_verifier_available {
            allowed.xoauth2 = false;
            allowed.oauthbearer = false;
        }
        allowed
    }

    /// Omit AUTH entirely on an empty offer. EHLO never spends an attempt.
    pub fn advertised(
        &mut self,
        live: Live,
        connection: Connection,
        now: i64,
    ) -> impl Iterator<Item = Mechanism> {
        let offered = match self.check(live, connection, now) {
            Ok(_) => self.offer(live.policy, connection),
            Err(_) => Allowlist::default(),
        };
        Mechanism::ALL
            .into_iter()
            .filter(move |&m| offered.contains(m))
    }

    /// Use nondecreasing seconds under the listener lock. Charge before
    /// checking TLS or parsing, including unknown, oversized and banned names.
    pub fn admit(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Mechanism, AuthenticationFailed> {
        let connection = request.connection;
        let (key, expires) = self.check(live, connection, now)?;
        self.charge(key, live.policy, expires)?;
        let offered = self.offer(live.policy, connection);
        // RFC 4422 section 3.1. Exact ASCII matches also exclude all controls,
        // Unicode whitespace, bidi marks, fillers and variation selectors.
        let name = request.mechanism;
        if !(1..=20).contains(&name.len()) || !name.is_ascii() {
            return Err(AuthenticationFailed);
        }
        Mechanism::ALL
            .into_iter()
            .find(|&m| offered.contains(m) && name.eq_ignore_ascii_case(m.as_str()))
            .ok_or(AuthenticationFailed)
    }

    fn charge(
        &mut self,
        key: Key,
        policy: Policy,
        expires: i64,
    ) -> Result<(), AuthenticationFailed> {
        if let Some(used) = self.buckets.get_mut(&key) {
            if *used >= policy.per_ip {
                return Err(AuthenticationFailed);
            }
            *used = used.checked_add(1).ok_or(AuthenticationFailed)?;
            return Ok(());
        }
        if self.buckets.len() >= policy.max_buckets {
            return Err(AuthenticationFailed);
        }
        self.buckets
            .try_reserve(1)
            .map_err(|_| AuthenticationFailed)?;
        self.expiries
            .try_reserve(1)
            .map_err(|_| AuthenticationFailed)?;
        self.buckets.insert(key, 1);
        self.expiries.push_back((expires, key));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        listener_id: 2,
        generation: Generation(3),
    };
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const TLS12: Transport = Transport::Verified(0x0303);
    const TLS13: Transport = Transport::Verified(0x0304);

    fn live() -> Live {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            policy: Policy {
                allowed: Allowlist {
                    plain: true,
                    login: true,
                    xoauth2: true,
                    oauthbearer: true,
                },
                minimum_version: MinimumVersion::Tls12,
                per_ip: 2,
                window_secs: 10,
                max_buckets: 2,
            },
        }
    }

    fn guard() -> SmtpAuthMechFloorGuard {
        let mut guard = SmtpAuthMechFloorGuard::new(BINDING).unwrap();
        guard.provision(live(), 0, |_| Ok(())).unwrap();
        guard
    }

    fn request(mechanism: &str) -> Request<'_> {
        Request {
            connection: Connection {
                binding: BINDING,
                transport: TLS12,
                oauth_verifier_available: false,
                peer: PEER.into(),
            },
            mechanism,
        }
    }

    #[test]
    fn binding_precedes_incoming_and_held_fences() {
        for invalid in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                SmtpAuthMechFloorGuard::new(invalid).err(),
                Some(Rejection::InvalidBinding)
            );
        }
        for foreign in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                listener_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut revoked = live();
            revoked.evidence.revoked = true;
            let mut other = request("LOGIN");
            other.connection.binding = foreign;
            assert_eq!(g.admit(revoked, other, 1), Err(AuthenticationFailed));
            assert_eq!(
                g.observe(foreign, revoked.evidence),
                Err(Rejection::InvalidBinding)
            );
            assert_eq!(g.admit(live(), request("LOGIN"), 0), Ok(Mechanism::Login));
            assert_eq!(
                g.observe(BINDING, revoked.evidence),
                Err(Rejection::Revoked)
            );
            assert_eq!(
                g.observe(foreign, live().evidence),
                Err(Rejection::InvalidBinding)
            );
            revoked.binding = foreign;
            assert_eq!(
                g.provision(revoked, -1, |_| unreachable!()),
                Err(Rejection::InvalidBinding)
            );
            assert_eq!(g.advertised(live(), request("").connection, 0).count(), 0);
            assert_eq!(
                g.admit(live(), request("LOGIN"), 0),
                Err(AuthenticationFailed)
            );
        }
    }

    #[test]
    fn clockless_fences_survive_and_escalate_before_authorization() {
        let mut g = guard();
        let mut bad = live();
        bad.policy.per_ip = 0;
        bad.evidence.aborted = true;
        assert_eq!(
            g.provision(bad, -1, |_| unreachable!()),
            Err(Rejection::Aborted)
        );
        bad.evidence.revoked = true;
        assert_eq!(
            g.admit(bad, request(""), i64::MAX),
            Err(AuthenticationFailed)
        );
        assert_eq!(
            g.observe(BINDING, Evidence::default()),
            Err(Rejection::Revoked)
        );
        assert_eq!(
            guard().observe(BINDING, bad.evidence),
            Err(Rejection::Revoked)
        );

        let mut g = guard();
        let mut e = Evidence::default();
        for reason in [
            Rejection::Aborted,
            Rejection::Disabled,
            Rejection::Revoked,
            Rejection::Compromised,
            Rejection::Locked,
            Rejection::Immutable,
            Rejection::LegalHold,
        ] {
            match reason {
                Rejection::Aborted => e.aborted = true,
                Rejection::Disabled => e.disabled = true,
                Rejection::Revoked => e.revoked = true,
                Rejection::Compromised => e.compromised = true,
                Rejection::Locked => e.locked = true,
                Rejection::Immutable => e.immutable = true,
                Rejection::LegalHold => e.legal_hold = true,
                _ => unreachable!(),
            }
            assert_eq!(g.observe(BINDING, e), Err(reason));
            assert_eq!(g.observe(BINDING, Evidence::default()), Err(reason));
        }
    }

    #[test]
    fn approval_precedes_quarantine_policy_and_time() {
        let mut g = SmtpAuthMechFloorGuard::new(BINDING).unwrap();
        assert_eq!(
            g.admit(live(), request("LOGIN"), 0),
            Err(AuthenticationFailed)
        );
        let mut blocked = live();
        blocked.policy.minimum_version = MinimumVersion::Tls13;
        blocked.policy.per_ip = 0;
        for quarantined in [false, true] {
            blocked.evidence.quarantined = quarantined;
            assert_eq!(
                g.provision(blocked, -1, |_| Err(Rejection::Forbidden)),
                Err(Rejection::Forbidden)
            );
        }
        assert_eq!(
            g.provision(blocked, 99, |_| Ok(())),
            Err(Rejection::Quarantined)
        );
        assert_eq!(g.provision(live(), 0, |_| Ok(())), Ok(()));
        assert_eq!(g.admit(live(), request("LOGIN"), 0), Ok(Mechanism::Login));
    }

    #[test]
    fn invalid_refresh_cannot_tighten_or_erase_debt() {
        let mut g = guard();
        let mut current = live();
        current.policy.allowed.login = false;
        current.policy.per_ip = 1;
        g.provision(current, 1, |_| Ok(())).unwrap();
        assert_eq!(g.admit(current, request("PLAIN"), 1), Ok(Mechanism::Plain));

        let p = current.policy;
        for policy in [
            Policy { per_ip: 0, ..p },
            Policy { per_ip: 2, ..p },
            Policy {
                per_ip: u32::MAX,
                ..p
            },
            Policy {
                max_buckets: 0,
                ..p
            },
            Policy {
                max_buckets: usize::MAX,
                ..p
            },
            Policy {
                window_secs: 1,
                ..p
            },
            Policy {
                window_secs: i64::MAX,
                ..p
            },
            Policy {
                allowed: Allowlist::default(),
                ..p
            },
            Policy {
                allowed: live().policy.allowed,
                ..p
            },
        ] {
            let mut invalid = current;
            invalid.policy = policy;
            invalid.policy.minimum_version = MinimumVersion::Tls13;
            assert_eq!(
                g.provision(invalid, 99, |_| Ok(())),
                Err(Rejection::InvalidPolicy)
            );
            assert_eq!(
                g.admit(invalid, request("PLAIN"), 99),
                Err(AuthenticationFailed)
            );
        }
        let mut strict = current;
        strict.policy.minimum_version = MinimumVersion::Tls13;
        for now in [i64::MIN, -1, 0, i64::MAX] {
            assert_eq!(
                g.provision(strict, now, |_| Ok(())),
                Err(Rejection::InvalidClock)
            );
            assert_eq!(
                g.admit(strict, request("PLAIN"), now),
                Err(AuthenticationFailed)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor, MinimumVersion::Tls12);
        assert_eq!(
            g.admit(current, request("PLAIN"), 10),
            Err(AuthenticationFailed)
        );
        assert_eq!(g.admit(current, request("PLAIN"), 11), Ok(Mechanism::Plain));
    }

    #[test]
    fn tls_floor_is_listener_policy_and_survives_denied_attempts() {
        let mut g = guard();
        let mut r = request("pLaIn");
        r.connection.transport = TLS13;
        assert_eq!(g.admit(live(), r, 0), Ok(Mechanism::Plain));
        assert_eq!(g.admit(live(), request("login"), 0), Ok(Mechanism::Login));

        let mut strict = live();
        strict.policy.minimum_version = MinimumVersion::Tls13;
        assert_eq!(
            g.admit(strict, request("LOGIN"), 1),
            Err(AuthenticationFailed)
        );
        assert_eq!(g.advertised(live(), request("").connection, 10).count(), 0);
        assert_eq!(
            g.admit(live(), request("LOGIN"), 10),
            Err(AuthenticationFailed)
        );
        let mut r = request("LOGIN");
        r.connection.transport = TLS13;
        assert_eq!(g.admit(live(), r, 10), Ok(Mechanism::Login));
    }

    #[test]
    fn offer_and_admission_share_exact_tls_and_verifier_requirements() {
        for transport in [
            Transport::Cleartext,
            Transport::Unverified,
            Transport::Verified(0),
            Transport::Verified(0x0301),
            Transport::Verified(0x0302),
            Transport::Verified(0x0305),
            Transport::Verified(u16::MAX),
        ] {
            for m in Mechanism::ALL {
                let mut r = request(m.as_str());
                r.connection.transport = transport;
                r.connection.oauth_verifier_available = true;
                let mut g = guard();
                assert_eq!(g.advertised(live(), r.connection, 0).count(), 0);
                assert_eq!(g.admit(live(), r, 0), Err(AuthenticationFailed));
            }
        }
        for transport in [TLS12, TLS13] {
            for oauth in [true, false] {
                for m in Mechanism::ALL {
                    let name = m.as_str().to_ascii_lowercase();
                    let mut r = request(&name);
                    r.connection.transport = transport;
                    r.connection.oauth_verifier_available = oauth;
                    let mut g = guard();
                    let mut policy = live();
                    policy.policy.allowed.login = false;
                    let allowed = match m {
                        Mechanism::Plain => true,
                        Mechanism::Login => false,
                        _ => oauth,
                    };
                    assert_eq!(
                        g.advertised(policy, r.connection, 0).any(|item| item == m),
                        allowed
                    );
                    assert_eq!(
                        g.admit(policy, r, 0),
                        allowed.then_some(m).ok_or(AuthenticationFailed)
                    );
                }
            }
        }
    }

    #[test]
    fn uniform_failure_for_legacy_unknown_and_invisible_tokens() {
        let denied = |name: &str| {
            let err = guard().admit(live(), request(name), 0).unwrap_err();
            assert_eq!(err.reply(), "535 5.7.8 Authentication failed\r\n");
            assert_eq!(format!("{err:?}"), "AuthenticationFailed");
        };
        for name in [
            "CRAM-MD5",
            "Digest-Md5",
            "ntlm",
            "ANONYMOUS",
            "EXTERNAL",
            "PLAIN-PLUS",
            "LOGIN=PLAIN",
            "",
            " PLAIN",
            "PLAIN ",
            "PLAIN marker",
            "marker@example.invalid",
        ] {
            denied(name);
        }
        denied(&"X".repeat(4097));
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{c}', '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{200f}', '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{ffa0}',
            ])
        {
            denied(&format!("LO{c}GIN"));
            denied(&format!("PLAIN{c}"));
        }
    }

    #[test]
    fn peer_buckets_charge_refusals_share_mapped_ips_and_expire_independently() {
        let mut g = guard();
        let mut a = request("LOGIN");
        a.connection.transport = Transport::Cleartext;
        assert_eq!(g.admit(live(), a, 0), Err(AuthenticationFailed));
        assert_eq!(
            g.admit(live(), request("NTLM"), 1),
            Err(AuthenticationFailed)
        );
        let mut mapped = request("PLAIN");
        mapped.connection.peer = PEER.to_ipv6_mapped().into();
        assert_eq!(g.admit(live(), mapped, 2), Err(AuthenticationFailed));

        let mut b = request("LOGIN");
        b.connection.peer = Ipv6Addr::LOCALHOST.into();
        let second = b.connection;
        assert_eq!(g.admit(live(), b, 3), Ok(Mechanism::Login));
        let third = Connection {
            peer: Ipv4Addr::LOCALHOST.into(),
            ..second
        };
        let attempt = |connection| Request {
            connection,
            mechanism: "LOGIN",
        };
        assert_eq!(
            g.admit(live(), attempt(third), 9),
            Err(AuthenticationFailed)
        );
        assert_eq!(g.admit(live(), attempt(third), 10), Ok(Mechanism::Login));
        assert_eq!(g.admit(live(), attempt(second), 10), Ok(Mechanism::Login));
        assert_eq!(
            g.admit(live(), attempt(second), 12),
            Err(AuthenticationFailed)
        );
        assert_eq!(g.admit(live(), request("PLAIN"), 13), Ok(Mechanism::Plain));
        assert_eq!(g.expiries.len(), 2);
        assert_eq!(g.buckets.len(), 2);
        assert_eq!(g.advertised(live(), second, 23).count(), 2);
        assert!(g.buckets.is_empty() && g.expiries.is_empty());
    }

    #[test]
    fn unusable_peers_never_get_a_bucket_or_offer() {
        let mut g = guard();
        for peer in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            let mut r = request("PLAIN");
            r.connection.peer = peer;
            assert_eq!(g.advertised(live(), r.connection, 0).count(), 0);
            assert_eq!(g.admit(live(), r, 0), Err(AuthenticationFailed));
        }
        assert!(g.buckets.is_empty() && g.expiries.is_empty());
    }
}
