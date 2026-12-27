//! Share one TenantQuota per tenant and serialize one guard per issued
//! session generation. Never allocate a bucket on a request, refresh or
//! retry. Restore replay, clock and terminal state across replicas and restarts
//! or require fresh sign-in. All times are trusted Unix seconds.
//!
//! Verify token signature, issuer, audience, lifetime and authorization
//! separately. Reject duplicate or ambiguous claims before projecting evidence.
//! This gate always requires PoP. Only evaluate returning Ok passes this gate.
//! Return a uniform external denial and never log inputs.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
pub use setjoin_authz::session_step_up_guard::SessionStatus;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const MAX_SESSIONS_PER_TENANT: usize = 4096;
pub const MAX_IDS_PER_SESSION: usize = 256;
pub const MAX_AGE_SECS: i64 = 300;
pub const MAX_FUTURE_SKEW_SECS: i64 = 60;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_URI_BYTES: usize = 2048;
const MAX_JTI_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Revoked,
    Compromised,
    InvalidClock,
    InvalidPolicy,
    InvalidProof,
    Replay,
    Capacity,
}

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Fingerprint, Denial> {
    let digest = Fingerprint::new(bytes.into());
    if digest == Fingerprint::new([0; 32].into()) {
        return Err(Denial::InvalidProof);
    }
    Ok(digest)
}

/// Resolve independently from the session authority and token issuance record.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    session_id: Fingerprint,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        session_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) || session_id == [0; 16] {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id: nonzero(Sha256::digest(session_id).into())
                .map_err(|_| Denial::BindingMismatch)?,
            generation,
        })
    }
}

/// Single-use projection of the sealed principal for this request.
pub struct Actor {
    domain: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    direct: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Exactly one decoded cnf.jkt (RFC 7638) or cnf.x5t#S256 (SHA-256 of
/// the complete DER leaf). The scheme is part of the issuance pin.
#[derive(Clone, Copy)]
pub enum Confirmation {
    Jkt([u8; 32]),
    X5tS256([u8; 32]),
}

enum Pin {
    Jkt(Fingerprint),
    X5tS256(Fingerprint),
}

impl Pin {
    fn new(cnf: Confirmation) -> Result<Self, Denial> {
        match cnf {
            Confirmation::Jkt(bytes) => nonzero(bytes).map(Self::Jkt),
            Confirmation::X5tS256(bytes) => nonzero(bytes).map(Self::X5tS256),
        }
    }

    fn matches(&self, cnf: Confirmation) -> bool {
        match (self, cnf) {
            (Self::Jkt(pin), Confirmation::Jkt(bytes))
            | (Self::X5tS256(pin), Confirmation::X5tS256(bytes)) => {
                nonzero(bytes).is_ok_and(|digest| *pin == digest)
            }
            _ => false,
        }
    }
}

/// Supply the SHA-256 of the exact verified access token independently of ath.
pub struct Token<'a> {
    pub binding: &'a Binding,
    pub cnf: Option<Confirmation>,
    pub sha256: [u8; 32],
}

/// Absolute HTTPS target from trusted routing without the request query.
/// Never strip a query from the signed htu.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub method: &'a str,
    pub uri: &'a str,
}

/// Project a verified dpop+jwt with an approved asymmetric algorithm, the
/// actual verification key's thumbprint, signed claims and verified nonce
/// where required. For mTLS use the authenticated peer on this connection.
/// Missing or unverified possession is None, including bare bearer requests.
#[derive(Clone, Copy)]
pub enum Proof<'a> {
    Dpop {
        jkt: [u8; 32],
        ath: [u8; 32],
        htm: &'a str,
        htu: &'a str,
        jti: &'a str,
        iat: i64,
    },
    Mtls {
        x5t_s256: [u8; 32],
    },
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_age_secs: i64,
    pub future_skew_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.tenant_id != ceiling.tenant_id
            || !(1..=ceiling.max_age_secs).contains(&self.max_age_secs)
            || !(0..=ceiling.future_skew_secs).contains(&self.future_skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: SessionStatus,
    pub policy: Option<Policy>,
}

struct Spent {
    digest: Fingerprint,
    until: i64,
}

impl Spent {
    fn deadline(iat: i64, ceiling: Policy) -> Result<i64, Denial> {
        iat.checked_add(ceiling.max_age_secs)
            .filter(|end| iat >= 0 && *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidProof)
    }

    fn new(jti: &str, iat: i64, ceiling: Policy) -> Result<Self, Denial> {
        if !(1..=MAX_JTI_BYTES).contains(&jti.len()) || !jti.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Denial::InvalidProof);
        }
        Ok(Self {
            until: Self::deadline(iat, ceiling)?,
            digest: nonzero(Sha256::digest(jti.as_bytes()).into())?,
        })
    }
}

/// Issuance quota only. Replay entries never compete across sessions. Retire
/// a guard only after its binding is permanently invalid at the authority.
pub struct TenantQuota {
    tenant_id: i64,
    sessions: Arc<Semaphore>,
}

impl TenantQuota {
    pub fn new(tenant_id: i64, max_sessions: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_SESSIONS_PER_TENANT).contains(&max_sessions) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            sessions: Arc::new(Semaphore::new(max_sessions)),
        })
    }
}

pub struct TokenProtectPopGuard {
    _slot: OwnedSemaphorePermit,
    binding: Binding,
    pin: Pin,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    capacity: usize,
    spent: Vec<Spent>,
    sealed_until: Option<i64>,
}

impl TokenProtectPopGuard {
    /// Initialize once from the approved issuance record. Changing scheme or
    /// key requires a new binding. Reserve a disjoint quota for this session.
    pub fn new(
        tenant: &TenantQuota,
        binding: Binding,
        pin: Confirmation,
        ceiling: Policy,
        capacity: usize,
    ) -> Result<Self, Denial> {
        if tenant.tenant_id != binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        let pin = Pin::new(pin)?;
        ceiling.validate(Policy {
            tenant_id: binding.tenant_id,
            max_age_secs: MAX_AGE_SECS,
            future_skew_secs: MAX_FUTURE_SKEW_SECS,
        })?;
        if !(1..=MAX_IDS_PER_SESSION).contains(&capacity) {
            return Err(Denial::InvalidPolicy);
        }
        let slot = Arc::clone(&tenant.sessions)
            .try_acquire_owned()
            .map_err(|_| Denial::Capacity)?;
        let mut spent = Vec::new();
        spent
            .try_reserve_exact(capacity)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            _slot: slot,
            binding,
            pin,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            capacity,
            spent,
            sealed_until: None,
        })
    }

    /// Apply trusted lifecycle evidence even without a principal or clock.
    pub fn observe(&mut self, binding: &Binding, status: SessionStatus) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            SessionStatus::Revoked => Denial::Revoked,
            SessionStatus::Compromised => Denial::Compromised,
            SessionStatus::Ineligible => return Err(Denial::Forbidden),
            SessionStatus::ActiveDirectUser => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Import trusted replay evidence without a clock. Use only a previously
    /// admitted proof's verified key, jti and iat. When full, cover missing
    /// evidence through its own deadline without evicting a live entry.
    pub fn observe_replay(
        &mut self,
        binding: &Binding,
        jkt: [u8; 32],
        jti: &str,
        iat: i64,
    ) -> Result<(), Denial> {
        if binding != &self.binding || !self.pin.matches(Confirmation::Jkt(jkt)) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let entry = Spent::new(jti, iat, self.ceiling)?;
        if entry.until > self.last_now {
            if let Some(old) = self.spent_entry(&entry.digest) {
                old.until = old.until.max(entry.until);
            } else if self.spent.len() < self.capacity {
                self.spent.push(entry);
            } else {
                self.sealed_until = Some(
                    self.sealed_until
                        .map_or(entry.until, |t| t.max(entry.until)),
                );
                return Err(Denial::Capacity);
            }
        }
        Err(Denial::Replay)
    }

    // Scan the entire bounded bucket regardless of the matching slot.
    fn spent_entry(&mut self, digest: &Fingerprint) -> Option<&mut Spent> {
        let mut found = None;
        for entry in &mut self.spent {
            if entry.digest == *digest {
                found = Some(entry);
            }
        }
        found
    }

    /// Serialize with both forms of observation. Valid policy tightening and
    /// clock progress survive a rejected presentation. No failed first use
    /// consumes an ID or extends a seal.
    pub fn evaluate(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        token: &Token<'_>,
        target: Target<'_>,
        proof: Option<Proof<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if token.binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        // An invalid clock cannot lift a seal, even provisionally. Only
        // release it below after committing a valid rollback fence.
        if self
            .sealed_until
            .is_some_and(|end| now < end || now > MAX_UNIX_SECONDS)
        {
            return Err(Denial::Replay);
        }
        actor.require_direct_user(&self.binding)?;
        if now < 0 || !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if let Some(Proof::Dpop { iat, .. }) = proof {
            Spent::deadline(iat, self.ceiling)?;
        }
        self.held_floor.max_age_secs = self.held_floor.max_age_secs.min(policy.max_age_secs);
        self.held_floor.future_skew_secs = self
            .held_floor
            .future_skew_secs
            .min(policy.future_skew_secs);
        self.last_now = now;
        self.spent.retain(|e| now < e.until);
        self.sealed_until = None;

        let token_hash = nonzero(token.sha256)?;
        if !token.cnf.is_some_and(|cnf| self.pin.matches(cnf)) || !target.valid() {
            return Err(Denial::InvalidProof);
        }
        match proof.ok_or(Denial::InvalidProof)? {
            Proof::Mtls { x5t_s256 } => {
                if !self.pin.matches(Confirmation::X5tS256(x5t_s256)) {
                    return Err(Denial::InvalidProof);
                }
                // RFC 8705 authenticates the channel. There is no DPoP jti.
                Ok(())
            }
            Proof::Dpop {
                jkt,
                ath,
                htm,
                htu,
                jti,
                iat,
            } => {
                if !self.pin.matches(Confirmation::Jkt(jkt))
                    || nonzero(ath)? != token_hash
                    || htm != target.method
                    || htu != target.uri
                {
                    return Err(Denial::InvalidProof);
                }
                self.consume(jti, iat, now)
            }
        }
    }

    fn consume(&mut self, jti: &str, iat: i64, now: i64) -> Result<(), Denial> {
        let entry = Spent::new(jti, iat, self.ceiling)?;
        let latest = now
            .checked_add(self.held_floor.future_skew_secs)
            .ok_or(Denial::InvalidClock)?;
        let end = iat
            .checked_add(self.held_floor.max_age_secs)
            .ok_or(Denial::InvalidProof)?;
        if self.spent_entry(&entry.digest).is_some() {
            return Err(Denial::Replay);
        }
        if iat > latest || now >= end {
            return Err(Denial::InvalidProof);
        }
        if self.spent.len() >= self.capacity {
            return Err(Denial::Capacity);
        }
        self.spent.push(entry);
        Ok(())
    }
}

impl Target<'_> {
    // Require an unescaped HTTPS origin and path. Compare the original bytes,
    // never a repaired URL. In particular a special host ending in a number
    // must already be a canonical dotted quad before URL parsing.
    fn valid(self) -> bool {
        if !(1..=32).contains(&self.method.len())
            || !self.method.bytes().all(|b| b.is_ascii_uppercase())
            || self.uri.len() > MAX_URI_BYTES
        {
            return false;
        }
        let Some((authority, path)) = self
            .uri
            .strip_prefix("https://")
            .and_then(|s| s.split_once('/'))
        else {
            return false;
        };
        if path.starts_with('/')
            || path.contains("//")
            || path.split('/').any(|s| matches!(s, "." | ".."))
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        {
            return false;
        }
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if !authority.ends_with(']') => {
                if port.starts_with('0')
                    || !port.bytes().all(|b| b.is_ascii_digit())
                    || !port.parse::<u16>().is_ok_and(|p| p != 443)
                {
                    return false;
                }
                host
            }
            _ => authority,
        };
        if let Some(literal) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            let Ok(ip) = literal.parse::<Ipv6Addr>() else {
                return false;
            };
            let mut canonical = String::new();
            return canonical.try_reserve_exact(39).is_ok()
                && write!(canonical, "{ip}").is_ok()
                && canonical == literal;
        }
        let numeric = host.rsplit('.').next().is_some_and(|label| {
            label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if numeric {
            return host.parse::<Ipv4Addr>().is_ok();
        }
        // The authz HTTPS parser uses the same special-host implementation as
        // url::Host::parse, including IDNA validation of ASCII A-labels.
        host.len() <= 253
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            && setjoin_authz::ssrf::valid_url(self.uri)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: [u8; 32] = [7; 32];
    const HASH: [u8; 32] = [8; 32];
    const PIN: Confirmation = Confirmation::Jkt(KEY);
    const CERT: Confirmation = Confirmation::X5tS256(KEY);
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_age_secs: 10,
        future_skew_secs: 2,
    };
    const TARGET: Target<'static> = Target {
        method: "POST",
        uri: "https://mail.example/api/send",
    };

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(1, user(2), [3; 16], Generation(4)).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            domain: Some(1),
            user_id: user(2),
            generation: Generation(4),
            direct: true,
        }
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: SessionStatus::ActiveDirectUser,
            policy: Some(POLICY),
        }
    }

    fn token(binding: &Binding) -> Token<'_> {
        Token {
            binding,
            cnf: Some(PIN),
            sha256: HASH,
        }
    }

    fn dpop(jti: &str, iat: i64) -> Proof<'_> {
        Proof::Dpop {
            jkt: KEY,
            ath: HASH,
            htm: TARGET.method,
            htu: TARGET.uri,
            jti,
            iat,
        }
    }

    fn tenant() -> TenantQuota {
        TenantQuota::new(1, 2).unwrap()
    }

    fn guard() -> TokenProtectPopGuard {
        TokenProtectPopGuard::new(&tenant(), binding(), PIN, POLICY, 1).unwrap()
    }

    fn check(g: &mut TokenProtectPopGuard, id: &str, iat: i64, now: i64) -> Result<(), Denial> {
        let b = binding();
        g.evaluate(
            actor(),
            live(&b),
            &token(&b),
            TARGET,
            Some(dpop(id, iat)),
            now,
        )
    }

    #[test]
    fn tenant_limits_are_disjoint_and_retiring_a_session_returns_its_slot() {
        for limit in [0, MAX_SESSIONS_PER_TENANT + 1, usize::MAX] {
            assert!(matches!(TenantQuota::new(1, limit), Err(InvalidPolicy)));
        }
        assert!(TenantQuota::new(0, 1).is_err());
        let quota = TenantQuota::new(1, 1).unwrap();
        let other = TenantQuota::new(2, 1).unwrap();
        let open = |q, id| {
            let b = Binding::new(1, user(2), [id; 16], Generation(4)).unwrap();
            TokenProtectPopGuard::new(q, b, PIN, POLICY, 1)
        };
        assert!(matches!(open(&other, 3), Err(BindingMismatch)));
        let mut first = open(&quota, 3).unwrap();
        assert!(matches!(open(&quota, 4), Err(Capacity)));
        let foreign = Binding::new(2, user(2), [3; 16], Generation(4)).unwrap();
        let policy = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert!(TokenProtectPopGuard::new(&other, foreign, PIN, policy, 1).is_ok());
        assert_eq!(
            first.observe(&binding(), SessionStatus::Revoked),
            Err(Revoked)
        );
        drop(first);
        assert!(open(&quota, 4).is_ok());
    }

    #[test]
    fn invalid_issuance_never_opens_a_bucket() {
        for tenant in [i64::MIN, -1, 0] {
            assert!(Binding::new(tenant, user(2), [3; 16], Generation(4)).is_err());
        }
        assert!(Binding::new(1, user(2), [0; 16], Generation(4)).is_err());
        assert!(Binding::new(1, user(2), [3; 16], Generation(0)).is_err());
        for pin in [Confirmation::Jkt([0; 32]), Confirmation::X5tS256([0; 32])] {
            assert!(matches!(
                TokenProtectPopGuard::new(&tenant(), binding(), pin, POLICY, 1),
                Err(InvalidProof)
            ));
        }
        for n in [0, MAX_IDS_PER_SESSION + 1, usize::MAX] {
            assert!(matches!(
                TokenProtectPopGuard::new(&tenant(), binding(), PIN, POLICY, n),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                tenant_id: 9,
                ..POLICY
            },
            Policy {
                max_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_age_secs: MAX_AGE_SECS + 1,
                ..POLICY
            },
            Policy {
                future_skew_secs: -1,
                ..POLICY
            },
            Policy {
                future_skew_secs: MAX_FUTURE_SKEW_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                TokenProtectPopGuard::new(&tenant(), binding(), PIN, policy, 1),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_authority_cannot_probe_or_set_a_fence_and_foreign_tokens_fail() {
        let b = binding();
        for other in [
            Binding::new(9, user(2), [3; 16], Generation(4)),
            Binding::new(1, user(9), [3; 16], Generation(4)),
            Binding::new(1, user(2), [9; 16], Generation(4)),
            Binding::new(1, user(2), [3; 16], Generation(9)),
        ] {
            let other = other.unwrap();
            let mut g = guard();
            assert_eq!(
                g.observe(&other, SessionStatus::Compromised),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.observe_replay(&other, KEY, "a", 100),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.evaluate(
                    actor(),
                    live(&b),
                    &token(&other),
                    TARGET,
                    Some(dpop("a", 100)),
                    101
                ),
                Err(BindingMismatch)
            );
            assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
            assert_eq!(g.observe(&b, SessionStatus::Revoked), Err(Revoked));
            assert_eq!(
                g.observe(&other, SessionStatus::Ineligible),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn first_matching_stop_survives_bad_actor_policy_clock_and_missing_proof() {
        let b = binding();
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Compromised, Compromised),
        ] {
            for now in [i64::MIN, -1, 99, 100, i64::MAX] {
                let mut g = guard();
                assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
                let event = Live {
                    binding: &b,
                    status,
                    policy: None,
                };
                let denied = Actor {
                    domain: None,
                    ..actor()
                };
                assert_eq!(
                    g.evaluate(denied, event, &token(&b), TARGET, None, now),
                    Err(reason)
                );
                assert_eq!(g.observe(&b, SessionStatus::Ineligible), Err(reason));
                assert_eq!(g.observe(&b, SessionStatus::Revoked), Err(reason));
                assert_eq!(g.observe_replay(&b, KEY, "", -1), Err(reason));
                assert_eq!(check(&mut g, "b", 110, -1), Err(reason));
                assert_eq!(check(&mut g, "b", 110, 110), Err(reason));
            }
        }
    }

    #[test]
    fn only_direct_owner_can_consume_or_advance_time() {
        let b = binding();
        let mut g = guard();
        assert_eq!(g.observe(&b, SessionStatus::Ineligible), Err(Forbidden));
        for denied in [
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(2),
                ..actor()
            },
            Actor {
                user_id: user(3),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(5),
                ..actor()
            },
            Actor {
                direct: false,
                ..actor()
            },
        ] {
            assert_eq!(
                g.evaluate(
                    denied,
                    live(&b),
                    &token(&b),
                    TARGET,
                    Some(dpop("a", 101)),
                    101
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
    }

    #[test]
    fn no_bearer_fallback_or_scheme_confusion_even_with_identical_bytes() {
        let b = binding();
        let tls = Proof::Mtls { x5t_s256: KEY };
        let jwt = dpop("a", 100);
        for (pin, wrong, valid, other) in [(PIN, CERT, jwt, tls), (CERT, PIN, tls, jwt)] {
            let mut g = TokenProtectPopGuard::new(&tenant(), binding(), pin, POLICY, 1).unwrap();
            let mut present = |cnf, sha256, proof| {
                g.evaluate(
                    actor(),
                    live(&b),
                    &Token {
                        binding: &b,
                        cnf,
                        sha256,
                    },
                    TARGET,
                    proof,
                    100,
                )
            };
            assert_eq!(present(None, HASH, None), Err(InvalidProof));
            assert_eq!(present(None, HASH, Some(valid)), Err(InvalidProof));
            assert_eq!(present(Some(pin), HASH, None), Err(InvalidProof));
            assert_eq!(present(Some(wrong), HASH, Some(other)), Err(InvalidProof));
            assert_eq!(present(Some(pin), HASH, Some(other)), Err(InvalidProof));
            assert_eq!(present(Some(pin), [0; 32], Some(valid)), Err(InvalidProof));
            assert_eq!(present(Some(pin), HASH, Some(valid)), Ok(()));
        }
    }

    #[test]
    fn token_confirmation_and_possession_must_both_match_issuance() {
        let b = binding();
        let mut g = guard();
        let mut tls = TokenProtectPopGuard::new(&tenant(), binding(), CERT, POLICY, 1).unwrap();
        for bad in (0..32)
            .map(|i| {
                let mut bytes = KEY;
                bytes[i] ^= 1;
                bytes
            })
            .chain([[0; 32]])
        {
            let mut proof = dpop("a", 100);
            let mut present = |cnf, p| {
                g.evaluate(
                    actor(),
                    live(&b),
                    &Token {
                        cnf: Some(cnf),
                        ..token(&b)
                    },
                    TARGET,
                    Some(p),
                    100,
                )
            };
            assert_eq!(present(Confirmation::Jkt(bad), proof), Err(InvalidProof));
            if let Proof::Dpop { ref mut jkt, .. } = proof {
                *jkt = bad;
            }
            assert_eq!(present(PIN, proof), Err(InvalidProof));
            assert_eq!(present(Confirmation::Jkt(bad), proof), Err(InvalidProof));
            let mut mtls = |cnf, x5t_s256| {
                tls.evaluate(
                    actor(),
                    live(&b),
                    &Token {
                        cnf: Some(cnf),
                        ..token(&b)
                    },
                    TARGET,
                    Some(Proof::Mtls { x5t_s256 }),
                    100,
                )
            };
            assert_eq!(mtls(Confirmation::X5tS256(bad), KEY), Err(InvalidProof));
            assert_eq!(mtls(CERT, bad), Err(InvalidProof));
            assert_eq!(mtls(CERT, KEY), Ok(()));
        }
        for ath in [[0; 32], KEY] {
            let mut proof = dpop("a", 100);
            if let Proof::Dpop {
                ath: ref mut value, ..
            } = proof
            {
                *value = ath;
            }
            assert_eq!(
                g.evaluate(actor(), live(&b), &token(&b), TARGET, Some(proof), 100),
                Err(InvalidProof)
            );
        }
        assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
    }

    #[test]
    fn exact_method_and_target_are_checked_before_consumption() {
        let b = binding();
        let mut g = guard();
        for target in [
            Target {
                method: "GET",
                ..TARGET
            },
            Target {
                uri: "https://mail.example/api/Send",
                ..TARGET
            },
            Target {
                uri: "https://mail.example:8443/api/send",
                ..TARGET
            },
            Target {
                uri: "https://other.example/api/send",
                ..TARGET
            },
        ] {
            assert_eq!(
                g.evaluate(
                    actor(),
                    live(&b),
                    &token(&b),
                    target,
                    Some(dpop("a", 100)),
                    100
                ),
                Err(InvalidProof)
            );
        }
        assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
        assert_eq!(check(&mut g, "a", 100, 100), Err(Replay));
    }

    #[test]
    fn no_url_repairs_or_ambiguous_authorities() {
        for uri in [
            "https://example.org/",
            "https://mail.example:8443/path-1/a_b~.txt",
            "https://192.0.2.1/",
            "https://[2001:db8::1]:8443/api",
        ] {
            assert!(Target { uri, ..TARGET }.valid());
        }
        for uri in [
            "",
            "http://example.org/",
            "https:///example.org/",
            "https://",
            "https://example.org",
            "https://@example.org/",
            "https://x:y@example.org/",
            "https://example.org#fragment/",
            "https://example.org/a#",
            "https://example.org/?q=1",
            "https://example.org:0/",
            "https://example.org:+80/",
            "https://example.org:0443/",
            "https://example.org:65536/",
            "https://example.org:/",
            "https://example.org:443/",
            "https://example.org./",
            "https://EXAMPLE.org/",
            "https://-a.example/",
            "https://xn--a.example/",
            "https://bad..example/",
            "https://%65xample.org/",
            "https://example.org//a",
            "https://example.org/a/../b",
            "https://example.org/./b",
            "https://example.org/%2e%2e/b",
            "https://example.org/a%2fb",
            "https://example.org/a\\b",
            "https://example.org/\tb",
            "https://example.org/\u{3164}",
            "https://example.org/\u{fe0f}",
            "https://192.0.2.1./",
            "https://192.00.2.1/",
            "https://192.513/",
            "https://0300.0.2.1/",
            "https://0xc0000201/",
            "https://3221225985/",
            "https://0xc0.0.2.0x1/",
            "https://256.0.2.1/",
            "https://[::1]@example.org/",
            "https://[invalid]/",
            "https://[2001:0DB8::1]/",
            "https://[::1]:0/",
            "https://::1/",
            &format!("https://{}.example/", "x".repeat(64)),
            &format!("https://example.org/{}", "a".repeat(MAX_URI_BYTES)),
        ] {
            assert!(!Target { uri, ..TARGET }.valid());
        }
        for method in [
            "",
            "Get",
            "POST ",
            "GET\n",
            "GET\u{c}",
            "GET\u{85}",
            &"A".repeat(33),
        ] {
            assert!(!Target { method, ..TARGET }.valid());
        }
    }

    #[test]
    fn bounded_visible_ids_only_and_exclusive_age_with_inclusive_future_skew() {
        let mut g = guard();
        for id in [
            "",
            " ",
            "a\tb",
            "a\u{c}",
            "a\u{85}",
            "\u{202e}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{e01ef}",
            &"a".repeat(MAX_JTI_BYTES + 1),
        ] {
            assert_eq!(check(&mut g, id, 100, 100), Err(InvalidProof));
        }
        for iat in [i64::MIN, -1, 90, 103, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(check(&mut g, "a", iat, 100), Err(InvalidProof));
        }
        assert_eq!(check(&mut g, &"a".repeat(MAX_JTI_BYTES), 102, 100), Ok(()));
        assert_eq!(check(&mut g, "b", 111, 111), Err(Capacity));
        assert_eq!(check(&mut g, "b", 111, 112), Ok(()));
        let mut g = guard();
        assert_eq!(check(&mut g, "a", 0, 0), Ok(()));
        assert_eq!(check(&mut g, "a", 0, 10), Err(InvalidProof));
        assert_eq!(check(&mut g, "a", 0, 9), Err(InvalidClock));
        assert_eq!(check(&mut g, "a", 1, 10), Ok(()));
    }

    #[test]
    fn invalid_time_and_policy_cannot_change_floors_or_reclaim_ids() {
        let b = binding();
        let mut g = guard();
        assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
        let strict = Policy {
            max_age_secs: 1,
            future_skew_secs: 0,
            ..POLICY
        };
        let mut apply = |policy, now| {
            g.evaluate(
                actor(),
                Live { policy, ..live(&b) },
                &token(&b),
                TARGET,
                None,
                now,
            )
        };
        for now in [i64::MIN, -1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(apply(Some(strict), now), Err(InvalidClock));
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 2,
                ..strict
            }),
            Some(Policy {
                max_age_secs: 0,
                ..strict
            }),
            Some(Policy {
                max_age_secs: 11,
                ..strict
            }),
            Some(Policy {
                max_age_secs: i64::MAX,
                ..strict
            }),
            Some(Policy {
                future_skew_secs: -1,
                ..strict
            }),
            Some(Policy {
                future_skew_secs: 3,
                ..strict
            }),
        ] {
            assert_eq!(apply(policy, 200), Err(InvalidPolicy));
        }
        assert_eq!(check(&mut g, "b", i64::MAX, 200), Err(InvalidProof));
        assert_eq!(g.last_now, 100);
        assert_eq!(g.held_floor.max_age_secs, 10);
        assert_eq!(g.held_floor.future_skew_secs, 2);
        assert_eq!(check(&mut g, "a", 100, 100), Err(Replay));
        let tightened = Live {
            policy: Some(strict),
            ..live(&b)
        };
        assert_eq!(
            g.evaluate(actor(), tightened, &token(&b), TARGET, None, 110),
            Err(InvalidProof)
        );
        assert_eq!(check(&mut g, "b", 109, 110), Err(InvalidProof));
        assert_eq!(check(&mut g, "b", 111, 110), Err(InvalidProof));
        assert_eq!(check(&mut g, "b", 110, 110), Ok(()));
    }

    #[test]
    fn full_cache_refuses_new_uses_without_eviction_or_permanent_seal() {
        let mut g = guard();
        assert_eq!(check(&mut g, "a", 100, 100), Ok(()));
        assert_eq!(check(&mut g, "b", 101, 101), Err(Capacity));
        assert_eq!(g.sealed_until, None);
        assert_eq!(check(&mut g, "a", 101, 101), Err(Replay));
        assert_eq!(check(&mut g, "b", 101, 110), Ok(()));
        assert_eq!(check(&mut g, "a", 100, 109), Err(InvalidClock));
        assert_eq!(check(&mut g, "a", 111, 111), Ok(()));
    }

    #[test]
    fn clockless_overflow_seals_only_the_exact_session_through_the_latest_deadline() {
        let b = binding();
        let quota = tenant();
        let mut g = TokenProtectPopGuard::new(&quota, binding(), PIN, POLICY, 1).unwrap();
        assert_eq!(
            g.observe_replay(&b, [9; 32], "a", 100),
            Err(BindingMismatch)
        );
        assert_eq!(g.observe_replay(&b, KEY, "a", i64::MAX), Err(InvalidProof));
        assert_eq!(g.observe_replay(&b, KEY, "a", 100), Err(Replay));
        assert_eq!(g.observe_replay(&b, KEY, "a", 101), Err(Replay));
        assert_eq!(check(&mut g, "a", 101, 110), Err(Replay));
        assert_eq!(g.observe_replay(&b, KEY, "b", 110), Err(Capacity));
        assert_eq!(g.observe_replay(&b, KEY, "c", 108), Err(Capacity));
        assert_eq!(g.sealed_until, Some(120));
        for now in [-1, i64::MAX] {
            assert_eq!(check(&mut g, "d", 119, now), Err(Replay));
            assert_eq!(g.last_now, 110);
            assert_eq!(g.sealed_until, Some(120));
        }
        let missing = Live {
            policy: None,
            ..live(&b)
        };
        assert_eq!(
            g.evaluate(actor(), missing, &token(&b), TARGET, None, 120),
            Err(InvalidPolicy)
        );
        assert_eq!(g.sealed_until, Some(120));
        assert_eq!(check(&mut g, "d", 119, 119), Err(Replay));

        let other = || Binding::new(1, user(2), [5; 16], Generation(4)).unwrap();
        let mut independent = TokenProtectPopGuard::new(&quota, other(), PIN, POLICY, 1).unwrap();
        let second = other();
        assert_eq!(
            independent.evaluate(
                actor(),
                live(&second),
                &token(&second),
                TARGET,
                Some(dpop("b", 110)),
                110
            ),
            Ok(())
        );

        assert_eq!(check(&mut g, "d", 119, 120), Ok(()));
        assert_eq!(g.sealed_until, None);
        assert_eq!(g.observe_replay(&b, KEY, "b", 110), Err(Replay));
        assert_eq!(g.sealed_until, None);
        assert_eq!(check(&mut g, "b", 110, 119), Err(InvalidClock));
    }
}
