//! Serialize one guard per session generation across refreshes and retries.
//! Issue only once from the trusted session record. Share one quota per tenant.
//! Restore clocks, pins, floors and replay state across replicas and restarts
//! or require a new sign-in. Retire only permanently invalidated bindings.
//!
//! The host verifies token signature, issuer, audience, lifetime and permissions.
//! Reject ambiguous or duplicate claims before projection. Never log inputs.
//! Only a successful evaluation passes this gate. Return uniform external errors.
#![forbid(unsafe_code)]

pub use crate::token_protect_pop_guard::{
    Target, MAX_AGE_SECS, MAX_FUTURE_SKEW_SECS, MAX_IDS_PER_SESSION, MAX_SESSIONS_PER_TENANT,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const MAX_SESSIONS_PER_USER: usize = 8;
pub const MAX_IDS_PER_USER: usize = 1024;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_JTI_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Compromised,
    Revoked,
    Replay,
    InvalidClock,
    InvalidPolicy,
    InvalidProof,
    Capacity,
}

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Fingerprint, Denial> {
    let value = Fingerprint::new(bytes.into());
    if value == Fingerprint::new([0; 32].into()) {
        return Err(Denial::InvalidProof);
    }
    Ok(value)
}

/// Resolve independently from issuance, current session authority and token.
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

/// Single-use projection of the sealed principal for this admission.
pub struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(
        self,
        tenant: i64,
        id: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.id != id
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes shared reads and rejects unclassified grants.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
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

struct Writer<'a> {
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn authorize(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [write] = crate::POLICY_WRITE;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted role cannot widen an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// An authorized tenant snapshot. The issuance limits are immutable ceilings.
#[derive(Clone, Copy)]
pub struct Policy {
    tenant_id: i64,
    require_pop: bool,
    max_age_secs: i64,
    future_skew_secs: i64,
}

impl Policy {
    /// Use the two sealed principals from the same policy write.
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        tenant_id: i64,
        require_pop: bool,
        max_age_secs: i64,
        future_skew_secs: i64,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Actor::from(user).require_direct_user(tenant_id, admin.actor(), admin.generation())?;
        Writer {
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(tenant_id, |keys| admin.global_any(keys))?;
        let policy = Self {
            tenant_id,
            require_pop,
            max_age_secs,
            future_skew_secs,
        };
        policy.validate(tenant_id, MAX_AGE_SECS, MAX_FUTURE_SKEW_SECS)?;
        Ok(policy)
    }

    fn validate(self, tenant: i64, age: i64, skew: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=age).contains(&self.max_age_secs)
            || !(0..=skew).contains(&self.future_skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Reserve disjoint session and replay budgets for an authoritative roster.
/// A request cannot create a user or borrow another user's slots.
pub struct TenantQuota {
    tenant_id: i64,
    slots: HashMap<ActorId, Arc<Semaphore>>,
    ids_per_session: usize,
}

impl TenantQuota {
    pub fn new(
        tenant_id: i64,
        users: &[ActorId],
        sessions_per_user: usize,
        ids_per_session: usize,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || users.is_empty()
            || !(1..=MAX_SESSIONS_PER_USER).contains(&sessions_per_user)
            || !(1..=MAX_IDS_PER_SESSION).contains(&ids_per_session)
            || users
                .len()
                .checked_mul(sessions_per_user)
                .ok_or(Denial::Capacity)?
                > MAX_SESSIONS_PER_TENANT
            || sessions_per_user
                .checked_mul(ids_per_session)
                .ok_or(Denial::Capacity)?
                > MAX_IDS_PER_USER
        {
            return Err(Denial::Capacity);
        }
        let mut slots = HashMap::new();
        slots
            .try_reserve(users.len())
            .map_err(|_| Denial::Capacity)?;
        for &user in users {
            if slots
                .insert(user, Arc::new(Semaphore::new(sessions_per_user)))
                .is_some()
            {
                return Err(Denial::BindingMismatch);
            }
        }
        Ok(Self {
            tenant_id,
            slots,
            ids_per_session,
        })
    }
}

/// Independent, authoritative signals for this exact binding and its issued key.
#[derive(Clone, Copy)]
pub struct Status {
    pub compromised: bool,
    pub revoked: bool,
    pub replayed: bool,
    pub eligible: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Option<Policy>,
}

/// SHA-256 of the exact verified token and its single decoded cnf.jkt.
/// None denotes an explicitly unbound token, never a malformed claim.
pub struct Token<'a> {
    pub binding: &'a Binding,
    pub sha256: [u8; 32],
    pub cnf_jkt: Option<[u8; 32]>,
}

/// Supply only an authenticated dpop+jwt for this request. Verify an approved
/// asymmetric algorithm, signature and required nonce upstream. Derive jkt
/// from the actual verification key (RFC 7638). Decode ath strictly.
#[derive(Clone, Copy)]
pub struct Proof<'a> {
    pub jkt: [u8; 32],
    pub ath: [u8; 32],
    pub htm: &'a str,
    pub htu: &'a str,
    pub iat: i64,
    pub jti: &'a str,
}

struct Spent {
    jti: Fingerprint,
    until: i64,
}

pub struct CaTokenBindingPopGuard {
    _slot: OwnedSemaphorePermit,
    binding: Binding,
    pin: Option<Fingerprint>,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    capacity: usize,
    spent: Vec<Spent>,
}

impl CaTokenBindingPopGuard {
    /// Install the immutable issuance pin. A new key requires a new binding.
    pub fn new(
        quota: &TenantQuota,
        binding: Binding,
        actor: Actor,
        cnf_jkt: Option<[u8; 32]>,
        ceiling: Policy,
        now: i64,
    ) -> Result<Self, Denial> {
        if binding.tenant_id != quota.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        actor.require_direct_user(binding.tenant_id, binding.user_id, binding.generation)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        ceiling.validate(binding.tenant_id, MAX_AGE_SECS, MAX_FUTURE_SKEW_SECS)?;
        let pin = cnf_jkt.map(nonzero).transpose()?;
        if ceiling.require_pop && pin.is_none() {
            return Err(Denial::InvalidProof);
        }
        let slots = quota
            .slots
            .get(&binding.user_id)
            .ok_or(Denial::BindingMismatch)?;
        let slot = Arc::clone(slots)
            .try_acquire_owned()
            .map_err(|_| Denial::Capacity)?;
        let mut spent = Vec::new();
        if pin.is_some() {
            spent
                .try_reserve_exact(quota.ids_per_session)
                .map_err(|_| Denial::Capacity)?;
        }
        Ok(Self {
            _slot: slot,
            binding,
            pin,
            ceiling,
            held_floor: ceiling,
            last_now: now,
            terminal: None,
            capacity: quota.ids_per_session,
            spent,
        })
    }

    /// Clockless lifecycle delivery. A stronger signal upgrades a prior stop.
    /// An ineligible or quarantined session may recover. Success grants no access.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.terminal = if status.compromised || self.terminal == Some(Denial::Compromised) {
            Some(Denial::Compromised)
        } else if status.revoked || self.terminal == Some(Denial::Revoked) {
            Some(Denial::Revoked)
        } else if status.replayed {
            Some(Denial::Replay)
        } else {
            self.terminal
        };
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !status.eligible {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Use trusted Unix seconds and a request target from routing. Pass None
    /// only for an explicit bearer presentation. Reject failed verification
    /// upstream, including failed DPoP with an otherwise usable bearer token.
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
        actor.require_direct_user(
            self.binding.tenant_id,
            self.binding.user_id,
            self.binding.generation,
        )?;
        let valid_clock = (self.last_now..=MAX_UNIX_SECONDS).contains(&now);
        // Retain IDs through the original ceiling even after a policy change.
        let receipt = proof
            .map(|p| deadline(p.iat, self.ceiling.max_age_secs).map(|until| (p.iat, until)))
            .transpose()?;
        // A verified duplicate is terminal for this binding's key. Never let
        // a broken clock age out evidence or an unrelated key trip the latch.
        let candidate = self.presentation(token, target, proof);
        if let Ok(Some(jti)) = &candidate {
            let as_of = if valid_clock { now } else { self.last_now };
            // Scan the entire bounded bucket regardless of the matching slot.
            let mut replay = false;
            for old in &self.spent {
                replay |= (old.until > as_of) & (old.jti == *jti);
            }
            if replay {
                self.terminal = Some(Denial::Replay);
                return Err(Denial::Replay);
            }
        }

        if !valid_clock {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(
            self.binding.tenant_id,
            self.ceiling.max_age_secs,
            self.ceiling.future_skew_secs,
        )?;
        let age = self.held_floor.max_age_secs.min(policy.max_age_secs);
        let skew = self
            .held_floor
            .future_skew_secs
            .min(policy.future_skew_secs);
        let latest = now.checked_add(skew).ok_or(Denial::InvalidClock)?;

        // Valid tightening survives a failed presentation, including a
        // bearer attempt. Commit the rollback fence before freeing any ID.
        self.held_floor.require_pop |= policy.require_pop;
        self.held_floor.max_age_secs = age;
        self.held_floor.future_skew_secs = skew;
        self.last_now = now;
        self.spent.retain(|old| old.until > now);

        match (candidate?, receipt) {
            (None, None) if !self.held_floor.require_pop => Ok(()),
            (Some(jti), Some((iat, until))) if iat <= latest && now < deadline(iat, age)? => {
                if self.spent.len() >= self.capacity {
                    return Err(Denial::Capacity);
                }
                self.spent.push(Spent { jti, until });
                Ok(())
            }
            _ => Err(Denial::InvalidProof),
        }
    }

    fn presentation(
        &self,
        token: &Token<'_>,
        target: Target<'_>,
        proof: Option<Proof<'_>>,
    ) -> Result<Option<Fingerprint>, Denial> {
        let hash = nonzero(token.sha256)?;
        match (&self.pin, token.cnf_jkt, proof) {
            (None, None, None) => Ok(None),
            (Some(pin), Some(jkt), Some(p)) => {
                if *pin != nonzero(jkt)?
                    || *pin != nonzero(p.jkt)?
                    || hash != nonzero(p.ath)?
                    || !(1..=MAX_JTI_BYTES).contains(&p.jti.len())
                    || !p.jti.bytes().all(|b| b.is_ascii_graphic())
                    || !valid_target(target)
                    || p.htm != target.method
                    || p.htu != target.uri
                {
                    return Err(Denial::InvalidProof);
                }
                nonzero(Sha256::digest(p.jti.as_bytes()).into()).map(Some)
            }
            _ => Err(Denial::InvalidProof),
        }
    }
}

fn deadline(iat: i64, age: i64) -> Result<i64, Denial> {
    iat.checked_add(age)
        .filter(|end| iat >= 0 && *end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidProof)
}

// Match the token protection profile. Admit only a canonical HTTPS route
// without a query or fragment. Never repair the signed htu before comparison.
fn valid_target(target: Target<'_>) -> bool {
    if !(1..=32).contains(&target.method.len())
        || !target.method.bytes().all(|b| b.is_ascii_uppercase())
        || target.uri.len() > 2048
    {
        return false;
    }
    let Some((authority, path)) = target
        .uri
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    if path.starts_with('/')
        || path.contains("//")
        || path.split('/').any(|p| matches!(p, "." | ".."))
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
    if let Some(literal) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        use std::fmt::Write;
        let Ok(ip) = literal.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        let mut text = String::new();
        return text.try_reserve_exact(39).is_ok()
            && write!(text, "{ip}").is_ok()
            && text == literal;
    }
    // The URL parser normalizes legacy numeric IPv4 forms. Require canonical
    // dotted decimal first whenever the last label might be numeric.
    if host.rsplit('.').next().is_some_and(|label| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return host.parse::<std::net::Ipv4Addr>().is_ok();
    }
    // authz uses url's special-host parser for DNS and IDNA validation.
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && setjoin_authz::ssrf::valid_url(target.uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: [u8; 32] = [7; 32];
    const HASH: [u8; 32] = [8; 32];
    const ACTIVE: Status = Status {
        compromised: false,
        revoked: false,
        replayed: false,
        eligible: true,
    };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        require_pop: false,
        max_age_secs: 10,
        future_skew_secs: 2,
    };
    const STRICT: Policy = Policy {
        require_pop: true,
        max_age_secs: 2,
        future_skew_secs: 0,
        ..POLICY
    };
    const TARGET: Target<'static> = Target {
        method: "POST",
        uri: "https://mail.example/api/send",
    };

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn actor(id: i64) -> Actor {
        Actor {
            domain: Some(1),
            id: user(id),
            generation: Generation(4),
            direct: true,
        }
    }

    fn binding(id: i64, session: u8) -> Binding {
        Binding::new(1, user(id), [session; 16], Generation(4)).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: ACTIVE,
            policy: Some(POLICY),
        }
    }

    fn token(binding: &Binding) -> Token<'_> {
        Token {
            binding,
            sha256: HASH,
            cnf_jkt: Some(KEY),
        }
    }

    fn proof(jti: &str, iat: i64) -> Proof<'_> {
        Proof {
            jkt: KEY,
            ath: HASH,
            htm: TARGET.method,
            htu: TARGET.uri,
            iat,
            jti,
        }
    }

    fn guard(key: Option<[u8; 32]>) -> CaTokenBindingPopGuard {
        let quota = TenantQuota::new(1, &[user(2)], 1, 2).unwrap();
        CaTokenBindingPopGuard::new(&quota, binding(2, 3), actor(2), key, POLICY, 0).unwrap()
    }

    fn check(g: &mut CaTokenBindingPopGuard, jti: &str, iat: i64, now: i64) -> Result<(), Denial> {
        let b = binding(2, 3);
        g.evaluate(
            actor(2),
            live(&b),
            &token(&b),
            TARGET,
            Some(proof(jti, iat)),
            now,
        )
    }

    #[test]
    fn invalid_issuance_does_not_take_a_slot() {
        for tenant in [-1, 0] {
            assert!(Binding::new(tenant, user(2), [3; 16], Generation(4)).is_err());
        }
        assert!(Binding::new(1, user(2), [0; 16], Generation(4)).is_err());
        assert!(Binding::new(1, user(2), [3; 16], Generation(0)).is_err());
        let quota = TenantQuota::new(1, &[user(2)], 1, 1).unwrap();
        let issue = |a, pin, policy, now| {
            CaTokenBindingPopGuard::new(&quota, binding(2, 3), a, pin, policy, now)
        };
        for a in [
            Actor {
                domain: None,
                ..actor(2)
            },
            Actor {
                domain: Some(2),
                ..actor(2)
            },
            Actor {
                generation: Generation(0),
                ..actor(2)
            },
            Actor {
                generation: Generation(3),
                ..actor(2)
            },
            Actor {
                direct: false,
                ..actor(2)
            },
            actor(3),
        ] {
            assert!(matches!(issue(a, Some(KEY), POLICY, 0), Err(Forbidden)));
        }
        assert!(matches!(
            issue(actor(2), None, STRICT, 0),
            Err(InvalidProof)
        ));
        assert!(matches!(
            issue(actor(2), Some([0; 32]), POLICY, 0),
            Err(InvalidProof)
        ));
        for now in [-1, i64::MAX] {
            assert!(matches!(
                issue(actor(2), Some(KEY), POLICY, now),
                Err(InvalidClock)
            ));
        }
        for policy in [
            Policy {
                max_age_secs: MAX_AGE_SECS + 1,
                ..POLICY
            },
            Policy {
                future_skew_secs: MAX_FUTURE_SKEW_SECS + 1,
                ..POLICY
            },
            Policy {
                tenant_id: 2,
                ..POLICY
            },
        ] {
            assert!(matches!(
                issue(actor(2), Some(KEY), policy, 0),
                Err(InvalidPolicy)
            ));
        }
        assert!(issue(actor(2), Some(KEY), STRICT, 0).is_ok());
    }

    #[test]
    fn matching_stops_preempt_auth_clock_and_policy_and_upgrade() {
        let mut g = guard(Some(KEY));
        let b = binding(2, 3);
        let revoked = Status {
            revoked: true,
            eligible: false,
            ..ACTIVE
        };
        let both = Status {
            compromised: true,
            ..revoked
        };
        for foreign in [
            binding(3, 3),
            binding(2, 4),
            Binding::new(2, user(2), [3; 16], Generation(4)).unwrap(),
            Binding::new(1, user(2), [3; 16], Generation(5)).unwrap(),
        ] {
            assert_eq!(g.observe(&foreign, both), Err(BindingMismatch));
            assert_eq!(
                g.evaluate(actor(2), live(&b), &token(&foreign), TARGET, None, 1),
                Err(BindingMismatch)
            );
        }
        assert_eq!(
            g.observe(
                &b,
                Status {
                    eligible: false,
                    ..ACTIVE
                }
            ),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, "ok", 1, 1), Ok(()));
        for (status, reason) in [
            (revoked, Revoked),
            (both, Compromised),
            (revoked, Compromised),
        ] {
            let live = Live {
                binding: &b,
                status,
                policy: None,
            };
            assert_eq!(
                g.evaluate(actor(3), live, &token(&b), TARGET, None, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(&binding(3, 3), ACTIVE), Err(BindingMismatch));
            assert_eq!(g.observe(&b, ACTIVE), Err(reason));
            assert_eq!(check(&mut g, "fresh", 2, 2), Err(reason));
        }
        assert_eq!(guard(Some(KEY)).observe(&b, both), Err(Compromised));
        assert_eq!(
            guard(Some(KEY)).observe(
                &b,
                Status {
                    replayed: true,
                    eligible: false,
                    ..ACTIVE
                }
            ),
            Err(Replay)
        );
    }

    #[test]
    fn only_explicitly_unbound_bearer_can_pass_before_tightening() {
        let b = binding(2, 3);
        let bearer = Token {
            cnf_jkt: None,
            ..token(&b)
        };
        let mut g = guard(None);
        assert_eq!(
            g.evaluate(actor(2), live(&b), &bearer, TARGET, None, 1),
            Ok(())
        );
        assert_eq!(
            g.evaluate(actor(2), live(&b), &bearer, TARGET, Some(proof("a", 1)), 1),
            Err(InvalidProof)
        );
        assert_eq!(
            g.evaluate(
                actor(2),
                live(&b),
                &token(&b),
                TARGET,
                Some(proof("a", 1)),
                1
            ),
            Err(InvalidProof)
        );
        for policy in [STRICT, POLICY] {
            let current = Live {
                policy: Some(policy),
                ..live(&b)
            };
            assert_eq!(
                g.evaluate(actor(2), current, &bearer, TARGET, None, 2),
                Err(InvalidProof)
            );
        }
        let mut bound = guard(Some(KEY));
        for t in [&bearer, &token(&b)] {
            assert_eq!(
                bound.evaluate(actor(2), live(&b), t, TARGET, None, 2),
                Err(InvalidProof)
            );
        }
    }

    #[test]
    fn invalid_clock_or_policy_cannot_raise_floor_or_recycle_a_proof() {
        let mut g = guard(Some(KEY));
        let b = binding(2, 3);
        assert_eq!(check(&mut g, "a", 10, 10), Ok(()));
        let mut attempt = |actor, policy, now| {
            g.evaluate(
                actor,
                Live { policy, ..live(&b) },
                &token(&b),
                TARGET,
                None,
                now,
            )
        };
        assert_eq!(attempt(actor(3), Some(STRICT), 50), Err(Forbidden));
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(attempt(actor(2), Some(STRICT), now), Err(InvalidClock));
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 2,
                ..STRICT
            }),
            Some(Policy {
                max_age_secs: 0,
                ..STRICT
            }),
            Some(Policy {
                max_age_secs: 11,
                ..STRICT
            }),
            Some(Policy {
                future_skew_secs: -1,
                ..STRICT
            }),
            Some(Policy {
                future_skew_secs: 3,
                ..STRICT
            }),
        ] {
            assert_eq!(attempt(actor(2), policy, 50), Err(InvalidPolicy));
        }
        assert_eq!(check(&mut g, "b", i64::MAX, 50), Err(InvalidProof));
        assert_eq!(g.last_now, 10);
        assert!(!g.held_floor.require_pop);
        assert_eq!(g.held_floor.max_age_secs, 10);
        assert_eq!(g.held_floor.future_skew_secs, 2);
        assert_eq!(check(&mut g, "a", 10, 10), Err(Replay));
    }

    #[test]
    fn proof_limits_only_tighten_even_after_a_failed_presentation() {
        let mut g = guard(Some(KEY));
        let b = binding(2, 3);
        let current = Live {
            policy: Some(STRICT),
            ..live(&b)
        };
        assert_eq!(
            g.evaluate(actor(2), current, &token(&b), TARGET, None, 10),
            Err(InvalidProof)
        );
        assert_eq!(check(&mut g, "x", 8, 10), Err(InvalidProof));
        assert_eq!(check(&mut g, "x", 11, 10), Err(InvalidProof));
        assert_eq!(check(&mut g, "x", 9, 10), Ok(()));
        assert_eq!(check(&mut g, "x", 12, 12), Err(Replay));
    }

    #[test]
    fn key_token_and_request_must_match_before_consumption_or_replay() {
        let mut g = guard(Some(KEY));
        let b = binding(2, 3);
        let p = proof("a", 0);
        let present = |g: &mut CaTokenBindingPopGuard, t: &Token<'_>, proof| {
            g.evaluate(actor(2), live(&b), t, TARGET, Some(proof), 0)
        };
        for cnf_jkt in [None, Some([0; 32]), Some([9; 32])] {
            let token = Token {
                cnf_jkt,
                ..token(&b)
            };
            assert_eq!(present(&mut g, &token, p), Err(InvalidProof));
        }
        let zero = Token {
            sha256: [0; 32],
            ..token(&b)
        };
        assert_eq!(
            present(&mut g, &zero, Proof { ath: [0; 32], ..p }),
            Err(InvalidProof)
        );
        for bad in [
            Proof { jkt: [0; 32], ..p },
            Proof { jkt: [9; 32], ..p },
            Proof { ath: [0; 32], ..p },
            Proof { ath: [9; 32], ..p },
            Proof { htm: "GET", ..p },
            Proof {
                htu: "https://mail.example/api/send?x",
                ..p
            },
        ] {
            assert_eq!(present(&mut g, &token(&b), bad), Err(InvalidProof));
        }
        assert_eq!(present(&mut g, &token(&b), p), Ok(()));
        let other = Token {
            cnf_jkt: Some([9; 32]),
            ..token(&b)
        };
        assert_eq!(
            present(&mut g, &other, Proof { jkt: [9; 32], ..p }),
            Err(InvalidProof)
        );
        assert_eq!(check(&mut g, "b", 1, 1), Ok(()));
    }

    #[test]
    fn strict_targets_and_bounded_visible_jtis_only() {
        for uri in [
            "https://192.0.2.01/",
            "https://192.513/",
            "https://0xc0000201/",
            "https://user@mail.example/",
            "https://mail.example:0/",
            "https://mail.example/a/../b",
            "https://mail.example/a#",
            "https://mail.example/a?b",
            "https://mail.example/\u{c}",
        ] {
            assert!(!valid_target(Target { uri, ..TARGET }));
        }
        assert!(valid_target(Target {
            uri: "https://192.0.2.1/",
            ..TARGET
        }));
        let mut g = guard(Some(KEY));
        for id in [
            "",
            "a b",
            "a\t",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{202e}",
            "\u{200b}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            &"x".repeat(MAX_JTI_BYTES + 1),
        ] {
            assert_eq!(check(&mut g, id, 0, 0), Err(InvalidProof));
        }
        assert_eq!(check(&mut g, &"x".repeat(MAX_JTI_BYTES), 0, 0), Ok(()));
    }

    #[test]
    fn no_live_eviction_and_exclusive_expiry_even_out_of_order() {
        let mut g = guard(Some(KEY));
        for iat in [-1, 90, 103, i64::MAX] {
            assert_eq!(check(&mut g, "x", iat, 100), Err(InvalidProof));
        }
        assert_eq!(check(&mut g, "x", 102, 100), Ok(()));
        assert_eq!(check(&mut g, "y", 91, 100), Ok(()));
        assert_eq!(check(&mut g, "z", 100, 100), Err(Capacity));
        assert_eq!(check(&mut g, "z", 101, 101), Ok(()));
        assert_eq!(check(&mut g, "y", 100, 100), Err(InvalidClock));
        assert_eq!(check(&mut g, "x", 112, 112), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn verified_replay_preempts_bad_clock_and_missing_policy() {
        let b = binding(2, 3);
        for now in [-1, 10, i64::MAX] {
            let mut g = guard(Some(KEY));
            assert_eq!(check(&mut g, "a", 10, 10), Ok(()));
            let current = Live {
                policy: None,
                ..live(&b)
            };
            assert_eq!(
                g.evaluate(
                    actor(2),
                    current,
                    &token(&b),
                    TARGET,
                    Some(proof("a", 10)),
                    now
                ),
                Err(Replay)
            );
            assert_eq!(g.last_now, 10);
            assert_eq!(check(&mut g, "fresh", 100, 100), Err(Replay));
        }
    }

    #[test]
    fn quotas_and_latches_are_isolated_across_keys_and_users() {
        for (sessions, ids) in [(0, 1), (1, 0), (1, usize::MAX), (usize::MAX, 1), (8, 256)] {
            assert!(TenantQuota::new(1, &[user(2)], sessions, ids).is_err());
        }
        assert!(TenantQuota::new(1, &[user(2), user(2)], 1, 1).is_err());
        assert!(TenantQuota::new(1, &vec![user(2); MAX_SESSIONS_PER_TENANT + 1], 1, 1).is_err());
        let quota = TenantQuota::new(1, &[user(2), user(3)], 2, 1).unwrap();
        let issue = |id, session, key| {
            CaTokenBindingPopGuard::new(
                &quota,
                binding(id, session),
                actor(id),
                Some(key),
                POLICY,
                0,
            )
        };
        let mut a = issue(2, 3, KEY).unwrap();
        let mut b = issue(2, 4, [9; 32]).unwrap();
        assert!(matches!(issue(2, 5, KEY), Err(Capacity)));
        assert!(matches!(issue(4, 5, KEY), Err(BindingMismatch)));
        assert_eq!(check(&mut a, "a", 1, 1), Ok(()));
        assert_eq!(check(&mut a, "b", 1, 1), Err(Capacity));
        assert_eq!(check(&mut a, "a", 1, 1), Err(Replay));
        let mut c = issue(3, 5, KEY).unwrap();
        for (g, id, session, key) in [(&mut b, 2, 4, [9; 32]), (&mut c, 3, 5, KEY)] {
            let binding = binding(id, session);
            let token = Token {
                cnf_jkt: Some(key),
                ..token(&binding)
            };
            let proof = Proof {
                jkt: key,
                ..proof("a", 1)
            };
            assert_eq!(
                g.evaluate(actor(id), live(&binding), &token, TARGET, Some(proof), 1),
                Ok(())
            );
        }
        drop(a);
        assert!(issue(2, 5, KEY).is_ok());
    }

    #[test]
    fn exact_security_class_write_and_unconfined_reach_are_required() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions =
            BTreeSet::from(["access.policy_write".to_owned(), "users.read".to_owned()]);
        let writer = Writer {
            roles: 1,
            admin_scope: Some(1),
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(writer.authorize(1, |_| false), Ok(()));
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["audit".into()])),
            Some(BTreeSet::from(["security".into(), "system".into()])),
        ] {
            assert_eq!(
                Writer {
                    classes: classes.as_ref(),
                    ..writer
                }
                .authorize(1, |_| true),
                Err(Forbidden)
            );
        }
        for key in [
            "users.impersonate",
            "users.create",
            "access.policy_write.any",
            "security",
        ] {
            let mut grants = permissions.clone();
            grants.insert(key.into());
            assert_eq!(
                Writer {
                    permissions: &grants,
                    ..writer
                }
                .authorize(1, |_| true),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["access.policy_read".to_owned()]);
        for bad in [
            Writer {
                permissions: &read,
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                admin_scope: Some(2),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                roles: 257,
                ..writer
            },
        ] {
            assert_eq!(bad.authorize(1, |_| true), Err(Forbidden));
        }
        for broad in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(broad.authorize(1, |_| false), Err(Forbidden));
            assert_eq!(
                broad.authorize(1, |keys| keys == ["access.policy_write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn exact_parity_with_canonical_security_permissions() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
