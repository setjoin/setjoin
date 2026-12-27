//! Process-local RFC 8620 §7.3 admission for direct primary-mailbox streams.
//! Share one budget per tenant alongside the existing WS/SSE connection limit.
//! Retain the budget across reconnects, even with no open streams. Restore
//! terminal evidence from authority on restart.
//!
//! Serialize delivery with revocation, recheck before each write and drop the
//! lease only when the body closes. The transport owns closeafter, deadlines
//! and replay authorization. A syntactically valid cursor grants no access.
#![forbid(unsafe_code)]

use setjoin_authz::{
    policy_gate::{AuthKind, GateAdmission, ProtocolSurface},
    principals::UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

pub const MAX_STREAMS_PER_TENANT: usize = 1_000;
pub const MAX_SESSIONS_PER_TENANT: usize = 4_096;
pub const MAX_PING_SECS: i64 = 86_400;
pub const MAX_LAST_EVENT_ID_BYTES: usize = 256;
const MAX_TYPES_BYTES: usize = 64;
const TYPES: [&str; 7] = [
    "Email",
    "Mailbox",
    "Thread",
    "Calendar",
    "CalendarEvent",
    "Contact",
    "Task",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    Revoked,
    Expired,
    AbuseClosed,
}

/// Internal categories only. Never return identifiers, cursors or counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Closed(Stop),
    InvalidPolicy,
    InvalidTime,
    InvalidPing,
    InvalidTypes,
    InvalidLastEventId,
    UserLimit,
    TenantLimit,
    Capacity,
}

/// Trusted session identity. The digest covers the verified access token's
/// JTI, never the Last-Event-ID or an identity supplied in the query.
#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    actor: ActorId,
    account: MailboxId,
    generation: Generation,
    jti: CtOutput<Sha256>,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        actor: ActorId,
        account: MailboxId,
        generation: Generation,
        jti_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let jti = CtOutput::<Sha256>::new(jti_sha256.into());
        if tenant_id <= 0 || generation == Generation(0) || jti == CtOutput::new([0; 32].into()) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            actor,
            account,
            generation,
            jti,
        })
    }
}

/// Borrow the current SSE admission and the user minted from it for one
/// decision. Only sealed principals can supply these fields.
pub struct Proof<'a> {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    account: Option<MailboxId>,
    direct: bool,
    issued_at: i64,
    expires_at: Option<i64>,
    jti: &'a str,
}

impl<'a> Proof<'a> {
    pub fn new(user: &UserPrincipal, admission: &'a GateAdmission) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            account: admission.primary_mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && admission.surface() == ProtocolSurface::Sse
                && admission.auth_kind() == AuthKind::JwtBearer
                && admission.actor() == user.user()
                && !admission.mailbox_blocked()
                && !admission.is_guest()
                && admission.impersonator().is_none()
                && admission.agent_grant_id().is_none(),
            issued_at: admission.issued_at(),
            expires_at: admission.expires_at(),
            jti: admission.token_id(),
        }
    }

    fn require_direct_user(&self, binding: &Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.actor
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.account != Some(binding.account)
            || !(1..=128).contains(&self.jti.len())
            || binding.jti != CtOutput::new(Sha256::digest(self.jti.as_bytes()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_per_user: usize,
    pub max_per_tenant: usize,
    pub min_ping_secs: i64,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_STREAMS_PER_TENANT).contains(&self.max_per_tenant)
            || !(1..=self.max_per_tenant).contains(&self.max_per_user)
            || !(1..=30).contains(&self.min_ping_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh, independent server evidence. Supply terminal facts even if
/// revalidation failed or the current tenant policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub stop: Option<Stop>,
    pub eligible: bool,
    pub policy: Option<Policy>,
}

/// Single decoded query values and the original untrimmed header. The
/// adapter must reject duplicate fields and decoding errors first.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub types: &'a str,
    pub ping: &'a str,
    pub last_event_id: Option<&'a str>,
}

struct Subscription {
    types: [bool; TYPES.len()],
    ping_secs: Option<i64>,
}

impl Request<'_> {
    fn validate(self, policy: Policy, now: i64) -> Result<Subscription, Denial> {
        // Local opaque cursor alphabet. No whitespace, controls, Unicode,
        // escaped delimiters, padding or concatenated header fields.
        if let Some(id) = self.last_event_id {
            if !(1..=MAX_LAST_EVENT_ID_BYTES).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(Denial::InvalidLastEventId);
            }
        }

        let ping_secs = if self.ping == "0" {
            None
        } else {
            if !(1..=5).contains(&self.ping.len())
                || self.ping.starts_with('0')
                || !self.ping.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Denial::InvalidPing);
            }
            let secs = self.ping.parse::<i64>().map_err(|_| Denial::InvalidPing)?;
            if !(policy.min_ping_secs..=MAX_PING_SECS).contains(&secs) {
                return Err(Denial::InvalidPing);
            }
            now.checked_add(secs).ok_or(Denial::InvalidTime)?;
            Some(secs)
        };

        let mut types = [self.types == "*"; TYPES.len()];
        if self.types.len() > MAX_TYPES_BYTES {
            return Err(Denial::InvalidTypes);
        }
        if self.types != "*" {
            for name in self.types.split(',') {
                let slot = TYPES
                    .iter()
                    .position(|&t| t == name)
                    .and_then(|i| types.get_mut(i))
                    .ok_or(Denial::InvalidTypes)?;
                if *slot {
                    return Err(Denial::InvalidTypes);
                }
                *slot = true;
            }
        }
        Ok(Subscription { types, ping_secs })
    }
}

#[derive(Default)]
struct Usage {
    total: usize,
    // Only active users have buckets. Rechecking each write is O(1).
    by_user: HashMap<ActorId, usize>,
}

impl Usage {
    fn project(
        &self,
        actor: ActorId,
        policy: Policy,
        opening: bool,
    ) -> Result<(usize, usize), Denial> {
        let extra = usize::from(opening);
        let tenant = self.total.checked_add(extra).ok_or(Denial::Capacity)?;
        let current = self.by_user.get(&actor).copied().unwrap_or_default();
        let user = current.checked_add(extra).ok_or(Denial::Capacity)?;
        if user == 0 || user > tenant {
            return Err(Denial::Capacity);
        }
        if tenant > policy.max_per_tenant {
            return Err(Denial::TenantLimit);
        }
        if user > policy.max_per_user {
            return Err(Denial::UserLimit);
        }
        Ok((tenant, user))
    }

    fn release(&mut self, actor: ActorId) {
        let Some(total) = self.total.checked_sub(1) else {
            return;
        };
        let Some(count) = self.by_user.get_mut(&actor) else {
            return;
        };
        let Some(remaining) = count.checked_sub(1) else {
            return;
        };
        if remaining == 0 {
            self.by_user.remove(&actor);
        } else {
            *count = remaining;
        }
        self.total = total;
    }
}

#[derive(Default)]
struct Registry {
    sessions: Vec<Arc<Session>>,
    last_bind: i64,
}

pub struct TenantBudget {
    tenant_id: i64,
    usage: Arc<Mutex<Usage>>,
    registry: Mutex<Registry>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            usage: Arc::default(),
            registry: Mutex::default(),
        })
    }

    /// Register with the sealed issuance times (Unix seconds). A reconnect
    /// shares the original latch. Never evict a live binding to make space.
    pub fn bind(
        &self,
        binding: Binding,
        proof: &Proof<'_>,
        now: i64,
    ) -> Result<EventSourceCapGuard, Denial> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denial::Forbidden);
        }
        proof.require_direct_user(&binding)?;
        let issued_at = proof.issued_at;
        let expires_at = proof.expires_at.ok_or(Denial::InvalidTime)?;
        const MAX_SESSION_TTL_SECS: i64 = 86_400;
        const MAX_SESSIONS_PER_USER: usize = 64;
        if issued_at < 0
            || now < issued_at
            || now >= expires_at
            || expires_at
                .checked_sub(issued_at)
                .is_none_or(|ttl| ttl > MAX_SESSION_TTL_SECS)
        {
            return Err(Denial::InvalidTime);
        }
        let mut registry = self.registry.lock().map_err(|_| Denial::Capacity)?;
        if now < registry.last_bind {
            return Err(Denial::InvalidTime);
        }
        if let Some(session) = registry.sessions.iter().find(|s| s.binding == binding) {
            session.verify_times(proof)?;
            return Ok(EventSourceCapGuard(Arc::clone(session)));
        }
        // Reclaim only expired records. The registry clock and the signed
        // expiry prevent a later rollback from registering them again.
        let user_sessions = registry
            .sessions
            .iter()
            .filter(|s| s.binding.user_id == binding.user_id && s.expires_at > now)
            .count();
        if user_sessions >= MAX_SESSIONS_PER_USER {
            registry
                .sessions
                .retain(|s| s.binding.user_id != binding.user_id || s.expires_at > now);
            let live_for_user = registry
                .sessions
                .iter()
                .filter(|s| s.binding.user_id == binding.user_id)
                .count();
            if live_for_user >= MAX_SESSIONS_PER_USER {
                return Err(Denial::UserLimit);
            }
        }
        if registry.sessions.len() == MAX_SESSIONS_PER_TENANT {
            registry.sessions.retain(|s| s.expires_at > now);
            if registry.sessions.len() == MAX_SESSIONS_PER_TENANT {
                return Err(Denial::Capacity);
            }
        }
        registry
            .sessions
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        let session = Arc::new(Session {
            usage: Arc::clone(&self.usage),
            binding,
            issued_at,
            expires_at,
            state: Mutex::new(State {
                stop: None,
                last_now: now,
            }),
        });
        registry.sessions.push(Arc::clone(&session));
        registry.last_bind = now;
        Ok(EventSourceCapGuard(session))
    }
}

struct State {
    stop: Option<Stop>,
    last_now: i64,
}

struct Session {
    usage: Arc<Mutex<Usage>>,
    binding: Binding,
    issued_at: i64,
    expires_at: i64,
    state: Mutex<State>,
}

impl Session {
    fn verify_times(&self, proof: &Proof<'_>) -> Result<(), Denial> {
        if proof.issued_at != self.issued_at || proof.expires_at != Some(self.expires_at) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct EventSourceCapGuard(Arc<Session>);

impl EventSourceCapGuard {
    /// Record a terminal observation without a principal, clock or policy.
    /// A matching stop takes effect even though this returns a denial.
    pub fn observe(&self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_locked(live).map(drop)
    }

    fn observe_locked(&self, live: Live<'_>) -> Result<MutexGuard<'_, State>, Denial> {
        if live.binding != &self.0.binding {
            return Err(Denial::Forbidden);
        }
        let mut state = self.0.state.lock().map_err(|_| Denial::Capacity)?;
        if let Some(reason) = state.stop {
            return Err(Denial::Closed(reason));
        }
        if let Some(reason) = live.stop {
            state.stop = Some(reason);
            return Err(Denial::Closed(reason));
        }
        Ok(state)
    }

    fn authorize(
        &self,
        live: Live<'_>,
        now: i64,
        proof: &Proof<'_>,
    ) -> Result<(MutexGuard<'_, State>, Policy), Denial> {
        let mut state = self.observe_locked(live)?;
        if now >= self.0.expires_at {
            state.stop = Some(Stop::Expired);
            return Err(Denial::Closed(Stop::Expired));
        }
        if now < 0 || now < state.last_now {
            return Err(Denial::InvalidTime);
        }
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        proof.require_direct_user(&self.0.binding)?;
        self.0.verify_times(proof)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.0.binding.tenant_id)?;
        Ok((state, policy))
    }

    /// Only success charges the budget. No clock, request or policy error
    /// releases a slot.
    pub fn acquire(
        &self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        proof: &Proof<'_>,
    ) -> Result<Lease, Denial> {
        let (mut state, policy) = self.authorize(live, now, proof)?;
        let subscription = request.validate(policy, now)?;
        let actor = self.0.binding.actor;
        let mut usage = self.0.usage.lock().map_err(|_| Denial::Capacity)?;
        let (tenant, user) = usage.project(actor, policy, true)?;
        if user == 1 {
            usage.by_user.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        usage.by_user.insert(actor, user);
        usage.total = tenant;
        state.last_now = now;
        Ok(Lease {
            guard: self.clone(),
            subscription,
        })
    }
}

/// One non-cloneable body permit. Even a fenced stream occupies its slot
/// until the transport has actually torn it down.
#[must_use = "retain until the SSE body closes"]
pub struct Lease {
    guard: EventSourceCapGuard,
    subscription: Subscription,
}

impl Lease {
    /// Check current authority before delivery. Return the next absolute
    /// ping time after this event, or None for the RFC's disabled interval.
    pub fn check(
        &self,
        live: Live<'_>,
        now: i64,
        proof: &Proof<'_>,
    ) -> Result<Option<i64>, Denial> {
        let (mut state, policy) = self.guard.authorize(live, now, proof)?;
        let next = match self.subscription.ping_secs {
            None => None,
            Some(secs) if secs < policy.min_ping_secs => return Err(Denial::InvalidPing),
            Some(secs) => Some(now.checked_add(secs).ok_or(Denial::InvalidTime)?),
        };
        self.guard
            .0
            .usage
            .lock()
            .map_err(|_| Denial::Capacity)?
            .project(self.guard.0.binding.actor, policy, false)?;
        state.last_now = now;
        Ok(next)
    }

    /// Wildcard subscriptions still exclude unknown and control types.
    pub fn allows_type(&self, name: &str) -> bool {
        TYPES
            .iter()
            .zip(self.subscription.types)
            .any(|(&ty, allowed)| allowed && ty == name)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut usage) = self.guard.0.usage.lock() {
            usage.release(self.guard.0.binding.actor);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_per_user: 2,
        max_per_tenant: 3,
        min_ping_secs: 15,
    };
    const REQUEST: Request<'static> = Request {
        types: "Email,Mailbox",
        ping: "15",
        last_event_id: Some("999999"),
    };

    fn budget() -> TenantBudget {
        TenantBudget::new(1).unwrap()
    }

    fn proof() -> Proof<'static> {
        Proof {
            domain_id: Some(1),
            actor: ActorId::new(2).unwrap(),
            account: Some(MailboxId::new(3).unwrap()),
            generation: Generation(4),
            direct: true,
            issued_at: 0,
            expires_at: Some(100),
            jti: "issued",
        }
    }

    fn binding(p: &Proof<'_>) -> Binding {
        Binding::new(
            p.domain_id.unwrap(),
            p.actor,
            p.account.unwrap(),
            p.generation,
            Sha256::digest(p.jti.as_bytes()).into(),
        )
        .unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            stop: None,
            eligible: true,
            policy: Some(POLICY),
        }
    }

    fn session(budget: &TenantBudget, p: &Proof<'_>) -> EventSourceCapGuard {
        budget.bind(binding(p), p, p.issued_at).unwrap()
    }

    #[test]
    fn invalid_issuance_and_mismatched_proofs_never_charge() {
        let p = proof();
        let account = p.account.unwrap();
        let b = binding(&p);
        let budget = budget();
        assert!(matches!(TenantBudget::new(0), Err(Forbidden)));
        for (tenant, generation, digest) in [
            (0, p.generation, [1; 32]),
            (1, Generation(0), [1; 32]),
            (1, p.generation, [0; 32]),
        ] {
            assert!(matches!(
                Binding::new(tenant, p.actor, account, generation, digest),
                Err(Forbidden)
            ));
        }
        for (issued, expires) in [(-1, 1), (0, 0), (2, 1)] {
            assert!(matches!(
                budget.bind(
                    b.clone(),
                    &Proof {
                        issued_at: issued,
                        expires_at: Some(expires),
                        ..proof()
                    },
                    issued
                ),
                Err(InvalidTime)
            ));
        }
        assert!(matches!(
            budget.bind(
                Binding {
                    tenant_id: 2,
                    ..b.clone()
                },
                &p,
                1
            ),
            Err(Forbidden)
        ));
        let guard = session(&budget, &p);
        for bad in [
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(2),
                ..proof()
            },
            Proof {
                direct: false,
                ..proof()
            },
            Proof {
                actor: ActorId::new(9).unwrap(),
                ..proof()
            },
            Proof {
                generation: Generation(0),
                ..proof()
            },
            Proof {
                generation: Generation(5),
                ..proof()
            },
            Proof {
                account: None,
                ..proof()
            },
            Proof {
                account: Some(MailboxId::new(4).unwrap()),
                ..proof()
            },
            Proof {
                issued_at: 1,
                ..proof()
            },
            Proof {
                expires_at: None,
                ..proof()
            },
            Proof {
                expires_at: Some(101),
                ..proof()
            },
            Proof {
                jti: "other",
                ..proof()
            },
        ] {
            assert_eq!(
                guard.acquire(live(&b), REQUEST, 99, &bad).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(budget.usage.lock().unwrap().total, 0);
        assert!(guard.acquire(live(&b), REQUEST, 0, &p).is_ok());
    }

    #[test]
    fn stop_wins_over_every_nonterminal_check_and_survives_drop() {
        for reason in [Stop::Revoked, Stop::Expired, Stop::AbuseClosed] {
            let guard = session(&budget(), &proof());
            let b = binding(&proof());
            let live = live(&b);
            let lease = guard.acquire(live, REQUEST, 1, &proof()).unwrap();
            let stopped = Live {
                stop: Some(reason),
                eligible: false,
                policy: None,
                ..live
            };
            let wrong = Proof {
                direct: false,
                ..proof()
            };
            assert_eq!(
                guard.acquire(stopped, REQUEST, -1, &wrong).err(),
                Some(Closed(reason))
            );
            assert_eq!(lease.check(live, -1, &wrong), Err(Closed(reason)));
            drop(lease);
            assert_eq!(
                guard.observe(Live {
                    stop: Some(Stop::AbuseClosed),
                    ..live
                }),
                Err(Closed(reason))
            );
            assert_eq!(
                guard.acquire(live, REQUEST, 2, &proof()).err(),
                Some(Closed(reason))
            );
        }
    }

    #[test]
    fn reconnect_and_registry_pressure_cannot_reset_a_latch() {
        let budget = budget();
        let b = binding(&proof());
        let stopped = Live {
            stop: Some(Stop::Revoked),
            ..live(&b)
        };
        let first = session(&budget, &proof());
        assert_eq!(first.observe(stopped), Err(Closed(Stop::Revoked)));
        drop(first);
        let again = session(&budget, &proof());
        assert_eq!(again.observe(live(&b)), Err(Closed(Stop::Revoked)));
        // Model a full roster without generating thousands of credentials.
        budget
            .registry
            .lock()
            .unwrap()
            .sessions
            .resize(MAX_SESSIONS_PER_TENANT, again.0.clone());
        let other = Proof {
            jti: "fresh",
            expires_at: Some(200),
            ..proof()
        };
        assert!(matches!(
            budget.bind(binding(&other), &other, 99),
            Err(Capacity)
        ));
        assert_eq!(
            session(&budget, &proof()).observe(live(&b)),
            Err(Closed(Stop::Revoked))
        );
        assert!(budget.bind(binding(&other), &other, 100).is_ok());
        assert!(matches!(budget.bind(b, &proof(), 99), Err(InvalidTime)));
    }

    #[test]
    fn only_exact_binding_can_set_or_read_a_latch() {
        let b = binding(&proof());
        let guard = session(&budget(), &proof());
        let stopped = Live {
            stop: Some(Stop::Revoked),
            ..live(&b)
        };
        let foreign = [
            Binding {
                tenant_id: 2,
                ..b.clone()
            },
            Binding {
                actor: ActorId::new(8).unwrap(),
                ..b.clone()
            },
            Binding {
                account: MailboxId::new(8).unwrap(),
                ..b.clone()
            },
            Binding {
                generation: Generation(5),
                ..b.clone()
            },
            binding(&Proof {
                jti: "other",
                ..proof()
            }),
        ];
        for other in &foreign {
            assert_eq!(
                guard.observe(Live {
                    binding: other,
                    ..stopped
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.observe(live(&b)), Ok(()));
        assert_eq!(guard.clone().observe(stopped), Err(Closed(Stop::Revoked)));
        for other in &foreign {
            assert_eq!(
                guard.acquire(live(other), REQUEST, -1, &proof()).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(guard.observe(live(&b)), Err(Closed(Stop::Revoked)));
    }

    #[test]
    fn exclusive_expiry_and_delivery_observations_are_permanent() {
        let b = binding(&proof());
        for stop in [None, Some(Stop::AbuseClosed)] {
            let guard = session(&budget(), &proof());
            let lease = guard.acquire(live(&b), REQUEST, 0, &proof()).unwrap();
            let reason = stop.unwrap_or(Stop::Expired);
            let now = if stop.is_some() { -1 } else { 100 };
            let stale = Live {
                eligible: false,
                policy: None,
                stop,
                ..live(&b)
            };
            assert_eq!(lease.check(stale, now, &proof()), Err(Closed(reason)));
            assert_eq!(lease.check(live(&b), 99, &proof()), Err(Closed(reason)));
            assert_eq!(
                guard.acquire(live(&b), REQUEST, -1, &proof()).err(),
                Some(Closed(reason))
            );
        }
    }

    #[test]
    fn both_caps_span_sessions_and_release_exactly_one_slot() {
        let budget = budget();
        let p = proof();
        let second = Proof {
            generation: Generation(5),
            jti: "second",
            ..proof()
        };
        let other = Proof {
            actor: ActorId::new(8).unwrap(),
            jti: "third",
            ..proof()
        };
        let a = session(&budget, &p);
        let b = session(&budget, &second);
        let c = session(&budget, &other);
        let open =
            |g: &EventSourceCapGuard, p: &Proof<'_>| g.acquire(live(&binding(p)), REQUEST, 1, p);
        let one = open(&a, &p).unwrap();
        let two = open(&b, &second).unwrap();
        assert_eq!(open(&a, &p).err(), Some(UserLimit));
        let three = open(&c, &other).unwrap();
        assert_eq!(open(&c, &other).err(), Some(TenantLimit));
        let tighter = Policy {
            max_per_user: 1,
            ..POLICY
        };
        let key = binding(&p);
        assert_eq!(
            one.check(
                Live {
                    policy: Some(tighter),
                    ..live(&key)
                },
                1,
                &p
            ),
            Err(UserLimit)
        );
        drop(two);
        let replacement = open(&c, &other).unwrap();
        assert_eq!(open(&a, &p).err(), Some(TenantLimit));
        drop((one, three, replacement));
        assert!(budget.usage.lock().unwrap().by_user.is_empty());
        assert_eq!(budget.usage.lock().unwrap().total, 0);
    }

    #[test]
    fn concurrent_opens_share_one_tenant_limit() {
        let budget = budget();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (1..=8)
                .map(|id| {
                    let p = Proof {
                        actor: ActorId::new(id).unwrap(),
                        ..proof()
                    };
                    let guard = session(&budget, &p);
                    let start = &barrier;
                    scope.spawn(move || {
                        start.wait();
                        guard.acquire(live(&binding(&p)), REQUEST, 0, &p)
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 3);
            assert_eq!(
                results
                    .iter()
                    .filter(|r| matches!(r, Err(TenantLimit)))
                    .count(),
                5
            );
        });
        assert!(budget.usage.lock().unwrap().by_user.is_empty());
        assert_eq!(budget.usage.lock().unwrap().total, 0);
    }

    #[test]
    fn policy_and_clock_errors_do_not_advance_time_or_spend_slots() {
        let budget = budget();
        let guard = session(&budget, &proof());
        let b = binding(&proof());
        for policy in [
            Policy {
                tenant_id: 7,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 4,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: MAX_STREAMS_PER_TENANT + 1,
                ..POLICY
            },
            Policy {
                min_ping_secs: 0,
                ..POLICY
            },
            Policy {
                min_ping_secs: 31,
                ..POLICY
            },
        ] {
            let bad = Live {
                policy: Some(policy),
                ..live(&b)
            };
            assert_eq!(
                guard.acquire(bad, REQUEST, 90, &proof()).err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.acquire(live(&b), REQUEST, -1, &proof()).err(),
            Some(InvalidTime)
        );
        let lease = guard.acquire(live(&b), REQUEST, 0, &proof()).unwrap();
        let stricter = Policy {
            min_ping_secs: 30,
            ..POLICY
        };
        assert_eq!(
            lease.check(
                Live {
                    policy: Some(stricter),
                    ..live(&b)
                },
                50,
                &proof()
            ),
            Err(InvalidPing)
        );
        assert_eq!(lease.check(live(&b), 1, &proof()), Ok(Some(16)));
        assert_eq!(
            guard.acquire(live(&b), REQUEST, 0, &proof()).err(),
            Some(InvalidTime)
        );
        assert_eq!(budget.usage.lock().unwrap().total, 1);
    }

    #[test]
    fn checked_ping_deadlines_and_stream_counts_never_wrap() {
        let budget = budget();
        let p = Proof {
            expires_at: Some(i64::MAX),
            ..proof()
        };
        let guard = session(&budget, &p);
        let b = binding(&p);
        assert_eq!(
            guard.acquire(live(&b), REQUEST, i64::MAX - 1, &p).err(),
            Some(InvalidTime)
        );
        let lease = guard.acquire(live(&b), REQUEST, 0, &p).unwrap();
        assert_eq!(lease.check(live(&b), i64::MAX - 1, &p), Err(InvalidTime));
        assert_eq!(lease.check(live(&b), 1, &p), Ok(Some(16)));
        budget.usage.lock().unwrap().total = usize::MAX;
        assert_eq!(
            guard.acquire(live(&b), REQUEST, 2, &p).err(),
            Some(Capacity)
        );
        assert_eq!(budget.usage.lock().unwrap().by_user.get(&p.actor), Some(&1));
    }

    #[test]
    fn ping_is_canonical_and_zero_disables_it() {
        let guard = session(&budget(), &proof());
        let b = binding(&proof());
        for ping in [
            "",
            "-1",
            "+15",
            " 15",
            "00",
            "015",
            "14",
            "86401",
            "99999999999999999999",
        ] {
            assert_eq!(
                guard
                    .acquire(live(&b), Request { ping, ..REQUEST }, 0, &proof())
                    .err(),
                Some(InvalidPing)
            );
        }
        for (ping, expected) in [
            ("0", None),
            ("15", Some(15)),
            ("300", Some(300)),
            ("86400", Some(86400)),
        ] {
            let lease = guard
                .acquire(live(&b), Request { ping, ..REQUEST }, 0, &proof())
                .unwrap();
            assert_eq!(lease.check(live(&b), 0, &proof()), Ok(expected));
        }
    }

    #[test]
    fn types_are_exact_unique_and_wildcard_stays_bounded() {
        let guard = session(&budget(), &proof());
        let b = binding(&proof());
        for types in [
            "",
            "email",
            "Email,",
            ",Email",
            "Email,,Task",
            "Email,Email",
            "Email, Task",
            "*,Email",
            "Unknown",
            "Email\n",
            &"A".repeat(MAX_TYPES_BYTES + 1),
        ] {
            assert_eq!(
                guard
                    .acquire(live(&b), Request { types, ..REQUEST }, 0, &proof())
                    .err(),
                Some(InvalidTypes)
            );
        }
        let restricted = guard.acquire(live(&b), REQUEST, 0, &proof()).unwrap();
        assert!(restricted.allows_type("Email"));
        assert!(restricted.allows_type("Mailbox"));
        assert!(!restricted.allows_type("Task"));
        for types in ["*", &TYPES.join(",")] {
            let lease = guard
                .acquire(live(&b), Request { types, ..REQUEST }, 0, &proof())
                .unwrap();
            assert!(TYPES.iter().all(|ty| lease.allows_type(ty)));
            assert!(!lease.allows_type("Unknown"));
        }
    }

    #[test]
    fn cursor_is_opaque_bounded_ascii_and_never_echoed() {
        let validate = |last_event_id: Option<&str>| {
            Request {
                last_event_id,
                ..REQUEST
            }
            .validate(POLICY, 0)
            .map(drop)
        };
        assert_eq!(validate(None), Ok(()));
        assert_eq!(validate(Some("aA_9-")), Ok(()));
        assert_eq!(validate(Some(&"x".repeat(MAX_LAST_EVENT_ID_BYTES))), Ok(()));
        for bad in [
            "",
            "a,b",
            "a b",
            "a:b",
            "%0a",
            "a@b",
            "a\t",
            "a\r\n",
            "a\0",
            "a\u{7f}",
            "a\u{85}",
            "a\u{34f}",
            "a\u{200b}",
            "a\u{202e}",
            "a\u{2067}",
            "a\u{feff}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e0fff}",
            &"x".repeat(MAX_LAST_EVENT_ID_BYTES + 1),
        ] {
            let err = validate(Some(bad)).unwrap_err();
            assert_eq!(err, InvalidLastEventId);
            assert_eq!(format!("{err:?}"), "InvalidLastEventId");
        }
    }
}
