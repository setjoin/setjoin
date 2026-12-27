//! Password hash sync admission under one exclusive connector-generation lease.
//! Authenticate the complete upload and independently verify the KDF, salt
//! provenance and both digests before constructing a request. Never pass raw
//! passwords, salts or verifiers. Only the owner supplies live evidence.
//! Send independent connector events to Guard::observe even when an upload
//! fails authentication or belongs to a different binding.
//!
//! Persist fences even on refusal. Atomically apply the exact admitted upload
//! and its per-user watermark after rechecking generation and target reach.
//! Require reconciliation and a fresh generation after loss of guard state.
#![forbid(unsafe_code)]

pub use crate::delta_token_replay_guard::MAX_HISTORY;
pub use crate::dirsync_delta_cursor_guard::{Binding, Protection};
pub use crate::pwd_hash_sync_guard::{MAX_ITERATIONS, MIN_ITERATIONS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_STALENESS_SECONDS: i64 = 86_400;
pub const MIN_SALT_BITS: u16 = 128;
pub const MAX_SALT_BYTES: u16 = 64;
pub const PBKDF2_SHA256: u8 = 1;
pub const PBKDF2_SHA512: u8 = 2;

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
}

/// Inclusive limits. The mask admits only the named PBKDF2-HMAC variants.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub allowed_algorithms: u8,
    pub max_staleness_seconds: i64,
    pub min_salt_entropy_bits: u16,
    pub min_iterations: u32,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.allowed_algorithms == 0
            || self.allowed_algorithms & !(PBKDF2_SHA256 | PBKDF2_SHA512) != 0
            || !(1..=MAX_STALENESS_SECONDS).contains(&self.max_staleness_seconds)
            || !(MIN_SALT_BITS..=MAX_SALT_BYTES * 8).contains(&self.min_salt_entropy_bits)
            || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.min_iterations)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_algorithms = self.allowed_algorithms & live.allowed_algorithms;
        if allowed_algorithms == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            allowed_algorithms,
            max_staleness_seconds: self.max_staleness_seconds.min(live.max_staleness_seconds),
            min_salt_entropy_bits: self.min_salt_entropy_bits.max(live.min_salt_entropy_bits),
            min_iterations: self.min_iterations.max(live.min_iterations),
        })
    }
}

#[derive(Clone, Copy)]
pub struct Watermark {
    pub password_version: u64,
    /// Authenticated source sync time in Unix seconds, stable across retries.
    pub synced_at: i64,
}

/// Obtain under the lease for this exact binding and target. FirstSync requires
/// confirmed absence. A failed lookup must abort before admission.
#[derive(Clone, Copy)]
pub enum Prior {
    FirstSync,
    Stored(Watermark),
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub disabled: bool,
    pub state: State,
    pub policy: Policy,
    pub target: ActorId,
    pub prior: Prior,
}

pub enum Algorithm {
    Plaintext,
    Weak,
    Unknown,
    Pbkdf2HmacSha256 { iterations: u32 },
    Pbkdf2HmacSha512 { iterations: u32 },
}

pub struct Request {
    pub binding: Binding,
    pub target: ActorId,
    pub watermark: Watermark,
    pub algorithm: Algorithm,
    pub salt_bytes: u16,
    /// Verified independent random bits from the salt generator. Length or
    /// a sample of the salt alone cannot establish this lower bound.
    pub salt_entropy_bits: u16,
    pub salt_sha256: [u8; 32],
    pub hash_sha256: [u8; 32],
}

/// Internal diagnostics only. Use one uniform refusal outside the trust boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidTimestamp,
    Stale,
    UnsupportedAlgorithm,
    InvalidWorkFactor,
    InvalidSalt,
    InvalidDigest,
    Replay,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

impl Request {
    fn validate(&self, floor: Policy, now: i64) -> Result<(), Denial> {
        let mark = self.watermark;
        if !(0..=now).contains(&mark.synced_at) {
            return Err(InvalidTimestamp);
        }
        if now.checked_sub(mark.synced_at).ok_or(InvalidTimestamp)? > floor.max_staleness_seconds {
            return Err(Stale);
        }
        if mark.password_version == 0 {
            return Err(Replay);
        }
        let (algorithm, iterations) = match self.algorithm {
            Algorithm::Pbkdf2HmacSha256 { iterations } => (PBKDF2_SHA256, iterations),
            Algorithm::Pbkdf2HmacSha512 { iterations } => (PBKDF2_SHA512, iterations),
            Algorithm::Plaintext | Algorithm::Weak | Algorithm::Unknown => {
                return Err(UnsupportedAlgorithm);
            }
        };
        if floor.allowed_algorithms & algorithm == 0 {
            return Err(UnsupportedAlgorithm);
        }
        if !(floor.min_iterations..=MAX_ITERATIONS).contains(&iterations) {
            return Err(InvalidWorkFactor);
        }
        if self.salt_bytes > MAX_SALT_BYTES
            || self.salt_entropy_bits < floor.min_salt_entropy_bits
            || self.salt_entropy_bits > self.salt_bytes.checked_mul(8).ok_or(InvalidSalt)?
        {
            return Err(InvalidSalt);
        }
        let zero = CtOutput::<Sha256>::new([0; 32].into());
        let salt = CtOutput::<Sha256>::new(self.salt_sha256.into());
        let hash = CtOutput::<Sha256>::new(self.hash_sha256.into());
        if (salt == zero) | (hash == zero) | (salt == hash) {
            return Err(InvalidDigest);
        }
        Ok(())
    }
}

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The parity test below guards against drift.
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

// Private projection of sealed principals from the same direct session.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_write: bool,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        let [write] = crate::IDENTITY_WRITE;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            // A second role could splice an OU-only write and unrestricted read.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_write
            || !self.classes.is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
        global_write: admin.global_any(&crate::IDENTITY_WRITE),
    }
    .require_direct_user(tenant)
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    history: HashMap<ActorId, Watermark>,
}

impl Guard {
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        initial.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: initial,
            last_now: 0,
            history: HashMap::new(),
        })
    }

    /// Clockless owner observation. The first terminal verdict sticks.
    /// Quarantine affects only authorized admission attempts.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.disabled, live.state) {
            (Some(Protection::LegalHold), _, _) => LegalHold,
            (Some(Protection::Immutable), _, _) => Immutable,
            (Some(Protection::Locked), _, _) => Locked,
            (None, _, State::Compromised) => Compromised,
            (None, true, _) => Disabled,
            (None, false, State::Revoked) => Revoked,
            (None, false, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh sealed principals and a trusted clock in Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: &Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: &Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || request.target != live.target {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(InvalidClock);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        // A valid owner tightening and clock fence survive a refused upload.
        self.held_floor = floor;
        self.last_now = now;
        request.validate(floor, now)?;
        self.record(live.target, live.prior, request.watermark)
    }

    fn record(&mut self, target: ActorId, prior: Prior, next: Watermark) -> Result<(), Denial> {
        let advances = |old: Watermark| {
            next.password_version > old.password_version && next.synced_at > old.synced_at
        };
        if let Prior::Stored(old) = prior {
            if old.password_version == 0 || old.synced_at < 0 || !advances(old) {
                return Err(Replay);
            }
        }
        if let Some(old) = self.history.get_mut(&target) {
            if !advances(*old) {
                return Err(Replay);
            }
            *old = next;
            return Ok(());
        }
        // Only reclaim under pressure. The durable per-user version still
        // fences a lower version with a new timestamp after cache eviction.
        if self.history.len() >= MAX_HISTORY {
            let cutoff = self
                .last_now
                .checked_sub(self.held_floor.max_staleness_seconds)
                .ok_or(InvalidClock)?;
            self.history.retain(|_, mark| mark.synced_at >= cutoff);
            if self.history.len() >= MAX_HISTORY {
                return Err(HistoryFull);
            }
        }
        self.history.try_reserve(1).map_err(|_| AllocationFailed)?;
        self.history.insert(target, next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 12,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        allowed_algorithms: PBKDF2_SHA256 | PBKDF2_SHA512,
        max_staleness_seconds: 60,
        min_salt_entropy_bits: MIN_SALT_BITS,
        min_iterations: MIN_ITERATIONS,
    };

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            disabled: false,
            protection: None,
            policy: POLICY,
            target: ActorId::new(41).unwrap(),
            prior: Prior::FirstSync,
        }
    }

    fn request(version: u64, synced_at: i64) -> Request {
        Request {
            binding: BINDING,
            target: live().target,
            watermark: Watermark {
                password_version: version,
                synced_at,
            },
            algorithm: Algorithm::Pbkdf2HmacSha256 {
                iterations: MIN_ITERATIONS,
            },
            salt_bytes: 16,
            salt_entropy_bits: 128,
            salt_sha256: [1; 32],
            hash_sha256: [2; 32],
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn foreign_bindings_cannot_set_or_discover_fences() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, POLICY), Err(InvalidBinding)));
        }
        let revoked = Live {
            state: State::Revoked,
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 13,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Live { binding, ..revoked };
            let wrong = Request {
                binding,
                ..request(1, 0)
            };
            let other = Request {
                target: ActorId::new(42).unwrap(),
                ..request(1, 0)
            };
            for expected in [Ok(()), Err(Revoked)] {
                assert_eq!(g.observe(foreign), Err(InvalidBinding));
                assert_eq!(
                    g.check_with(foreign, &request(1, 0), 0, allow),
                    Err(InvalidBinding)
                );
                assert_eq!(g.check_with(revoked, &wrong, 0, allow), Err(InvalidBinding));
                assert_eq!(g.check_with(revoked, &other, 0, allow), Err(InvalidBinding));
                assert_eq!(
                    g.check_with(
                        Live {
                            state: State::Quarantined,
                            ..live()
                        },
                        &wrong,
                        0,
                        allow
                    ),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(live()), expected);
                assert_eq!(g.observe(revoked), Err(Revoked));
            }
        }
    }

    #[test]
    fn clockless_terminal_priority_and_stickiness_precede_authorization() {
        for (protection, disabled, state, reason) in [
            (
                Some(Protection::LegalHold),
                true,
                State::Compromised,
                LegalHold,
            ),
            (Some(Protection::Immutable), true, State::Revoked, Immutable),
            (Some(Protection::Locked), true, State::Compromised, Locked),
            (None, true, State::Compromised, Compromised),
            (None, true, State::Revoked, Disabled),
            (None, false, State::Revoked, Revoked),
        ] {
            let mut g = guard();
            let bad = Live {
                protection,
                disabled,
                state,
                policy: Policy {
                    allowed_algorithms: 0,
                    ..POLICY
                },
                ..live()
            };
            let never = |_| panic!("unexpected authorization");
            assert_eq!(
                g.check_with(bad, &request(0, -1), i64::MAX, never),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(g.check_with(live(), &request(1, 0), 0, never), Err(reason));
        }
    }

    #[test]
    fn forbidden_precedes_quarantine_policy_clock_and_request_checks() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..live()
        };
        let invalid = Live {
            policy: Policy {
                allowed_algorithms: 0,
                ..POLICY
            },
            ..live()
        };
        let bad = request(0, -1);
        assert_eq!(g.observe(quarantined), Ok(()));
        for (snapshot, now) in [
            (quarantined, 1),
            (invalid, 1),
            (live(), i64::MAX),
            (live(), 1),
        ] {
            assert_eq!(
                g.check_with(snapshot, &bad, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.check_with(quarantined, &bad, 1, allow), Err(Quarantined));
        assert_eq!(g.check_with(live(), &request(1, 0), 0, allow), Ok(()));
    }

    #[test]
    fn disjoint_policy_cannot_wedge_floor_clock_or_evict_history() {
        let mut g = guard();
        let first = Policy {
            allowed_algorithms: PBKDF2_SHA256,
            ..POLICY
        };
        let disjoint = Policy {
            allowed_algorithms: PBKDF2_SHA512,
            max_staleness_seconds: 1,
            min_salt_entropy_bits: 256,
            min_iterations: MAX_ITERATIONS,
        };
        assert_eq!(disjoint.validate(), Ok(()));
        let initial = request(1, 10);
        assert_eq!(
            g.check_with(
                Live {
                    policy: first,
                    ..live()
                },
                &initial,
                10,
                allow
            ),
            Ok(())
        );
        assert_eq!(
            g.check_with(
                Live {
                    policy: disjoint,
                    ..live()
                },
                &request(2, 100),
                100,
                allow
            ),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == first);
        assert_eq!(g.last_now, 10);
        assert_eq!(g.history.len(), 1);
        assert_eq!(g.check_with(live(), &initial, 11, allow), Err(Replay));
        let disallowed = Request {
            algorithm: Algorithm::Pbkdf2HmacSha512 {
                iterations: MIN_ITERATIONS,
            },
            ..request(2, 11)
        };
        assert_eq!(
            g.check_with(live(), &disallowed, 15, allow),
            Err(UnsupportedAlgorithm)
        );
        assert_eq!(g.check_with(live(), &request(2, 11), 15, allow), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_tighten_or_advance() {
        let mut g = guard();
        assert_eq!(g.check_with(live(), &request(1, 1), 1, allow), Ok(()));
        let strict = Policy {
            allowed_algorithms: PBKDF2_SHA512,
            ..POLICY
        };
        for policy in [
            Policy {
                allowed_algorithms: 0,
                ..strict
            },
            Policy {
                allowed_algorithms: 0xff,
                ..strict
            },
            Policy {
                max_staleness_seconds: 0,
                ..strict
            },
            Policy {
                max_staleness_seconds: i64::MAX,
                ..strict
            },
            Policy {
                min_salt_entropy_bits: 127,
                ..strict
            },
            Policy {
                min_salt_entropy_bits: u16::MAX,
                ..strict
            },
            Policy {
                min_iterations: MIN_ITERATIONS - 1,
                ..strict
            },
            Policy {
                min_iterations: MAX_ITERATIONS + 1,
                ..strict
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                g.check_with(Live { policy, ..live() }, &request(2, 2), 50, allow),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(
                    Live {
                        policy: strict,
                        ..live()
                    },
                    &request(2, 2),
                    now,
                    allow
                ),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.check_with(live(), &request(2, 2), 2, allow), Ok(()));
    }

    #[test]
    fn rejects_plaintext_weak_work_factors_short_salts_and_missing_evidence() {
        let mut g = guard();
        for algorithm in [Algorithm::Plaintext, Algorithm::Weak, Algorithm::Unknown] {
            let bad = Request {
                algorithm,
                ..request(1, 10)
            };
            assert_eq!(
                g.check_with(live(), &bad, 10, allow),
                Err(UnsupportedAlgorithm)
            );
        }
        for iterations in [0, MIN_ITERATIONS - 1, MAX_ITERATIONS + 1, u32::MAX] {
            for algorithm in [
                Algorithm::Pbkdf2HmacSha256 { iterations },
                Algorithm::Pbkdf2HmacSha512 { iterations },
            ] {
                let bad = Request {
                    algorithm,
                    ..request(1, 10)
                };
                assert_eq!(
                    g.check_with(live(), &bad, 10, allow),
                    Err(InvalidWorkFactor)
                );
            }
        }
        for (salt_bytes, salt_entropy_bits) in [
            (0, 0),
            (15, 128),
            (16, 127),
            (16, 129),
            (65, 128),
            (u16::MAX, u16::MAX),
        ] {
            let bad = Request {
                salt_bytes,
                salt_entropy_bits,
                ..request(1, 10)
            };
            assert_eq!(g.check_with(live(), &bad, 10, allow), Err(InvalidSalt));
        }
        for (salt, hash) in [(1, 0), (0, 2), (0, 0), (1, 1)] {
            let bad = Request {
                salt_sha256: [salt; 32],
                hash_sha256: [hash; 32],
                ..request(1, 10)
            };
            assert_eq!(g.check_with(live(), &bad, 10, allow), Err(InvalidDigest));
        }
        assert!(g.history.is_empty());
        assert_eq!(g.check_with(live(), &request(1, 10), 10, allow), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_refusal_and_ttl_boundary_is_inclusive() {
        let mut g = guard();
        let strict = Policy {
            allowed_algorithms: PBKDF2_SHA512,
            max_staleness_seconds: 5,
            min_salt_entropy_bits: 256,
            min_iterations: MAX_ITERATIONS,
        };
        let strong = || Request {
            algorithm: Algorithm::Pbkdf2HmacSha512 {
                iterations: MAX_ITERATIONS,
            },
            salt_bytes: 32,
            salt_entropy_bits: 256,
            ..request(1, 5)
        };
        assert_eq!(
            g.check_with(
                Live {
                    policy: strict,
                    ..live()
                },
                &request(1, 4),
                10,
                allow
            ),
            Err(Stale)
        );
        assert_eq!(g.check_with(live(), &request(1, 4), 10, allow), Err(Stale));
        assert_eq!(
            g.check_with(live(), &request(1, 5), 10, allow),
            Err(UnsupportedAlgorithm)
        );
        let weak = Request {
            algorithm: Algorithm::Pbkdf2HmacSha512 {
                iterations: MIN_ITERATIONS,
            },
            ..strong()
        };
        assert_eq!(
            g.check_with(live(), &weak, 10, allow),
            Err(InvalidWorkFactor)
        );
        let short = Request {
            salt_entropy_bits: 255,
            ..strong()
        };
        assert_eq!(g.check_with(live(), &short, 10, allow), Err(InvalidSalt));
        for timestamp in [i64::MIN, -1, 11, i64::MAX] {
            let bad = Request {
                watermark: request(1, timestamp).watermark,
                ..strong()
            };
            assert_eq!(g.check_with(live(), &bad, 10, allow), Err(InvalidTimestamp));
        }
        assert_eq!(g.check_with(live(), &strong(), 10, allow), Ok(()));
    }

    #[test]
    fn both_coordinates_must_advance_independently_for_each_target() {
        let mut g = guard();
        let other = ActorId::new(42).unwrap();
        assert_eq!(
            g.check_with(live(), &request(0, 10), 10, allow),
            Err(Replay)
        );
        assert_eq!(g.check_with(live(), &request(5, 10), 10, allow), Ok(()));
        for (version, time) in [(5, 10), (5, 11), (4, 11), (6, 9), (6, 10)] {
            assert_eq!(
                g.check_with(live(), &request(version, time), 11, allow),
                Err(Replay)
            );
        }
        let independent = Request {
            target: other,
            ..request(1, 0)
        };
        let snapshot = Live {
            target: other,
            ..live()
        };
        assert_eq!(g.check_with(snapshot, &independent, 11, allow), Ok(()));
        assert_eq!(
            g.check_with(live(), &request(u64::MAX, 11), 11, allow),
            Ok(())
        );
        assert_eq!(
            g.check_with(live(), &request(1, 12), 12, allow),
            Err(Replay)
        );
        assert_eq!(g.check_with(snapshot, &independent, 12, allow), Err(Replay));
        assert_eq!(g.history.len(), 2);
    }

    #[test]
    fn newer_durable_watermark_fences_both_coordinates_without_spending_a_version() {
        let mut g = guard();
        assert_eq!(g.check_with(live(), &request(1, 0), 0, allow), Ok(()));
        let stored = Live {
            prior: Prior::Stored(request(4, 10).watermark),
            ..live()
        };
        for (version, time) in [(3, 11), (4, 11), (5, 9), (5, 10)] {
            assert_eq!(
                g.check_with(stored, &request(version, time), 11, allow),
                Err(Replay)
            );
        }
        let next = request(5, 11);
        for invalid in [request(0, 1).watermark, request(1, -1).watermark] {
            let malformed = Live {
                prior: Prior::Stored(invalid),
                ..live()
            };
            assert_eq!(g.check_with(malformed, &next, 11, allow), Err(Replay));
        }
        assert_eq!(g.check_with(stored, &next, 11, allow), Ok(()));
        assert_eq!(g.check_with(stored, &next, 11, allow), Err(Replay));
    }

    #[test]
    fn full_history_reclaims_only_expired_entries_and_durable_prior_still_fences_replay() {
        let mut g = guard();
        let first = request(9, 0);
        assert_eq!(g.check_with(live(), &first, 0, allow), Ok(()));
        for i in 1..MAX_HISTORY {
            let target = ActorId::new(100 + i64::try_from(i).unwrap()).unwrap();
            let entry = Request {
                target,
                ..request(1, 1)
            };
            assert_eq!(
                g.check_with(Live { target, ..live() }, &entry, 1, allow),
                Ok(())
            );
        }
        let target = ActorId::new(42).unwrap();
        let entry = Request {
            target,
            ..request(1, 60)
        };
        let snapshot = Live { target, ..live() };
        assert_eq!(g.check_with(snapshot, &entry, 60, allow), Err(HistoryFull));
        assert_eq!(g.history.len(), MAX_HISTORY);
        assert_eq!(g.check_with(snapshot, &entry, 61, allow), Ok(()));
        assert_eq!(g.history.len(), MAX_HISTORY);
        assert!(!g.history.contains_key(&first.target));
        let stored = Live {
            prior: Prior::Stored(first.watermark),
            ..live()
        };
        assert_eq!(
            g.check_with(stored, &request(8, 62), 62, allow),
            Err(Replay)
        );
        assert_eq!(g.check_with(stored, &request(10, 62), 62, allow), Ok(()));
        assert_eq!(g.history.len(), 2);
    }

    #[test]
    fn exact_security_catalog() {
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

    #[test]
    fn requires_one_direct_unconfined_tenant_role_and_exact_security_class() {
        let tenant = BINDING.tenant_id;
        let session = (ActorId::new(9).unwrap(), Generation(2));
        let set = |keys: &[&str]| {
            keys.iter()
                .map(|key| key.to_string())
                .collect::<BTreeSet<_>>()
        };
        let security = set(&["security"]);
        let grants = set(&["identity.write"]);
        let writer = || Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &grants,
            global_write: false,
        };
        assert_eq!(writer().require_direct_user(tenant), Ok(()));
        let full = set(SECURITY_PERMISSIONS);
        let all = Writer {
            permissions: &full,
            ..writer()
        };
        assert_eq!(all.require_direct_user(tenant), Ok(()));
        let zero = (session.0, Generation(0));
        for wrong in [
            Writer {
                user: zero,
                admin: zero,
                ..writer()
            },
            Writer {
                admin: (live().target, session.1),
                ..writer()
            },
            Writer {
                admin: (session.0, Generation(3)),
                ..writer()
            },
            Writer {
                guest: true,
                ..writer()
            },
            Writer {
                impersonated: true,
                ..writer()
            },
            Writer {
                agent: true,
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(8),
                ..writer()
            },
            Writer {
                admin_scope: None,
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                ..writer()
            },
            Writer {
                roles: 0,
                ..writer()
            },
            Writer {
                roles: 2,
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                global_write: true,
                ..writer()
            },
            Writer {
                classes: None,
                ..writer()
            },
            Writer {
                classes: Some(&set(&[])),
                ..writer()
            },
            Writer {
                classes: Some(&set(&["Security"])),
                ..writer()
            },
            Writer {
                classes: Some(&set(&["security", "audit"])),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.read"]),
                ..writer()
            },
        ] {
            assert_eq!(wrong.require_direct_user(tenant), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "identity.write.extra",
            "users.create",
            "audit.read",
        ] {
            let mixed = set(&["identity.write", key]);
            let wrong = Writer {
                permissions: &mixed,
                ..writer()
            };
            assert_eq!(wrong.require_direct_user(tenant), Err(Forbidden));
        }
    }
}
