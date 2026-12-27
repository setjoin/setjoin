//! Single-use delta-link cookies under one exclusive connector generation lease.
//! Pin the digest from an authenticated sync in protected owner storage. Resolve
//! the current query and pin independently of the presentation. A peer-supplied
//! digest grants no authority. The owner validates endpoints before use.
//!
//! Commit consumption and the sequence with sync effects. Preserve fences,
//! policy restrictions and elapsed time even on denial. After history loss,
//! require a full sync and a fresh generation before constructing a new guard.
#![forbid(unsafe_code)]

pub use crate::dirsync_delta_cursor_guard::{Binding, Protection};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub enum Scope {
    Users,
    Groups,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AllowedScopes {
    pub users: bool,
    pub groups: bool,
}

/// All caps are positive. TTL is exclusive and sync lag is inclusive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_cookie_bytes: usize,
    pub ttl_seconds: i64,
    pub max_sync_lag_seconds: i64,
    pub max_history: usize,
    pub allowed_scopes: AllowedScopes,
}

impl Policy {
    pub const MAX: Self = Self {
        max_cookie_bytes: crate::dirsync_delta_cursor_guard::MAX_CURSOR_BYTES,
        ttl_seconds: crate::dirsync_delta_cursor_guard::MAX_TTL_SECONDS,
        max_sync_lag_seconds: crate::dirsync_delta_cursor_guard::MAX_TTL_SECONDS,
        max_history: crate::delta_token_replay_guard::MAX_HISTORY,
        allowed_scopes: AllowedScopes {
            users: true,
            groups: true,
        },
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        let scopes = self.allowed_scopes;
        if !(1..=ceiling.max_cookie_bytes).contains(&self.max_cookie_bytes)
            || !(1..=ceiling.ttl_seconds).contains(&self.ttl_seconds)
            || !(1..=ceiling.max_sync_lag_seconds).contains(&self.max_sync_lag_seconds)
            || !(1..=ceiling.max_history).contains(&self.max_history)
            || !(scopes.users || scopes.groups)
            || (scopes.users && !ceiling.allowed_scopes.users)
            || (scopes.groups && !ceiling.allowed_scopes.groups)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let floor = Self {
            max_cookie_bytes: self.max_cookie_bytes.min(live.max_cookie_bytes),
            ttl_seconds: self.ttl_seconds.min(live.ttl_seconds),
            max_sync_lag_seconds: self.max_sync_lag_seconds.min(live.max_sync_lag_seconds),
            max_history: self.max_history.min(live.max_history),
            allowed_scopes: AllowedScopes {
                users: self.allowed_scopes.users && live.allowed_scopes.users,
                groups: self.allowed_scopes.groups && live.allowed_scopes.groups,
            },
        };
        floor.validate(self)?;
        Ok(floor)
    }
}

/// Fresh owner evidence. The query digest covers the canonical source, base
/// and filter. Neither the query nor any directory name is needed here.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Policy,
    pub scope: Scope,
    pub query_digest: [u8; 32],
    pub expected_digest: [u8; 32],
}

/// Pinned metadata uses Unix seconds. Sequence increases across all scopes
/// for the lifetime of this connector generation.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Already encoded, opaque visible ASCII. Never decode or follow it here.
    pub cookie: &'a [u8],
    pub sequence: u64,
    /// Source snapshot time, independent of when its cookie was issued.
    pub synced_at: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Ordered from weakest to strongest so later observations can only escalate.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Fence {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ScopeDenied,
    InvalidCookie,
    InvalidDigest,
    Expired,
    SyncLag,
    Rewind,
    Replay,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

type Hash = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Hash, Denial> {
    let digest = Hash::new(bytes.into());
    if digest == Hash::new([0; 32].into()) {
        return Err(InvalidDigest);
    }
    Ok(digest)
}

fn validate_binding(binding: Binding) -> Result<(), Denial> {
    if binding.tenant_id <= 0 || binding.connector_id <= 0 || binding.generation == Generation(0) {
        return Err(InvalidBinding);
    }
    Ok(())
}

impl Request<'_> {
    /// Owner-side issuance helper. Save this pin before releasing the cookie.
    pub fn bound_digest(&self, scope: Scope, query_digest: [u8; 32]) -> Result<Hash, Denial> {
        validate_binding(self.binding)?;
        self.digests(scope, query_digest, Policy::MAX.max_cookie_bytes)
            .map(|(_, bound)| bound)
    }

    fn digests(
        &self,
        scope: Scope,
        query_digest: [u8; 32],
        max_bytes: usize,
    ) -> Result<(Hash, Hash), Denial> {
        if !(1..=max_bytes).contains(&self.cookie.len())
            || !self.cookie.iter().all(u8::is_ascii_graphic)
            || self.sequence == 0
            || self.synced_at < 0
            || self.synced_at > self.issued_at
            || self.issued_at >= self.expires_at
            || self.expires_at > MAX_UNIX_SECONDS
        {
            return Err(InvalidCookie);
        }
        let query = nonzero(query_digest)?;
        let scope_id = match scope {
            Scope::Users => 1u8,
            Scope::Groups => 2u8,
        };
        // Use the raw fingerprint for replay even if the owner reissues the
        // same bytes with different metadata. The pin uses fixed-width fields.
        let raw = nonzero(Sha256::digest(self.cookie).into())?;
        let bound = Sha256::new()
            .chain_update(b"setjoin/dirsync/delta-cookie/v1\0")
            .chain_update(self.binding.tenant_id.to_be_bytes())
            .chain_update(self.binding.connector_id.to_be_bytes())
            .chain_update(self.binding.generation.0.to_be_bytes())
            .chain_update([scope_id])
            .chain_update(query.into_bytes())
            .chain_update(self.sequence.to_be_bytes())
            .chain_update(self.synced_at.to_be_bytes())
            .chain_update(self.issued_at.to_be_bytes())
            .chain_update(self.expires_at.to_be_bytes())
            .chain_update(raw.clone().into_bytes())
            .finalize();
        Ok((raw, nonzero(bound.into())?))
    }
}

struct Spent {
    digest: Hash,
    expires_at: i64,
}

pub struct DirSyncDeltaCookieFreshGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Fence>,
    last_now: i64,
    high_water: u64,
    spent: VecDeque<Spent>,
}

impl DirSyncDeltaCookieFreshGuard {
    /// Start only at the beginning of a new connector generation.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        validate_binding(binding)?;
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            high_water: 0,
            spent: VecDeque::new(),
        })
    }

    /// Clockless terminal observation. Success grants no access and reveals
    /// nothing about a temporary quarantine.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        let observed = match live.protection {
            Some(Protection::LegalHold) => Some(Fence::LegalHold),
            Some(Protection::Immutable) => Some(Fence::Immutable),
            Some(Protection::Locked) => Some(Fence::Locked),
            None if live.compromised => Some(Fence::Compromised),
            None if live.revoked => Some(Fence::Revoked),
            None if live.disabled => Some(Fence::Disabled),
            None => None,
        };
        self.terminal = self.terminal.max(observed);
        match self.terminal {
            Some(reason) => Err(Fenced(reason)),
            None => Ok(()),
        }
    }

    /// Consume one pinned cookie with a fresh sealed administrator session
    /// and a trusted, nondecreasing clock in Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        self.held_floor = floor;
        self.last_now = now;
        if live.quarantined {
            return Err(Quarantined);
        }
        let allowed = match live.scope {
            Scope::Users => floor.allowed_scopes.users,
            Scope::Groups => floor.allowed_scopes.groups,
        };
        if !allowed {
            return Err(ScopeDenied);
        }
        let (digest, bound) =
            request.digests(live.scope, live.query_digest, floor.max_cookie_bytes)?;
        if bound != nonzero(live.expected_digest)? {
            return Err(InvalidDigest);
        }
        if request.issued_at > now {
            return Err(InvalidClock);
        }
        let expires_at = request
            .issued_at
            .checked_add(floor.ttl_seconds)
            .ok_or(InvalidClock)?
            .min(request.expires_at);
        if now >= expires_at {
            return Err(Expired);
        }
        if now.checked_sub(request.synced_at).ok_or(InvalidClock)? > floor.max_sync_lag_seconds {
            return Err(SyncLag);
        }

        // Expiries need not be ordered. Never evict a live fingerprint, even
        // after a capacity reduction. Scan all entries regardless of match.
        self.spent.retain(|entry| entry.expires_at > now);
        let mut replay = false;
        for entry in &self.spent {
            replay |= entry.digest == digest;
        }
        if replay {
            return Err(Replay);
        }
        if request.sequence <= self.high_water {
            return Err(Rewind);
        }
        if self.spent.len() >= floor.max_history {
            return Err(HistoryFull);
        }
        self.spent.try_reserve(1).map_err(|_| AllocationFailed)?;
        self.spent.push_back(Spent { digest, expires_at });
        self.high_water = request.sequence;
        Ok(())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes shared reads and catches catalog drift.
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

// Private projection of sealed principals. Session generations are independent
// of the connector generation.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        let [write] = crate::IDENTITY_WRITE;
        // One assignment must provide both identity.write and unconfined reach.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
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
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: admin.global_any(SECURITY_PERMISSIONS),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use DirSyncDeltaCookieFreshGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 9,
        generation: Generation(3),
    };
    const QUERY: [u8; 32] = [8; 32];
    const USERS: AllowedScopes = AllowedScopes {
        users: true,
        groups: false,
    };
    const GROUPS: AllowedScopes = AllowedScopes {
        users: false,
        groups: true,
    };
    const POLICY: Policy = Policy {
        max_cookie_bytes: 16,
        ttl_seconds: 10,
        max_sync_lag_seconds: 15,
        max_history: 2,
        ..Policy::MAX
    };
    const FIRST: Request<'static> = Request {
        binding: BINDING,
        cookie: b"a-1",
        sequence: 4,
        synced_at: 8,
        issued_at: 10,
        expires_at: 30,
    };
    const SECOND: Request<'static> = Request {
        cookie: b"b-2",
        sequence: 5,
        ..FIRST
    };

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn live(request: Request<'_>) -> Live {
        Live {
            binding: request.binding,
            protection: None,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: POLICY,
            scope: Scope::Users,
            query_digest: QUERY,
            expected_digest: pin(request, Scope::Users),
        }
    }

    fn pin(request: Request<'_>, scope: Scope) -> [u8; 32] {
        request
            .bound_digest(scope, QUERY)
            .unwrap()
            .into_bytes()
            .into()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn invalid_bindings_cannot_start_or_issue() {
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
            let request = Request { binding, ..FIRST };
            assert!(matches!(
                request.bound_digest(Scope::Users, QUERY),
                Err(InvalidBinding)
            ));
        }
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_install_fences_or_transplant_a_pin() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..FIRST };
            let transplant = Live {
                expected_digest: pin(foreign, Scope::Users),
                ..live(FIRST)
            };
            assert_eq!(
                g.check_with(transplant, FIRST, 10, allow),
                Err(InvalidDigest)
            );
            let stop = Live {
                revoked: true,
                quarantined: true,
                ..live(FIRST)
            };
            let other = Live {
                binding,
                protection: Some(Protection::LegalHold),
                ..stop
            };
            for terminal in [None, Some(Fence::Revoked)] {
                assert_eq!(
                    g.check_with(stop, foreign, 10, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.check_with(other, FIRST, 10, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(other), Err(InvalidBinding));
                assert_eq!(g.terminal, terminal);
                assert_eq!(g.observe(stop), Err(Fenced(Fence::Revoked)));
            }
        }
    }

    #[test]
    fn terminal_state_escalates_without_authorization_policy_or_time() {
        let mut g = guard();
        let mut owner = Live {
            disabled: true,
            quarantined: true,
            ..live(FIRST)
        };
        owner.policy.max_history = 0;
        assert_eq!(
            g.check_with(owner, FIRST, i64::MAX, |_| unreachable!()),
            Err(Fenced(Fence::Disabled))
        );
        owner.revoked = true;
        assert_eq!(g.observe(owner), Err(Fenced(Fence::Revoked)));
        owner.compromised = true;
        assert_eq!(g.observe(owner), Err(Fenced(Fence::Compromised)));
        for (protection, fence) in [
            (Protection::Locked, Fence::Locked),
            (Protection::Immutable, Fence::Immutable),
            (Protection::LegalHold, Fence::LegalHold),
        ] {
            owner.protection = Some(protection);
            assert_eq!(g.observe(owner), Err(Fenced(fence)));
            assert_eq!(g.observe(live(FIRST)), Err(Fenced(fence)));
        }
        assert_eq!(g.last_now, 0);
        assert!(g.held_floor == POLICY);
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_cookie_checks() {
        let mut g = guard();
        let paused = Live {
            quarantined: true,
            ..live(FIRST)
        };
        assert_eq!(g.observe(paused), Ok(()));
        let mut invalid = live(FIRST);
        invalid.policy.ttl_seconds = 0;
        let empty = Request {
            cookie: b"",
            ..FIRST
        };
        for (owner, request, now) in [
            (paused, FIRST, 12),
            (invalid, FIRST, 12),
            (live(FIRST), FIRST, -1),
            (live(FIRST), empty, 12),
        ] {
            assert_eq!(
                g.check_with(owner, request, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
        assert!(g.spent.is_empty());
        assert_eq!(g.check_with(paused, FIRST, 10, allow), Err(Quarantined));
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_or_reclaim_state() {
        let mut g = guard();
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
        let tight = Policy {
            max_history: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                max_cookie_bytes: 0,
                ..tight
            },
            Policy {
                ttl_seconds: i64::MAX,
                ..tight
            },
            Policy {
                max_sync_lag_seconds: -1,
                ..tight
            },
            Policy {
                max_history: usize::MAX,
                ..tight
            },
            Policy {
                allowed_scopes: AllowedScopes {
                    users: false,
                    groups: false,
                },
                ..tight
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                g.check_with(
                    Live {
                        policy,
                        ..live(SECOND)
                    },
                    SECOND,
                    50,
                    allow
                ),
                Err(InvalidPolicy)
            );
        }
        let above_ceiling = Policy {
            ttl_seconds: 11,
            ..tight
        };
        assert_eq!(
            g.check_with(
                Live {
                    policy: above_ceiling,
                    ..live(SECOND)
                },
                SECOND,
                50,
                allow
            ),
            Err(InvalidPolicy)
        );
        for now in [i64::MIN, -1, 9, i64::MAX] {
            assert_eq!(
                g.check_with(
                    Live {
                        policy: tight,
                        ..live(SECOND)
                    },
                    SECOND,
                    now,
                    allow
                ),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 10);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(g.check_with(live(SECOND), SECOND, 11, allow), Ok(()));
    }

    #[test]
    fn disjoint_live_scopes_leave_caps_clock_sequence_and_replay_history_untouched() {
        for (allowed, disjoint, scope) in [
            (USERS, GROUPS, Scope::Users),
            (GROUPS, USERS, Scope::Groups),
        ] {
            let mut g = guard();
            let held = Policy {
                allowed_scopes: allowed,
                ..POLICY
            };
            let owner = Live {
                policy: held,
                scope,
                expected_digest: pin(FIRST, scope),
                ..live(FIRST)
            };
            assert_eq!(g.check_with(owner, FIRST, 10, allow), Ok(()));
            let policy = Policy {
                allowed_scopes: disjoint,
                max_history: 1,
                ..POLICY
            };
            assert_eq!(
                g.check_with(Live { policy, ..owner }, SECOND, 40, allow),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == held);
            assert_eq!(g.last_now, 10);
            assert_eq!(g.high_water, FIRST.sequence);
            assert_eq!(g.check_with(owner, FIRST, 11, allow), Err(Replay));
            let next = Live {
                policy: POLICY,
                expected_digest: pin(SECOND, scope),
                ..owner
            };
            assert_eq!(g.check_with(next, SECOND, 11, allow), Ok(()));
            assert!(g.held_floor == held);
        }
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_restriction_even_after_denial() {
        let mut g = guard();
        let tight = Policy {
            max_cookie_bytes: 3,
            ttl_seconds: 5,
            max_sync_lag_seconds: 6,
            max_history: 1,
            allowed_scopes: USERS,
        };
        let paused = Live {
            policy: tight,
            quarantined: true,
            ..live(FIRST)
        };
        assert_eq!(g.check_with(paused, FIRST, 10, allow), Err(Quarantined));
        let groups = Live {
            scope: Scope::Groups,
            expected_digest: pin(FIRST, Scope::Groups),
            ..live(FIRST)
        };
        assert_eq!(g.check_with(groups, FIRST, 10, allow), Err(ScopeDenied));
        let big = Request {
            cookie: b"cccc",
            ..FIRST
        };
        assert_eq!(g.check_with(live(big), big, 10, allow), Err(InvalidCookie));
        let stale = Request {
            synced_at: 3,
            ..FIRST
        };
        assert_eq!(g.check_with(live(stale), stale, 10, allow), Err(SyncLag));
        assert_eq!(g.check_with(live(FIRST), FIRST, 14, allow), Ok(()));
        assert_eq!(
            g.check_with(live(SECOND), SECOND, 14, allow),
            Err(HistoryFull)
        );
        assert_eq!(g.check_with(live(SECOND), SECOND, 15, allow), Err(Expired));
        assert!(g.held_floor == tight);
        assert_eq!(g.last_now, 15);
        assert_eq!(g.high_water, FIRST.sequence);
    }

    #[test]
    fn tightening_ttl_and_capacity_preserves_existing_replay_deadlines() {
        let mut g = guard();
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
        assert_eq!(g.check_with(live(SECOND), SECOND, 10, allow), Ok(()));
        let reissued = Request {
            sequence: 6,
            issued_at: 18,
            synced_at: 18,
            ..FIRST
        };
        let mut owner = live(reissued);
        owner.policy.ttl_seconds = 3;
        owner.policy.max_history = 1;
        assert_eq!(g.check_with(owner, reissued, 18, allow), Err(Replay));
        let fresh = Request {
            cookie: b"c-3",
            ..reissued
        };
        assert_eq!(
            g.check_with(live(fresh), fresh, 19, allow),
            Err(HistoryFull)
        );
        assert_eq!(g.spent.len(), 2);
        assert_eq!(g.check_with(live(fresh), fresh, 20, allow), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn cookie_metadata_query_and_scope_must_match_the_owner_pin() {
        let mut g = guard();
        let owner = live(FIRST);
        for request in [
            Request {
                cookie: b"A-1",
                ..FIRST
            },
            Request {
                sequence: 5,
                ..FIRST
            },
            Request {
                issued_at: 9,
                ..FIRST
            },
            Request {
                synced_at: 7,
                ..FIRST
            },
            Request {
                expires_at: 31,
                ..FIRST
            },
        ] {
            assert_eq!(g.check_with(owner, request, 10, allow), Err(InvalidDigest));
        }
        for bad in [
            Live {
                scope: Scope::Groups,
                ..owner
            },
            Live {
                query_digest: [0; 32],
                ..owner
            },
            Live {
                query_digest: [9; 32],
                ..owner
            },
            Live {
                expected_digest: [0; 32],
                ..owner
            },
        ] {
            assert_eq!(g.check_with(bad, FIRST, 10, allow), Err(InvalidDigest));
        }
        assert!(g.spent.is_empty());
        assert_eq!(g.high_water, 0);
        assert_eq!(g.check_with(owner, FIRST, 10, allow), Ok(()));
    }

    #[test]
    fn rejects_empty_oversized_and_invisible_cookie_bytes() {
        let mut g = guard();
        for cookie in [
            "",
            "a b",
            "\0",
            "\t",
            "\r",
            "\n",
            "\u{c}",
            "\u{7f}",
            "\u{a0}",
            "\u{2003}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            let bad = Request {
                cookie: cookie.as_bytes(),
                ..FIRST
            };
            assert_eq!(
                g.check_with(live(FIRST), bad, 10, allow),
                Err(InvalidCookie)
            );
        }
        let bytes = vec![b'x'; Policy::MAX.max_cookie_bytes + 1];
        let huge = Request {
            cookie: &bytes,
            ..FIRST
        };
        assert!(matches!(
            huge.bound_digest(Scope::Users, QUERY),
            Err(InvalidCookie)
        ));
        let exact = Request {
            cookie: &[b'~'; POLICY.max_cookie_bytes],
            ..FIRST
        };
        assert_eq!(g.check_with(live(exact), exact, 10, allow), Ok(()));
    }

    #[test]
    fn checks_time_order_explicit_expiry_and_independent_snapshot_lag() {
        for bad in [
            Request {
                sequence: 0,
                ..FIRST
            },
            Request {
                synced_at: -1,
                ..FIRST
            },
            Request {
                synced_at: 11,
                ..FIRST
            },
            Request {
                expires_at: 10,
                ..FIRST
            },
            Request {
                expires_at: i64::MAX,
                ..FIRST
            },
        ] {
            assert!(matches!(
                bad.bound_digest(Scope::Users, QUERY),
                Err(InvalidCookie)
            ));
        }
        let mut g = guard();
        assert_eq!(
            g.check_with(live(FIRST), FIRST, 9, allow),
            Err(InvalidClock)
        );
        let short = Request {
            expires_at: 11,
            ..FIRST
        };
        assert_eq!(g.check_with(live(short), short, 11, allow), Err(Expired));
        assert_eq!(
            g.check_with(live(short), short, 10, allow),
            Err(InvalidClock)
        );
        let old = Request {
            synced_at: 0,
            ..FIRST
        };
        assert_eq!(g.check_with(live(old), old, 16, allow), Err(SyncLag));
        let exact = Request {
            synced_at: 1,
            ..FIRST
        };
        assert_eq!(g.check_with(live(exact), exact, 16, allow), Ok(()));
    }

    #[test]
    fn replay_is_local_to_the_bytes_and_connector_even_after_relabelling() {
        let mut g = guard();
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Err(Replay));
        let reissued = Request {
            sequence: u64::MAX,
            issued_at: 11,
            ..FIRST
        };
        let groups = Live {
            scope: Scope::Groups,
            expected_digest: pin(reissued, Scope::Groups),
            ..live(reissued)
        };
        assert_eq!(g.check_with(groups, reissued, 11, allow), Err(Replay));
        assert_eq!(g.check_with(live(SECOND), SECOND, 11, allow), Ok(()));
        let binding = Binding {
            connector_id: 12,
            ..BINDING
        };
        let other = Request { binding, ..FIRST };
        let mut independent = Guard::new(binding, POLICY).unwrap();
        assert_eq!(
            independent.check_with(live(other), other, 10, allow),
            Ok(())
        );
    }

    #[test]
    fn ring_reclaims_out_of_order_expiry_without_evicting_live_entries() {
        let mut g = guard();
        let short = Request {
            expires_at: 12,
            ..SECOND
        };
        let third = Request {
            cookie: b"c-3",
            sequence: 6,
            ..FIRST
        };
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
        assert_eq!(g.check_with(live(short), short, 10, allow), Ok(()));
        assert_eq!(
            g.check_with(live(third), third, 11, allow),
            Err(HistoryFull)
        );
        assert_eq!(g.high_water, SECOND.sequence);
        assert_eq!(g.check_with(live(third), third, 12, allow), Ok(()));
        assert_eq!(g.spent.len(), 2);
        assert_eq!(g.check_with(live(FIRST), FIRST, 12, allow), Err(Replay));
        let later = Request {
            synced_at: 19,
            issued_at: 20,
            ..SECOND
        };
        assert_eq!(g.check_with(live(later), later, 20, allow), Err(Rewind));
        assert!(g.spent.is_empty());
        let next = Request {
            sequence: 7,
            ..later
        };
        assert_eq!(g.check_with(live(next), next, 20, allow), Ok(()));
    }

    #[test]
    fn sequence_never_wraps_or_resets_when_history_expires() {
        let mut g = guard();
        let last = Request {
            sequence: u64::MAX,
            issued_at: 0,
            synced_at: 0,
            ..FIRST
        };
        assert_eq!(g.check_with(live(last), last, 0, allow), Ok(()));
        for sequence in [u64::MAX, 1] {
            let next = Request { sequence, ..SECOND };
            assert_eq!(g.check_with(live(next), next, 10, allow), Err(Rewind));
        }
        assert_eq!(g.high_water, u64::MAX);
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    #[test]
    fn only_one_direct_unconfined_security_assignment_can_write() {
        let tenant = BINDING.tenant_id;
        let session = (ActorId::new(1).unwrap(), Generation(5));
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            direct: true,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&set(&["security"])),
            permissions: &set(&crate::IDENTITY_WRITE),
        };
        assert_ne!(session.1, BINDING.generation);
        let mut g = guard();
        assert_eq!(
            g.check_with(live(FIRST), FIRST, 10, |id| writer.require_direct_user(id)),
            Ok(())
        );
        let zero = (session.0, Generation(0));
        for denied in [
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                user: zero,
                admin: zero,
                ..writer
            },
            Writer {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..writer
            },
            Writer {
                admin: (session.0, BINDING.generation),
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                global: true,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&set(&["system"])),
                ..writer
            },
            Writer {
                classes: Some(&set(&["security", "audit"])),
                ..writer
            },
        ] {
            assert_eq!(denied.require_direct_user(tenant), Err(Forbidden));
        }
        let all = Writer {
            permissions: &set(SECURITY_PERMISSIONS),
            ..writer
        };
        assert_eq!(all.require_direct_user(tenant), Ok(()));
        for permissions in [
            set(&["users.read"]),
            set(&["identity.write", "users.impersonate"]),
            set(&["identity.write", "audit.read"]),
            set(&["identity.write", "users.create"]),
            set(&["identity.write", "unknown"]),
        ] {
            let denied = Writer {
                permissions: &permissions,
                ..writer
            };
            assert_eq!(denied.require_direct_user(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn security_permissions_match_the_entire_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
    }
}
