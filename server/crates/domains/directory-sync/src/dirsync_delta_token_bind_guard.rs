//! Single-use SCIM/Graph delta tokens under one exclusive connector lease.
//! Pin the bound digest from the authenticated provider response in protected
//! storage. At admission resolve the current scope, epoch and pinned digest
//! independently of the request. An unkeyed digest supplied by a peer is no proof.
//!
//! Persist fences, clock and policy restrictions even on refusal. Commit the
//! consumed token and watermark with the sync effects. After history loss,
//! require a full sync and a fresh generation before constructing another guard.
#![forbid(unsafe_code)]

pub use crate::dirsync_anchor_immutable_pin_guard::{Binding, Fence, Protection};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub enum Protocol {
    Scim,
    Graph,
}

#[derive(Clone, Copy)]
pub struct Context {
    pub protocol: Protocol,
    /// SHA-256 of the owner's canonical query scope.
    pub scope_hash: [u8; 32],
    /// Positive owner epoch. Advancing it never resets the watermark.
    pub epoch: u64,
}

/// All limits are positive. At least one protocol must remain enabled
/// across the intersection of all accepted policies in a generation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// A token expires when its age in seconds reaches this limit.
    pub max_token_age_secs: i64,
    pub max_batch: usize,
    pub max_seen: usize,
    pub allow_scim: bool,
    pub allow_graph: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_token_age_secs: crate::dirsync_delta_cursor_guard::MAX_TTL_SECONDS,
        max_batch: crate::ad_diff_planner::MAX_ROWS,
        max_seen: crate::delta_token_replay_guard::MAX_HISTORY,
        allow_scim: true,
        allow_graph: true,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_token_age_secs).contains(&self.max_token_age_secs)
            || !(1..=ceiling.max_batch).contains(&self.max_batch)
            || !(1..=ceiling.max_seen).contains(&self.max_seen)
            || (self.allow_scim && !ceiling.allow_scim)
            || (self.allow_graph && !ceiling.allow_graph)
            || !(self.allow_scim || self.allow_graph)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let floor = Self {
            max_token_age_secs: self.max_token_age_secs.min(live.max_token_age_secs),
            max_batch: self.max_batch.min(live.max_batch),
            max_seen: self.max_seen.min(live.max_seen),
            allow_scim: self.allow_scim && live.allow_scim,
            allow_graph: self.allow_graph && live.allow_graph,
        };
        floor.validate(self)?;
        Ok(floor)
    }
}

/// Fresh owner evidence. No field comes from the presented token.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Policy,
    pub context: Context,
    pub expected_digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Opaque visible ASCII. Never decode, normalize or follow a link.
    pub token: &'a [u8],
    /// Nonnegative Unix seconds recorded when the owner pinned the token.
    pub issued_at: i64,
    /// Strictly increasing positive sequence across this connector generation.
    pub watermark: u64,
    /// Actual number of changes in the proposed nonempty write.
    pub batch: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ProtocolDenied,
    InvalidBatch,
    InvalidToken,
    InvalidDigest,
    InvalidEpoch,
    Expired,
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
    /// Owner-side issuance helper. Save the result independently of the
    /// presented bytes. Batch size is checked separately at consumption.
    pub fn bound_digest(&self, context: Context) -> Result<Hash, Denial> {
        validate_binding(self.binding)?;
        self.digests(context).map(|(_, bound)| bound)
    }

    fn digests(&self, context: Context) -> Result<(Hash, Hash), Denial> {
        if context.epoch == 0 {
            return Err(InvalidEpoch);
        }
        let scope = nonzero(context.scope_hash)?;
        if !(1..=crate::dirsync_delta_cursor_guard::MAX_CURSOR_BYTES).contains(&self.token.len())
            || !self.token.iter().all(u8::is_ascii_graphic)
            || !(0..=MAX_UNIX_SECONDS).contains(&self.issued_at)
            || self.watermark == 0
        {
            return Err(InvalidToken);
        }
        let protocol = match context.protocol {
            Protocol::Scim => 1u8,
            Protocol::Graph => 2u8,
        };
        // Fixed-width framing. Keep a separate fingerprint so relabelling
        // the same token with a fresh epoch or sequence cannot evade replay.
        let raw = nonzero(Sha256::digest(self.token).into())?;
        let bound = Sha256::new()
            .chain_update(b"setjoin/dirsync/delta-token/v1\0")
            .chain_update(self.binding.tenant_id.to_be_bytes())
            .chain_update(self.binding.connector_id.to_be_bytes())
            .chain_update(self.binding.generation.0.to_be_bytes())
            .chain_update([protocol])
            .chain_update(scope.into_bytes())
            .chain_update(context.epoch.to_be_bytes())
            .chain_update(self.watermark.to_be_bytes())
            .chain_update(self.issued_at.to_be_bytes())
            .chain_update(raw.clone().into_bytes())
            .finalize();
        Ok((raw, nonzero(bound.into())?))
    }
}

struct Seen {
    digest: Hash,
    expires_at: i64,
}

pub struct DirSyncDeltaTokenBindGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Fence>,
    last_now: i64,
    epoch: u64,
    watermark: u64,
    seen: Vec<Seen>,
}

impl DirSyncDeltaTokenBindGuard {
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
            epoch: 0,
            watermark: 0,
            seen: Vec::new(),
        })
    }

    /// Clockless terminal observation. A stronger fence supersedes a weaker
    /// one. Success grants no access and says nothing about quarantine.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        let observed = match live.protection {
            Some(Protection::LegalHold) => Some(Fence::LegalHold),
            Some(Protection::Immutable) => Some(Fence::Immutable),
            Some(Protection::Locked) => Some(Fence::Locked),
            None if live.compromised => Some(Fence::Compromised),
            None if live.disabled => Some(Fence::Disabled),
            None if live.revoked => Some(Fence::Revoked),
            None => None,
        };
        self.terminal = self.terminal.max(observed);
        match self.terminal {
            Some(reason) => Err(Fenced(reason)),
            None => Ok(()),
        }
    }

    /// Spend the token once. Supply trusted Unix seconds and fresh sealed
    /// principals from the same direct session.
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
        // A valid restriction and elapsed time survive a denied batch.
        self.held_floor = floor;
        self.last_now = now;
        if live.quarantined {
            return Err(Quarantined);
        }
        let allowed = match live.context.protocol {
            Protocol::Scim => floor.allow_scim,
            Protocol::Graph => floor.allow_graph,
        };
        if !allowed {
            return Err(ProtocolDenied);
        }
        if !(1..=floor.max_batch).contains(&request.batch) {
            return Err(InvalidBatch);
        }
        let (digest, bound) = request.digests(live.context)?;
        if bound != nonzero(live.expected_digest)? {
            return Err(InvalidDigest);
        }
        if request.issued_at > now {
            return Err(InvalidClock);
        }
        let expires_at = request
            .issued_at
            .checked_add(floor.max_token_age_secs)
            .ok_or(InvalidClock)?;
        if now >= expires_at {
            return Err(Expired);
        }
        if live.context.epoch < self.epoch || request.watermark <= self.watermark {
            return Err(Rewind);
        }

        // Never evict an unexpired entry or shorten its original protection.
        self.seen.retain(|entry| entry.expires_at > now);
        let mut replay = false;
        for entry in &self.seen {
            replay |= entry.digest == digest;
        }
        if replay {
            return Err(Replay);
        }
        if self.seen.len() >= floor.max_seen {
            return Err(HistoryFull);
        }
        self.seen.try_reserve(1).map_err(|_| AllocationFailed)?;
        self.seen.push(Seen { digest, expires_at });
        self.epoch = live.context.epoch;
        self.watermark = request.watermark;
        Ok(())
    }
}

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The parity test checks the complete projection.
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

// Constructed only from sealed principals. Session and source generations
// are independent.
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
        let [permission] = crate::IDENTITY_WRITE;
        // A second assignment could supply unconfined reach for an OU-only write.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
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
    use DirSyncDeltaTokenBindGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 8,
        generation: Generation(3),
    };
    const CONTEXT: Context = Context {
        protocol: Protocol::Scim,
        scope_hash: [4; 32],
        epoch: 2,
    };
    const POLICY: Policy = Policy {
        max_token_age_secs: 10,
        max_batch: 5,
        max_seen: 3,
        allow_scim: true,
        allow_graph: true,
    };
    const FIRST: Request<'static> = Request {
        binding: BINDING,
        token: b"a-1",
        issued_at: 10,
        watermark: 4,
        batch: 5,
    };
    const SECOND: Request<'static> = Request {
        token: b"b-2",
        watermark: 5,
        ..FIRST
    };

    fn live(request: Request<'_>) -> Live {
        pinned(request, CONTEXT)
    }

    fn pinned(request: Request<'_>, context: Context) -> Live {
        Live {
            binding: request.binding,
            protection: None,
            compromised: false,
            disabled: false,
            revoked: false,
            quarantined: false,
            policy: POLICY,
            context,
            expected_digest: request.bound_digest(context).unwrap().into_bytes().into(),
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn foreign_requests_and_observations_neither_read_nor_install_fences() {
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
        let stop = Live {
            disabled: true,
            quarantined: true,
            ..live(FIRST)
        };
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                connector_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            for fenced in [false, true] {
                assert_eq!(
                    g.check_with(stop, Request { binding, ..FIRST }, 10, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(Live { binding, ..stop }), Err(InvalidBinding));
                assert_eq!(
                    g.check_with(Live { binding, ..stop }, FIRST, 10, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(g.terminal.is_some(), fenced);
                assert_eq!(g.observe(stop), Err(Fenced(Fence::Disabled)));
            }
        }
    }

    #[test]
    fn matching_evidence_upgrades_without_a_clock_or_authorization() {
        let mut g = guard();
        let mut owner = Live {
            revoked: true,
            quarantined: true,
            ..live(FIRST)
        };
        owner.policy.max_batch = 0;
        assert_eq!(
            g.check_with(owner, FIRST, -1, |_| unreachable!()),
            Err(Fenced(Fence::Revoked))
        );
        owner.disabled = true;
        assert_eq!(g.observe(owner), Err(Fenced(Fence::Disabled)));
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
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_payload() {
        let mut g = guard();
        let paused = Live {
            quarantined: true,
            ..live(FIRST)
        };
        assert_eq!(g.observe(paused), Ok(()));
        let mut invalid = live(FIRST);
        invalid.policy.max_seen = 0;
        let bad = Request {
            token: b"",
            batch: usize::MAX,
            ..FIRST
        };
        for (owner, now, request) in [
            (paused, 10, FIRST),
            (invalid, 10, FIRST),
            (live(FIRST), i64::MAX, FIRST),
            (live(FIRST), 10, bad),
        ] {
            assert_eq!(
                g.check_with(owner, request, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.check_with(paused, FIRST, 10, allow), Err(Quarantined));
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
    }

    #[test]
    fn owner_pin_covers_context_identity_and_checkpoint_metadata() {
        let mut g = guard();
        let owner = live(FIRST);
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                connector_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let foreign = live(Request { binding, ..FIRST });
            assert_eq!(
                g.check_with(
                    Live {
                        expected_digest: foreign.expected_digest,
                        ..owner
                    },
                    FIRST,
                    10,
                    allow
                ),
                Err(InvalidDigest)
            );
        }
        for context in [
            Context {
                protocol: Protocol::Graph,
                ..CONTEXT
            },
            Context {
                scope_hash: [0; 32],
                ..CONTEXT
            },
            Context {
                scope_hash: [5; 32],
                ..CONTEXT
            },
            Context {
                epoch: 3,
                ..CONTEXT
            },
        ] {
            assert_eq!(
                g.check_with(Live { context, ..owner }, FIRST, 10, allow),
                Err(InvalidDigest)
            );
        }
        for request in [
            Request {
                token: b"a-2",
                ..FIRST
            },
            Request {
                issued_at: 9,
                ..FIRST
            },
            Request {
                watermark: 6,
                ..FIRST
            },
        ] {
            assert_eq!(g.check_with(owner, request, 10, allow), Err(InvalidDigest));
        }
        let zero = Live {
            expected_digest: [0; 32],
            ..owner
        };
        assert_eq!(g.check_with(zero, FIRST, 10, allow), Err(InvalidDigest));
        let context = Context {
            epoch: 0,
            ..CONTEXT
        };
        assert_eq!(
            g.check_with(Live { context, ..owner }, FIRST, 10, allow),
            Err(InvalidEpoch)
        );
        assert_eq!(g.check_with(owner, FIRST, 10, allow), Ok(()));
    }

    #[test]
    fn invalid_token_bytes_and_counts_cannot_spend_the_checkpoint() {
        let mut g = guard();
        let owner = live(FIRST);
        for token in [
            "",
            " ",
            "\0",
            "\u{c}",
            "\u{a0}",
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
                token: token.as_bytes(),
                ..FIRST
            };
            assert_eq!(g.check_with(owner, bad, 10, allow), Err(InvalidToken));
        }
        let size = crate::dirsync_delta_cursor_guard::MAX_CURSOR_BYTES;
        let bytes = vec![b'x'; size + 1];
        let oversized = Request {
            token: &bytes,
            ..FIRST
        };
        for bad in [
            oversized,
            Request {
                issued_at: -1,
                ..FIRST
            },
            Request {
                watermark: 0,
                ..FIRST
            },
        ] {
            assert_eq!(g.check_with(owner, bad, 10, allow), Err(InvalidToken));
        }
        for batch in [0, 6, usize::MAX] {
            assert_eq!(
                g.check_with(owner, Request { batch, ..FIRST }, 10, allow),
                Err(InvalidBatch)
            );
        }
        let exact = Request {
            token: &bytes[..size],
            ..FIRST
        };
        assert_eq!(g.check_with(live(exact), exact, 10, allow), Ok(()));
    }

    #[test]
    fn sequence_survives_epoch_changes_and_replay_is_local_to_the_token() {
        let mut g = guard();
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
        for watermark in [1, FIRST.watermark] {
            let older = Request {
                watermark,
                ..SECOND
            };
            assert_eq!(g.check_with(live(older), older, 10, allow), Err(Rewind));
        }
        let newer = Context {
            epoch: 3,
            ..CONTEXT
        };
        let reused = Request {
            token: FIRST.token,
            ..SECOND
        };
        assert_eq!(
            g.check_with(pinned(reused, newer), reused, 10, allow),
            Err(Replay)
        );
        assert_eq!(
            g.check_with(pinned(SECOND, newer), SECOND, 10, allow),
            Ok(())
        );
        let third = Request {
            watermark: 6,
            token: b"c",
            ..FIRST
        };
        assert_eq!(g.check_with(live(third), third, 10, allow), Err(Rewind));
        assert_eq!(guard().check_with(live(FIRST), FIRST, 10, allow), Ok(()));
    }

    #[test]
    fn capacity_never_evicts_live_tokens_and_reclaims_only_expired_slots() {
        let mut g = guard();
        let mut owner = live(FIRST);
        owner.policy.max_seen = 2;
        assert_eq!(g.check_with(owner, FIRST, 10, allow), Ok(()));
        let second = Request {
            issued_at: 12,
            ..SECOND
        };
        assert_eq!(g.check_with(live(second), second, 12, allow), Ok(()));
        let third = Request {
            token: b"c",
            watermark: 6,
            issued_at: 19,
            ..FIRST
        };
        assert_eq!(
            g.check_with(live(third), third, 19, allow),
            Err(HistoryFull)
        );
        let repeated = Request {
            token: FIRST.token,
            ..third
        };
        assert_eq!(
            g.check_with(live(repeated), repeated, 19, allow),
            Err(Replay)
        );
        assert_eq!(g.check_with(live(third), third, 20, allow), Ok(()));
        assert_eq!(g.seen.len(), 2);
        let replay = Request {
            token: second.token,
            watermark: 7,
            ..third
        };
        assert_eq!(g.check_with(live(replay), replay, 21, allow), Err(Replay));
    }

    #[test]
    fn stale_policy_cannot_relax_limits_even_after_a_denied_batch() {
        let mut g = guard();
        let strict = Policy {
            max_batch: 2,
            max_token_age_secs: 3,
            max_seen: 1,
            allow_graph: false,
            ..POLICY
        };
        assert_eq!(
            g.check_with(
                Live {
                    policy: strict,
                    ..live(FIRST)
                },
                FIRST,
                10,
                allow
            ),
            Err(InvalidBatch)
        );
        assert_eq!(
            g.check_with(live(FIRST), FIRST, 11, allow),
            Err(InvalidBatch)
        );
        let small = Request { batch: 2, ..FIRST };
        let graph = pinned(
            small,
            Context {
                protocol: Protocol::Graph,
                ..CONTEXT
            },
        );
        assert_eq!(g.check_with(graph, small, 11, allow), Err(ProtocolDenied));
        assert_eq!(g.check_with(live(small), small, 13, allow), Err(Expired));
        assert_eq!(
            g.check_with(live(small), small, 12, allow),
            Err(InvalidClock)
        );
        let fresh = Request {
            issued_at: 13,
            ..small
        };
        assert_eq!(g.check_with(live(fresh), fresh, 15, allow), Ok(()));
        let next = Request {
            issued_at: 15,
            batch: 1,
            ..SECOND
        };
        assert_eq!(g.check_with(live(next), next, 15, allow), Err(HistoryFull));
        assert!(g.held_floor == strict);
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_when_history_would_expire() {
        let mut g = guard();
        let mut graph = pinned(
            FIRST,
            Context {
                protocol: Protocol::Graph,
                ..CONTEXT
            },
        );
        graph.policy.allow_scim = false;
        assert_eq!(g.check_with(graph, FIRST, 10, allow), Ok(()));
        let mut scim = live(SECOND);
        scim.policy.allow_graph = false;
        scim.policy.max_batch = 1;
        assert_eq!(scim.policy.validate(POLICY), Ok(()));
        assert_eq!(g.check_with(scim, SECOND, 50, allow), Err(InvalidPolicy));
        assert!(g.held_floor == graph.policy);
        assert_eq!((g.last_now, g.watermark, g.seen.len()), (10, 4, 1));
        assert_eq!(
            g.check_with(pinned(SECOND, graph.context), SECOND, 11, allow),
            Ok(())
        );
    }

    #[test]
    fn invalid_limits_or_clock_never_poison_the_floor_or_clock() {
        let mut g = guard();
        for policy in [
            Policy {
                max_token_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_token_age_secs: i64::MAX,
                ..POLICY
            },
            Policy {
                max_seen: 0,
                ..POLICY
            },
            Policy {
                max_seen: usize::MAX,
                ..POLICY
            },
            Policy {
                max_batch: 0,
                ..POLICY
            },
            Policy {
                max_batch: usize::MAX,
                ..POLICY
            },
            Policy {
                allow_scim: false,
                allow_graph: false,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                g.check_with(
                    Live {
                        policy,
                        ..live(FIRST)
                    },
                    FIRST,
                    30,
                    allow
                ),
                Err(InvalidPolicy)
            );
        }
        let mut owner = live(FIRST);
        owner.policy.max_batch = 1;
        owner.policy.max_seen = 4;
        assert_eq!(g.check_with(owner, FIRST, 30, allow), Err(InvalidPolicy));
        owner.policy.max_seen = 1;
        for now in [-1, i64::MAX] {
            assert_eq!(g.check_with(owner, FIRST, now, allow), Err(InvalidClock));
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            g.check_with(live(FIRST), FIRST, 9, allow),
            Err(InvalidClock)
        );
        assert_eq!(g.check_with(live(FIRST), FIRST, 10, allow), Ok(()));
    }

    #[test]
    fn watermark_never_wraps_or_resets_after_expiry() {
        let mut g = guard();
        let last = Request {
            watermark: u64::MAX,
            issued_at: 0,
            ..FIRST
        };
        assert_eq!(g.check_with(live(last), last, 0, allow), Ok(()));
        assert_eq!(g.check_with(live(SECOND), SECOND, 10, allow), Err(Rewind));
        assert_eq!(g.watermark, u64::MAX);
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    #[test]
    fn only_one_direct_unconfined_tenant_assignment_can_write() {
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
        assert_eq!(writer.require_direct_user(tenant), Ok(()));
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
                admin: (session.0, Generation(4)),
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(9),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(9),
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
            set(&["identity.write", "users.create"]),
            set(&["identity.write", "audit.read"]),
            set(&["identity.write", "identity.write.extra"]),
        ] {
            let denied = Writer {
                permissions: &permissions,
                ..writer
            };
            assert_eq!(denied.require_direct_user(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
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
