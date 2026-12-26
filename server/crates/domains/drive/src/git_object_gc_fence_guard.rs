//! All-or-nothing admission of one Drive Git object prune batch. Resolve the
//! live ACL, lease and complete retention evidence under the same repository
//! lock that serializes pushes, ref updates and pruning. Keep it through the
//! atomic prune or repeat this check under lock. A pass grants no permission
//! to delete shared storage bytes. This guard performs no I/O.
#![forbid(unsafe_code)]

use crate::git_pack_delta_guard::RepoScope;
use crate::git_pack_index::{ObjectFormat, ObjectId};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};

pub const MAX_BATCH_PRUNES: usize = 1_000;

/// Denials carry no identities, object IDs, counts, times or ref names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Denied,
    InvalidClock,
    InvalidPolicy,
    BatchLimit,
    IncompleteEvidence,
    LegalHold,
    ActivePush,
    Referenced,
    PinnedTag,
    GracePeriod,
    InvalidTimestamp,
    InvalidObject,
    DuplicateObject,
    AllocationFailed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    GcWorker,
}

/// Project only an explicit, live repository grant for this actor and role.
/// Map lesser permissions, revoked grants and failed reads to None.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
    pub role: Role,
}

/// Authenticated request, resolved independently of the repository ACL.
pub struct GcAccess(Grant);

fn require_direct_user(guest: bool, impersonated: bool, agent: bool) -> Result<(), Denial> {
    if guest || impersonated || agent {
        return Err(Denial::Denied);
    }
    Ok(())
}

impl GcAccess {
    /// Use principals minted for the same session with current RBAC and SoD.
    pub fn for_admin(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        repo: RepoScope,
    ) -> Result<Self, Denial> {
        require_direct_user(
            user.is_guest(),
            user.impersonator().is_some(),
            user.agent_grant_id().is_some(),
        )?;
        if repo.tenant_id <= 0
            || user.domain_id() != Some(repo.tenant_id)
            || user.user() != admin.actor()
            || user.generation().0 == 0
            || user.generation() != admin.generation()
            || admin
                .enforced_domain_scope()
                .is_some_and(|id| id != repo.tenant_id)
            || admin.require_permission("drive.manage").is_err()
        {
            return Err(Denial::Denied);
        }
        Ok(Self(Grant {
            tenant_id: repo.tenant_id,
            authority: AuthorityKey {
                actor: user.user(),
                scope: ResourceScope::Drive(repo.space_id),
                generation: user.generation(),
            },
            role: Role::Admin,
        }))
    }

    /// Supply the verified worker identity and assigned job scope, never
    /// request fields. A matching live GcWorker grant is still required.
    pub fn for_gc_worker(tenant_id: i64, authority: AuthorityKey) -> Self {
        Self(Grant {
            tenant_id,
            authority,
            role: Role::GcWorker,
        })
    }
}

#[derive(Clone, Copy)]
pub enum PushLease {
    Unknown,
    Idle,
    /// Latest exclusive expiry of all outstanding repository push leases.
    Until(i64),
}

/// One server-resolved object. Only Some(false) clears a protection.
/// Include transitive reachability and peeled tags in the respective flags.
#[derive(Clone, Copy)]
pub struct PruneCandidate {
    pub repo: RepoScope,
    pub oid: ObjectId,
    pub legal_hold: Option<bool>,
    pub referenced_by_ref: Option<bool>,
    pub pinned_by_tag: Option<bool>,
    /// Start of the current uninterrupted unreachable interval, in Unix seconds.
    pub unreachable_since: Option<i64>,
}

pub struct GitObjectGcFence {
    pub repo: RepoScope,
    pub format: ObjectFormat,
    pub current: Option<Grant>,
    pub legal_hold: Option<bool>,
    pub push_lease: PushLease,
    pub grace_secs: i64,
    pub max_prunes: usize,
}

impl GitObjectGcFence {
    /// Check the exact proposed batch. Never truncate or skip a protected row.
    pub fn check_prune(
        &self,
        access: GcAccess,
        now_secs: i64,
        batch: &[PruneCandidate],
    ) -> Result<(), Denial> {
        let request = access.0;
        if self.repo.tenant_id <= 0
            || request.tenant_id != self.repo.tenant_id
            || request.authority.scope != ResourceScope::Drive(self.repo.space_id)
            || request.authority.generation.0 == 0
            || self.current != Some(request)
        {
            return Err(Denial::Denied);
        }
        // Bound the scope pass independently of the configured policy. A
        // foreign row anywhere suppresses diagnostics for the entire batch.
        if batch.len() > MAX_BATCH_PRUNES {
            return Err(Denial::BatchLimit);
        }
        if batch.iter().any(|candidate| candidate.repo != self.repo) {
            return Err(Denial::Denied);
        }
        if now_secs < 0 {
            return Err(Denial::InvalidClock);
        }
        if self.grace_secs <= 0 || !(1..=MAX_BATCH_PRUNES).contains(&self.max_prunes) {
            return Err(Denial::InvalidPolicy);
        }
        if batch.is_empty() || batch.len() > self.max_prunes {
            return Err(Denial::BatchLimit);
        }
        require_clear(self.legal_hold, Denial::LegalHold)?;
        match self.push_lease {
            PushLease::Unknown => return Err(Denial::IncompleteEvidence),
            PushLease::Until(end) if end < 0 => return Err(Denial::InvalidTimestamp),
            PushLease::Until(end) if end > now_secs => return Err(Denial::ActivePush),
            PushLease::Idle | PushLease::Until(_) => {}
        }

        let mut ids = Vec::new();
        ids.try_reserve_exact(batch.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for candidate in batch {
            require_clear(candidate.legal_hold, Denial::LegalHold)?;
            require_clear(candidate.referenced_by_ref, Denial::Referenced)?;
            require_clear(candidate.pinned_by_tag, Denial::PinnedTag)?;
            let since = candidate
                .unreachable_since
                .filter(|&time| time >= 0 && time <= now_secs)
                .ok_or(Denial::InvalidTimestamp)?;
            let deadline = since
                .checked_add(self.grace_secs)
                .ok_or(Denial::InvalidTimestamp)?;
            if deadline > now_secs {
                return Err(Denial::GracePeriod);
            }
            match (self.format, candidate.oid) {
                (ObjectFormat::Sha1, ObjectId::Sha1(id)) if id != [0; 20] => {}
                (ObjectFormat::Sha256, ObjectId::Sha256(id)) if id.0 != [0; 32] => {}
                _ => return Err(Denial::InvalidObject),
            }
            ids.push(candidate.oid);
        }
        ids.sort_unstable();
        if !ids.is_sorted_by(|a, b| a < b) {
            return Err(Denial::DuplicateObject);
        }
        Ok(())
    }
}

fn require_clear(protected: Option<bool>, veto: Denial) -> Result<(), Denial> {
    match protected {
        Some(false) => Ok(()),
        Some(true) => Err(veto),
        None => Err(Denial::IncompleteEvidence),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::Oid;
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};

    fn repo() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(11).unwrap(),
        }
    }

    fn grant(role: Role) -> Grant {
        Grant {
            tenant_id: repo().tenant_id,
            authority: AuthorityKey {
                actor: ActorId::new(13).unwrap(),
                scope: ResourceScope::Drive(repo().space_id),
                generation: Generation(3),
            },
            role,
        }
    }

    fn worker() -> GcAccess {
        let job = grant(Role::GcWorker);
        GcAccess::for_gc_worker(job.tenant_id, job.authority)
    }

    fn fence(role: Role) -> GitObjectGcFence {
        GitObjectGcFence {
            repo: repo(),
            format: ObjectFormat::Sha256,
            current: Some(grant(role)),
            legal_hold: Some(false),
            push_lease: PushLease::Idle,
            grace_secs: 10,
            max_prunes: MAX_BATCH_PRUNES,
        }
    }

    fn object(id: u8) -> PruneCandidate {
        PruneCandidate {
            repo: repo(),
            oid: ObjectId::Sha256(Oid([id; 32])),
            legal_hold: Some(false),
            referenced_by_ref: Some(false),
            pinned_by_tag: Some(false),
            unreachable_since: Some(90),
        }
    }

    #[test]
    fn direct_admin_only_and_roles_are_not_interchangeable() {
        assert_eq!(require_direct_user(false, false, false), Ok(()));
        for (guest, impersonated, agent) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonated, agent),
                Err(Denial::Denied)
            );
        }
        let admin = || GcAccess(grant(Role::Admin));
        let batch = [object(1)];
        let guard = fence(Role::Admin);
        assert_eq!(guard.check_prune(admin(), 100, &batch), Ok(()));
        assert_eq!(
            guard.check_prune(worker(), 100, &batch),
            Err(Denial::Denied)
        );
        assert_eq!(
            fence(Role::GcWorker).check_prune(admin(), 100, &batch),
            Err(Denial::Denied)
        );
    }

    #[test]
    fn authorization_precedes_clock_policy_and_retention_diagnostics() {
        let valid = grant(Role::GcWorker);
        let key = valid.authority;
        let mut guard = fence(Role::GcWorker);
        guard.legal_hold = Some(true);
        guard.max_prunes = 0;
        let mut other_tenant = valid;
        other_tenant.tenant_id = 8;
        let mut other_actor = valid;
        other_actor.authority.actor = ActorId::new(14).unwrap();
        let mut stale = valid;
        stale.authority.generation = Generation(4);
        let mut other_repo = valid;
        other_repo.authority.scope = ResourceScope::Drive(SpaceId::new(12).unwrap());
        for current in [
            None,
            Some(other_tenant),
            Some(other_actor),
            Some(stale),
            Some(other_repo),
        ] {
            guard.current = current;
            assert_eq!(guard.check_prune(worker(), -1, &[]), Err(Denial::Denied));
        }
        // Even a matching grant cannot authorize an invalid scope or epoch.
        let mut zero_generation = valid;
        zero_generation.authority.generation = Generation(0);
        let mut non_drive = valid;
        non_drive.authority.scope = ResourceScope::User(key.actor);
        for bad in [other_tenant, other_repo, zero_generation, non_drive] {
            guard.current = Some(bad);
            assert_eq!(
                guard.check_prune(GcAccess(bad), -1, &[]),
                Err(Denial::Denied)
            );
        }
        let mut invalid = valid;
        invalid.tenant_id = 0;
        guard.repo.tenant_id = 0;
        guard.current = Some(invalid);
        assert_eq!(
            guard.check_prune(GcAccess(invalid), -1, &[]),
            Err(Denial::Denied)
        );
    }

    #[test]
    fn foreign_tail_hides_earlier_vetoes() {
        let guard = fence(Role::GcWorker);
        let held = PruneCandidate {
            legal_hold: Some(true),
            ..object(1)
        };
        for foreign in [
            RepoScope {
                tenant_id: 8,
                ..repo()
            },
            RepoScope {
                space_id: SpaceId::new(12).unwrap(),
                ..repo()
            },
        ] {
            let batch = [
                held,
                PruneCandidate {
                    repo: foreign,
                    ..object(2)
                },
            ];
            assert_eq!(
                guard.check_prune(worker(), 100, &batch),
                Err(Denial::Denied)
            );
        }
    }

    #[test]
    fn neither_role_can_bypass_a_veto_or_incomplete_evidence() {
        let clear = object(2);
        for role in [Role::Admin, Role::GcWorker] {
            let mut guard = fence(role);
            let access = || GcAccess(grant(role));
            let no = Some(false);
            let yes = Some(true);
            for (legal_hold, referenced_by_ref, pinned_by_tag, denial) in [
                (yes, no, no, Denial::LegalHold),
                (no, yes, no, Denial::Referenced),
                (no, no, yes, Denial::PinnedTag),
                (None, no, no, Denial::IncompleteEvidence),
                (no, None, no, Denial::IncompleteEvidence),
                (no, no, None, Denial::IncompleteEvidence),
            ] {
                let candidate = PruneCandidate {
                    legal_hold,
                    referenced_by_ref,
                    pinned_by_tag,
                    ..clear
                };
                assert_eq!(
                    guard.check_prune(access(), 100, &[object(1), candidate]),
                    Err(denial)
                );
            }
            guard.legal_hold = Some(true);
            assert_eq!(
                guard.check_prune(access(), 100, &[clear]),
                Err(Denial::LegalHold)
            );
            guard.legal_hold = None;
            assert_eq!(
                guard.check_prune(access(), 100, &[clear]),
                Err(Denial::IncompleteEvidence)
            );
            guard.legal_hold = Some(false);
            guard.push_lease = PushLease::Until(101);
            assert_eq!(
                guard.check_prune(access(), 100, &[clear]),
                Err(Denial::ActivePush)
            );
            assert_eq!(guard.check_prune(access(), 101, &[clear]), Ok(()));
            guard.push_lease = PushLease::Unknown;
            assert_eq!(
                guard.check_prune(access(), 101, &[clear]),
                Err(Denial::IncompleteEvidence)
            );
            guard.push_lease = PushLease::Until(-1);
            assert_eq!(
                guard.check_prune(access(), 101, &[clear]),
                Err(Denial::InvalidTimestamp)
            );
        }
    }

    #[test]
    fn grace_is_inclusive_and_cannot_wrap_or_be_disabled() {
        let mut guard = fence(Role::GcWorker);
        let batch = [object(1)];
        assert_eq!(
            guard.check_prune(worker(), -1, &batch),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.check_prune(worker(), 99, &batch),
            Err(Denial::GracePeriod)
        );
        assert_eq!(guard.check_prune(worker(), 100, &batch), Ok(()));
        for (since, now) in [
            (None, 100),
            (Some(-1), 100),
            (Some(101), 100),
            (Some(i64::MAX - 9), i64::MAX),
        ] {
            let candidate = PruneCandidate {
                unreachable_since: since,
                ..object(1)
            };
            assert_eq!(
                guard.check_prune(worker(), now, &[candidate]),
                Err(Denial::InvalidTimestamp)
            );
        }
        for grace in [0, -1] {
            guard.grace_secs = grace;
            assert_eq!(
                guard.check_prune(worker(), 100, &batch),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn policy_and_absolute_caps_reject_without_truncation() {
        let mut guard = fence(Role::GcWorker);
        let mut batch: Vec<_> = (1..=MAX_BATCH_PRUNES)
            .map(|n| {
                let mut oid = [0; 32];
                oid[..size_of::<usize>()].copy_from_slice(&n.to_be_bytes());
                PruneCandidate {
                    oid: ObjectId::Sha256(Oid(oid)),
                    ..object(1)
                }
            })
            .collect();
        assert_eq!(guard.check_prune(worker(), 100, &batch), Ok(()));
        batch.push(object(1));
        assert_eq!(
            guard.check_prune(worker(), 100, &batch),
            Err(Denial::BatchLimit)
        );
        guard.max_prunes = 1;
        assert_eq!(
            guard.check_prune(worker(), 100, &[]),
            Err(Denial::BatchLimit)
        );
        assert_eq!(guard.check_prune(worker(), 100, &[object(1)]), Ok(()));
        assert_eq!(
            guard.check_prune(worker(), 100, &[object(1), object(2)]),
            Err(Denial::BatchLimit)
        );
        for limit in [0, MAX_BATCH_PRUNES + 1, usize::MAX] {
            guard.max_prunes = limit;
            assert_eq!(
                guard.check_prune(worker(), 100, &[object(1)]),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn null_mismatched_and_duplicate_ids_fail_without_echoing_them() {
        let mut guard = fence(Role::GcWorker);
        let sha1 = PruneCandidate {
            oid: ObjectId::Sha1([1; 20]),
            ..object(1)
        };
        for candidate in [object(0), sha1] {
            assert_eq!(
                guard.check_prune(worker(), 100, &[candidate]),
                Err(Denial::InvalidObject)
            );
        }
        let denied = guard
            .check_prune(worker(), 100, &[object(2), object(1), object(2)])
            .unwrap_err();
        assert_eq!(denied, Denial::DuplicateObject);
        assert_eq!(format!("{denied:?}"), "DuplicateObject");
        guard.format = ObjectFormat::Sha1;
        assert_eq!(guard.check_prune(worker(), 100, &[sha1]), Ok(()));
    }
}
