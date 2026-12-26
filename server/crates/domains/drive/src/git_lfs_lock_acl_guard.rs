//! In-memory LFS lock admission. Share one guard across all repositories and
//! actors of one tenant. Resolve fresh grants on every operation. The caller
//! owns persistence and must commit the lock change and audit together.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::{
    validate_path, FileLock, MAX_LOCKS, MAX_OWNER_LOCKS, MAX_REPO_LOCKS,
};
use crate::git_pack_delta_guard::RepoScope;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation},
};
use std::collections::HashMap;

/// Denials never carry a path, conflicting lock, identity or sink error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Denied,
    InvalidTime,
    InvalidPath,
    AlreadyLocked,
    LimitExceeded,
    AllocationFailed,
    IdExhausted,
    AuditFailed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Writer,
    Maintainer,
}

/// Independently resolved repository permission. Only an explicit LFS
/// maintainer grant permits force. Represent missing or revoked grants by None.
#[derive(Clone, Copy)]
pub struct Grant {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
    pub role: Role,
}

pub struct LockAccess {
    repo: RepoScope,
    user_domain: Option<i64>,
    request: AuthorityKey,
    current: Option<Grant>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    now_secs: i64,
}

impl LockAccess {
    /// Supply the server-resolved target, live grant and server clock.
    /// The Drive space identifies the repository within the user's domain.
    /// Domain membership alone never supplies the live repository grant.
    pub fn for_user(
        user: &UserPrincipal,
        repo: RepoScope,
        current: Option<Grant>,
        now_secs: i64,
    ) -> Self {
        Self {
            repo,
            user_domain: user.domain_id(),
            request: AuthorityKey {
                actor: user.user(),
                scope: ResourceScope::Drive(repo.space_id),
                generation: user.generation(),
            },
            current,
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            now_secs,
        }
    }

    fn authorize(&self, tenant_id: i64) -> Result<(Role, u64), Denial> {
        let grant = self.current.ok_or(Denial::Denied)?;
        if self.user_domain != Some(tenant_id)
            || self.repo.tenant_id != tenant_id
            || grant.tenant_id != tenant_id
            || self.request.scope != ResourceScope::Drive(self.repo.space_id)
            || self.request.generation == Generation(0)
            || self.request.check_current(grant.authority).is_err()
        {
            return Err(Denial::Denied);
        }
        let now = u64::try_from(self.now_secs).map_err(|_| Denial::InvalidTime)?;
        Ok((grant.role, now))
    }

    fn require_direct_user(&self) -> Result<(), Denial> {
        if self.guest || self.impersonated || self.agent {
            return Err(Denial::Denied);
        }
        Ok(())
    }
}

/// A numeric LFS ID is meaningful only in its original repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockId {
    pub repo: RepoScope,
    pub id: u64,
}

#[derive(Clone, Copy)]
pub struct ForceUnlockAudit {
    pub lock: LockId,
    pub owner: ActorId,
    pub maintainer: AuthorityKey,
    pub unlocked_at_secs: u64,
}

pub struct LfsLockAclGuard {
    tenant_id: i64,
    last_id: u64,
    locks: HashMap<u64, FileLock>,
}

impl LfsLockAclGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Denied);
        }
        Ok(Self {
            tenant_id,
            last_id: 0,
            locks: HashMap::new(),
        })
    }

    /// Count an actor's active locks across the tenant, even across repos.
    /// Use the same portable path and case rules as the LFS lock table.
    pub fn lock(&mut self, access: LockAccess, path: &str) -> Result<LockId, Denial> {
        let (_, now) = access.authorize(self.tenant_id)?;
        validate_path(path).map_err(|_| Denial::InvalidPath)?;
        let owner = access.request.actor;
        let repo = access.repo.space_id;
        if self.locks.len() >= MAX_LOCKS {
            return Err(Denial::LimitExceeded);
        }

        // The bounded inventory is the only source of counts. Unlocking
        // immediately restores all three budgets without secondary indexes.
        let mut repo_count = 0usize;
        let mut actor_count = 0usize;
        for lock in self.locks.values() {
            if lock.repo == repo {
                if lock.path.eq_ignore_ascii_case(path) {
                    return Err(Denial::AlreadyLocked);
                }
                repo_count = repo_count.checked_add(1).ok_or(Denial::LimitExceeded)?;
            }
            if lock.owner == owner {
                actor_count = actor_count.checked_add(1).ok_or(Denial::LimitExceeded)?;
            }
        }
        if repo_count >= MAX_REPO_LOCKS || actor_count >= MAX_OWNER_LOCKS {
            return Err(Denial::LimitExceeded);
        }

        let id = self.last_id.checked_add(1).ok_or(Denial::IdExhausted)?;
        let mut name = String::new();
        name.try_reserve_exact(path.len())
            .map_err(|_| Denial::AllocationFailed)?;
        name.push_str(path);
        self.locks
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        self.locks.insert(
            id,
            FileLock {
                repo,
                id,
                owner,
                path: name,
                locked_at_secs: now,
            },
        );
        self.last_id = id;
        Ok(LockId {
            repo: access.repo,
            id,
        })
    }

    /// A normal unlock requires ownership. Every explicit force request
    /// requires a direct maintainer and positive audit acknowledgement.
    pub fn unlock(
        &mut self,
        access: LockAccess,
        target: LockId,
        force: bool,
        record_audit: impl FnOnce(ForceUnlockAudit) -> bool,
    ) -> Result<(), Denial> {
        let (role, now) = access.authorize(self.tenant_id)?;
        if target.repo != access.repo {
            return Err(Denial::Denied);
        }
        let lock = self
            .locks
            .get(&target.id)
            .filter(|lock| lock.repo == access.repo.space_id)
            .ok_or(Denial::Denied)?;
        if force {
            access.require_direct_user()?;
            if role != Role::Maintainer {
                return Err(Denial::Denied);
            }
        } else if lock.owner != access.request.actor {
            return Err(Denial::Denied);
        }
        if now < lock.locked_at_secs {
            return Err(Denial::InvalidTime);
        }
        if force
            && !record_audit(ForceUnlockAudit {
                lock: target,
                owner: lock.owner,
                maintainer: access.request,
                unlocked_at_secs: now,
            })
        {
            return Err(Denial::AuditFailed);
        }
        self.locks.remove(&target.id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::{MAX_PATH_BYTES, MAX_PATH_DEPTH};
    use setjoin_contracts::ids::SpaceId;
    use Role::{Maintainer, Writer};

    const TENANT: i64 = 7;

    fn access(space: i64, actor: i64, role: Role) -> LockAccess {
        let space_id = SpaceId::new(space).unwrap();
        let request = AuthorityKey {
            actor: ActorId::new(actor).unwrap(),
            scope: ResourceScope::Drive(space_id),
            generation: Generation(1),
        };
        LockAccess {
            user_domain: Some(TENANT),
            repo: RepoScope {
                tenant_id: TENANT,
                space_id,
            },
            request,
            current: Some(Grant {
                tenant_id: TENANT,
                authority: request,
                role,
            }),
            guest: false,
            impersonated: false,
            agent: false,
            now_secs: 10,
        }
    }

    fn no_audit(_: ForceUnlockAudit) -> bool {
        panic!("unexpected audit")
    }

    #[test]
    fn owner_unlock_and_relock_fence_stale_ids_and_hide_conflicts() -> Result<(), Denial> {
        let mut guard = LfsLockAclGuard::new(TENANT)?;
        let owner = || access(1, 1, Writer);
        let id = guard.lock(owner(), "Art/Private File.psd")?;
        for caller in [owner(), access(1, 2, Maintainer)] {
            let denied = guard.lock(caller, "art/PRIVATE file.psd").unwrap_err();
            assert_eq!(format!("{denied:?}"), "AlreadyLocked");
        }
        let other = guard.lock(access(2, 1, Writer), "Art/Private File.psd")?;
        assert_eq!(other.id, 2);
        guard.unlock(owner(), id, false, no_audit)?;
        let new = guard.lock(owner(), "art/private file.psd")?;
        assert_ne!(new, id);
        assert_eq!(
            guard.unlock(owner(), id, false, no_audit),
            Err(Denial::Denied)
        );
        guard.unlock(owner(), new, false, no_audit)?;
        guard.unlock(access(2, 1, Writer), other, false, no_audit)?;
        Ok(())
    }

    #[test]
    fn force_requires_direct_maintainer_and_acknowledged_audit() -> Result<(), Denial> {
        let mut guard = LfsLockAclGuard::new(TENANT)?;
        let id = guard.lock(access(1, 1, Writer), "file")?;
        let admin = || access(1, 3, Maintainer);
        for (caller, force) in [
            (access(1, 2, Writer), false),
            (access(1, 2, Writer), true),
            (access(1, 1, Writer), true),
            (admin(), false),
            (
                LockAccess {
                    guest: true,
                    ..admin()
                },
                true,
            ),
            (
                LockAccess {
                    impersonated: true,
                    ..admin()
                },
                true,
            ),
            (
                LockAccess {
                    agent: true,
                    ..admin()
                },
                true,
            ),
        ] {
            assert_eq!(
                guard.unlock(caller, id, force, no_audit),
                Err(Denial::Denied)
            );
        }
        assert_eq!(
            guard.unlock(admin(), id, true, |_| false),
            Err(Denial::AuditFailed)
        );
        assert_eq!(guard.lock(admin(), "file"), Err(Denial::AlreadyLocked));
        let mut recorded = false;
        guard.unlock(
            LockAccess {
                now_secs: 12,
                ..admin()
            },
            id,
            true,
            |event| {
                assert_eq!(event.lock, id);
                assert_eq!(event.owner.get(), 1);
                assert_eq!(event.maintainer, admin().request);
                assert_eq!(event.unlocked_at_secs, 12);
                recorded = true;
                true
            },
        )?;
        assert!(recorded);
        assert_eq!(
            guard.unlock(admin(), id, true, no_audit),
            Err(Denial::Denied)
        );
        guard.lock(admin(), "file")?;
        Ok(())
    }

    #[test]
    fn validate_scope_and_grant_before_path_lookup_or_audit() -> Result<(), Denial> {
        for tenant in [0, -1] {
            assert!(matches!(LfsLockAclGuard::new(tenant), Err(Denial::Denied)));
        }
        let mut guard = LfsLockAclGuard::new(TENANT)?;
        let owner = || access(1, 1, Maintainer);
        let id = guard.lock(owner(), "file")?;
        let invalid = || {
            let mut foreign = owner();
            foreign.user_domain = Some(8);
            foreign.repo.tenant_id = 8;
            foreign.current.as_mut().unwrap().tenant_id = 8;
            let mut wrong_grant = owner();
            wrong_grant.current.as_mut().unwrap().tenant_id = 8;
            let mut wrong_repo = owner();
            wrong_repo.repo.space_id = SpaceId::new(2).unwrap();
            let mut user = owner();
            user.request.scope = ResourceScope::User(user.request.actor);
            user.current.as_mut().unwrap().authority = user.request;
            let mut zero = owner();
            zero.request.generation = Generation(0);
            zero.current.as_mut().unwrap().authority = zero.request;
            let mut stale = owner();
            stale.current.as_mut().unwrap().authority.generation = Generation(2);
            [
                foreign,
                wrong_grant,
                wrong_repo,
                user,
                zero,
                stale,
                LockAccess {
                    user_domain: None,
                    ..owner()
                },
                LockAccess {
                    user_domain: Some(8),
                    ..owner()
                },
                LockAccess {
                    current: None,
                    ..owner()
                },
                LockAccess {
                    current: access(1, 2, Maintainer).current,
                    ..owner()
                },
                LockAccess {
                    current: access(2, 1, Maintainer).current,
                    ..owner()
                },
            ]
        };
        for caller in invalid() {
            assert_eq!(guard.lock(caller, "../file"), Err(Denial::Denied));
        }
        for caller in invalid() {
            assert_eq!(
                guard.unlock(caller, id, true, no_audit),
                Err(Denial::Denied)
            );
        }
        let elsewhere = || access(2, 1, Maintainer);
        let relabeled = LockId {
            repo: elsewhere().repo,
            ..id
        };
        for target in [id, relabeled] {
            assert_eq!(
                guard.unlock(elsewhere(), target, true, no_audit),
                Err(Denial::Denied)
            );
        }
        guard.unlock(owner(), id, false, no_audit)?;
        Ok(())
    }

    #[test]
    fn reject_path_aliases_devices_controls_and_excess_before_allocating_id() -> Result<(), Denial>
    {
        let mut guard = LfsLockAclGuard::new(TENANT)?;
        let mut reject = |path: &str| {
            assert_eq!(
                guard.lock(access(1, 1, Writer), path),
                Err(Denial::InvalidPath)
            );
        };
        for path in [
            "",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "/root",
            "x..y",
            "C:/file",
            "C:file",
            r"\\host\share",
            r"dir\file",
            "file:stream",
            "dir/%2e%2e/file",
            ".Git/config",
            "x /a",
            "a.",
            "CON",
            "aux.txt",
            "x/PrN /file",
            "d/NuL .txt",
            "x/coM1.bin",
            "lPt9.tar.gz",
            "CONOUT$",
            "com\u{b9}",
            "a\tb",
            "a\rb",
            "a\nb",
            "a\0b",
            "a\u{7f}b",
        ] {
            reject(path);
        }
        for ch in [
            '\u{ad}',
            '\u{34f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            reject(&format!("dir/a{ch}b"));
        }
        reject(&"a".repeat(256));
        reject(&("a/".repeat(MAX_PATH_DEPTH) + "a"));
        let limit = format!(
            "a/{}/{}",
            vec!["a".repeat(255); 15].join("/"),
            "b".repeat(254)
        );
        assert_eq!(limit.len(), MAX_PATH_BYTES);
        reject(&format!("{limit}b"));
        assert_eq!(guard.lock(access(1, 1, Writer), ".gitattributes")?.id, 1);
        guard.lock(access(1, 1, Writer), &limit)?;
        Ok(())
    }

    #[test]
    fn time_and_id_failures_preserve_live_locks() -> Result<(), Denial> {
        let mut guard = LfsLockAclGuard::new(TENANT)?;
        let at = |now_secs| LockAccess {
            now_secs,
            ..access(1, 1, Maintainer)
        };
        assert_eq!(guard.lock(at(-1), "file"), Err(Denial::InvalidTime));
        assert_eq!(guard.last_id, 0);
        guard.last_id = u64::MAX - 1;
        let id = guard.lock(at(3), "file")?;
        assert_eq!(id.id, u64::MAX);
        assert_eq!(guard.lock(at(4), "other"), Err(Denial::IdExhausted));
        for now in [-1, 2] {
            assert_eq!(
                guard.unlock(at(now), id, true, no_audit),
                Err(Denial::InvalidTime)
            );
        }
        guard.unlock(at(4), id, false, no_audit)?;
        assert!(guard.locks.is_empty());
        assert_eq!(guard.lock(at(5), "file"), Err(Denial::IdExhausted));
        Ok(())
    }

    #[test]
    fn active_caps_recover_and_never_charge_another_tenant() -> Result<(), Denial> {
        let mut guard = LfsLockAclGuard::new(TENANT)?;
        let first = guard.lock(access(1, 1, Writer), "0")?;
        for i in 1..MAX_OWNER_LOCKS {
            guard.lock(access(1, 1, Writer), &i.to_string())?;
        }
        assert_eq!(
            guard.lock(access(2, 1, Writer), "free"),
            Err(Denial::LimitExceeded)
        );
        for i in MAX_OWNER_LOCKS..MAX_LOCKS {
            let space = i64::try_from(i / MAX_REPO_LOCKS).unwrap() + 1;
            let actor = i64::try_from(i / MAX_OWNER_LOCKS).unwrap() + 1;
            guard.lock(access(space, actor, Writer), &i.to_string())?;
            if i + 1 == MAX_REPO_LOCKS {
                assert_eq!(
                    guard.lock(access(1, 99, Writer), "free"),
                    Err(Denial::LimitExceeded)
                );
            }
        }
        assert_eq!(
            guard.lock(access(99, 99, Writer), "free"),
            Err(Denial::LimitExceeded)
        );
        let mut other = LfsLockAclGuard::new(8)?;
        let foreign = || {
            let mut a = access(1, 1, Writer);
            a.user_domain = Some(8);
            a.repo.tenant_id = 8;
            a.current.as_mut().unwrap().tenant_id = 8;
            a
        };
        let second = other.lock(foreign(), "0")?;
        assert_eq!(first.id, second.id);
        assert_eq!(
            other.unlock(foreign(), first, false, no_audit),
            Err(Denial::Denied)
        );
        guard.unlock(access(1, 2, Maintainer), first, true, |_| true)?;
        guard.lock(access(1, 1, Writer), "0")?;
        other.unlock(foreign(), second, false, no_audit)?;
        Ok(())
    }
}
