//! In-memory Git LFS locks for repositories identified by Drive space.
//! Share one table across actors and refs. Only trusted Drive observations
//! set roles. Bind each operation to a verified actor and live generation.
//! The caller owns persistence, transaction boundaries and push authorization.
#![forbid(unsafe_code)]

use crate::git_version_graph::{MAX_PATH_BYTES, MAX_PATH_DEPTH};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, SpaceId},
};
use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Included};

pub const MAX_LOCKS: usize = 4096;
pub const MAX_REPO_LOCKS: usize = 1024;
pub const MAX_OWNER_LOCKS: usize = 128;
pub const MAX_GRANTS: usize = 16_384;
pub const MAX_PAGE_SIZE: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Writer,
    Admin,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLock {
    pub repo: SpaceId,
    /// Monotonic within this repository. Identify a lock by (repo, id).
    pub id: u64,
    pub path: String,
    pub owner: ActorId,
    pub locked_at_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    Denied,
    StaleGrant,
    InvalidPath,
    InvalidTime,
    AlreadyLocked(FileLock),
    NotFound,
    LimitExceeded,
    AuditFailed,
    InvalidCursor,
    InvalidLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ForceUnlockAudit<'a> {
    pub admin: AuthorityKey,
    pub lock: &'a FileLock,
    pub unlocked_at_secs: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct LockPage {
    pub locks: Vec<FileLock>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifyPage {
    pub ours: Vec<FileLock>,
    pub theirs: Vec<FileLock>,
    pub next_cursor: Option<String>,
}

/// Portable ASCII subset. Preserve Git spelling while making case folding
/// unambiguous. Reject aliases instead of trimming, decoding or resolving them.
pub fn validate_path(path: &str) -> Result<(), LockError> {
    if path.len() > MAX_PATH_BYTES || path.contains("..") {
        return Err(LockError::InvalidPath);
    }
    for (depth, part) in path.split('/').enumerate() {
        if depth >= MAX_PATH_DEPTH
            || part.is_empty()
            || part.len() > 255
            || part.starts_with(' ')
            || part.ends_with([' ', '.'])
            || part.eq_ignore_ascii_case(".git")
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" -_.()".contains(&b))
            || reserved_device(part)
        {
            return Err(LockError::InvalidPath);
        }
    }
    Ok(())
}

fn reserved_device(part: &str) -> bool {
    let stem = part.split_once('.').map_or(part, |(stem, _)| stem);
    let name = stem.trim_end().to_ascii_uppercase();
    matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            name.as_bytes(),
            [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9']
        )
}

fn repository(key: AuthorityKey) -> Result<SpaceId, LockError> {
    match key.scope {
        ResourceScope::Drive(repo) if key.generation != Generation(0) => Ok(repo),
        _ => Err(LockError::Denied),
    }
}

#[derive(Default)]
pub struct LockTable {
    grants: BTreeMap<(SpaceId, ActorId), (Generation, Access)>,
    locks: BTreeMap<(SpaceId, u64), FileLock>,
    // Retain high-water marks after unlock and revocation. Every repository
    // here has at least one retained grant, so MAX_GRANTS bounds this map.
    last_id: BTreeMap<SpaceId, u64>,
}

impl LockTable {
    /// Apply a trusted grant observation and return the number released.
    /// Even a delayed revocation fences the highest generation seen. Retain
    /// tombstones in the grant budget so a replay cannot restore access.
    pub fn observe_access(
        &mut self,
        key: AuthorityKey,
        access: Access,
    ) -> Result<usize, LockError> {
        let repo = repository(key)?;
        let subject = (repo, key.actor);
        let mut generation = key.generation;
        if let Some(&(current, role)) = self.grants.get(&subject) {
            if access == Access::Revoked {
                generation = current.max(generation);
            } else if generation < current || (generation == current && role != access) {
                return Err(LockError::StaleGrant);
            }
        } else if self.grants.len() >= MAX_GRANTS {
            return Err(LockError::LimitExceeded);
        }
        self.grants.insert(subject, (generation, access));
        if access != Access::Revoked {
            return Ok(0);
        }
        let before = self.locks.len();
        self.locks
            .retain(|&(space, _), lock| space != repo || lock.owner != key.actor);
        Ok(before.saturating_sub(self.locks.len()))
    }

    fn check(&self, key: AuthorityKey) -> Result<(SpaceId, Access), LockError> {
        let repo = repository(key)?;
        let &(generation, role) = self
            .grants
            .get(&(repo, key.actor))
            .ok_or(LockError::Denied)?;
        if generation != key.generation || !matches!(role, Access::Writer | Access::Admin) {
            return Err(LockError::Denied);
        }
        Ok((repo, role))
    }

    /// A repeat creation, even by the owner, returns the existing lock for
    /// the LFS conflict response. Only successful creations consume IDs.
    pub fn lock(
        &mut self,
        key: AuthorityKey,
        path: &str,
        now_secs: u64,
    ) -> Result<FileLock, LockError> {
        let (repo, _) = self.check(key)?;
        validate_path(path)?;
        // One bounded repository scan keeps ownership and capacity checks
        // on the same data as unlock and revocation.
        let mut total = 0usize;
        let mut owned = 0usize;
        for (_, lock) in self.locks.range((repo, 0)..=(repo, u64::MAX)) {
            if lock.path.eq_ignore_ascii_case(path) {
                return Err(LockError::AlreadyLocked(lock.clone()));
            }
            total = total.checked_add(1).ok_or(LockError::LimitExceeded)?;
            if lock.owner == key.actor {
                owned = owned.checked_add(1).ok_or(LockError::LimitExceeded)?;
            }
        }
        if self.locks.len() >= MAX_LOCKS || total >= MAX_REPO_LOCKS || owned >= MAX_OWNER_LOCKS {
            return Err(LockError::LimitExceeded);
        }
        let last_id = self.last_id.entry(repo).or_default();
        let id = last_id.checked_add(1).ok_or(LockError::LimitExceeded)?;
        let lock = FileLock {
            repo,
            id,
            path: path.to_owned(),
            owner: key.actor,
            locked_at_secs: now_secs,
        };
        self.locks.insert((repo, id), lock.clone());
        *last_id = id;
        Ok(lock)
    }

    /// Breaking another actor's lock requires an explicit force request,
    /// live repository admin access and acknowledgement from the audit sink.
    /// The sink must record the event in the caller's owning transaction.
    pub fn unlock(
        &mut self,
        key: AuthorityKey,
        id: u64,
        force: bool,
        now_secs: u64,
        record_audit: impl FnOnce(ForceUnlockAudit<'_>) -> bool,
    ) -> Result<FileLock, LockError> {
        let (repo, role) = self.check(key)?;
        let lock = self.locks.get(&(repo, id)).ok_or(LockError::NotFound)?;
        let breaking = lock.owner != key.actor;
        if breaking && (!force || role != Access::Admin) {
            return Err(LockError::Denied);
        }
        if now_secs < lock.locked_at_secs {
            return Err(LockError::InvalidTime);
        }
        if breaking
            && !record_audit(ForceUnlockAudit {
                admin: key,
                lock,
                unlocked_at_secs: now_secs,
            })
        {
            return Err(LockError::AuditFailed);
        }
        self.locks.remove(&(repo, id)).ok_or(LockError::NotFound)
    }

    /// Page by increasing creation ID. The first page fixes an upper bound
    /// so deletions cannot shift offsets and later creations wait for a new scan.
    pub fn list(
        &self,
        key: AuthorityKey,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<LockPage, LockError> {
        let (repo, _) = self.check(key)?;
        if !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err(LockError::InvalidLimit);
        }
        let prefix = format!("{}:{}:{}:", repo.get(), key.actor.get(), key.generation.0);
        let (after, through) = match cursor {
            None => {
                let latest = self.locks.range((repo, 0)..=(repo, u64::MAX)).next_back();
                (0, latest.map_or(0, |(_, lock)| lock.id))
            }
            Some(token) => {
                let last_id = self.last_id.get(&repo).copied().unwrap_or_default();
                parse_cursor(token, &prefix, last_id)?
            }
        };
        let mut rows = self
            .locks
            .range((Excluded((repo, after)), Included((repo, through))));
        let locks: Vec<_> = rows
            .by_ref()
            .take(limit)
            .map(|(_, lock)| lock.clone())
            .collect();
        let next_cursor = if rows.next().is_some() {
            locks
                .last()
                .map(|lock| format!("{prefix}{}:{through}", lock.id))
        } else {
            None
        };
        Ok(LockPage { locks, next_cursor })
    }

    /// LFS locks/verify uses one shared limit across both ownership groups.
    pub fn verify(
        &self,
        key: AuthorityKey,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<VerifyPage, LockError> {
        let page = self.list(key, cursor, limit)?;
        let (ours, theirs) = page
            .locks
            .into_iter()
            .partition(|lock| lock.owner == key.actor);
        Ok(VerifyPage {
            ours,
            theirs,
            next_cursor: page.next_cursor,
        })
    }
}

// A cursor is a position only. Always authorize and scope the range separately.
fn parse_cursor(token: &str, prefix: &str, last_id: u64) -> Result<(u64, u64), LockError> {
    // Five decimal identifiers of at most 20 digits and four separators.
    if token.len() > 104 {
        return Err(LockError::InvalidCursor);
    }
    let (after, through) = token
        .strip_prefix(prefix)
        .and_then(|tail| tail.split_once(':'))
        .ok_or(LockError::InvalidCursor)?;
    let parse = |s: &str| {
        if s.starts_with(['0', '+']) {
            return Err(LockError::InvalidCursor);
        }
        s.parse::<u64>().map_err(|_| LockError::InvalidCursor)
    };
    let (after, through) = (parse(after)?, parse(through)?);
    if after >= through || through > last_id {
        return Err(LockError::InvalidCursor);
    }
    Ok((after, through))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::{Admin, Revoked, Writer};
    use LockError::*;

    fn key(repo: i64, actor: i64, generation: u64) -> AuthorityKey {
        AuthorityKey {
            actor: ActorId::new(actor).unwrap(),
            scope: ResourceScope::Drive(SpaceId::new(repo).unwrap()),
            generation: Generation(generation),
        }
    }

    fn grant(table: &mut LockTable, repo: i64, actor: i64, role: Access) -> AuthorityKey {
        let actor = key(repo, actor, 1);
        assert_eq!(table.observe_access(actor, role), Ok(0));
        actor
    }

    #[test]
    fn reject_unsafe_paths_without_rewriting() {
        for path in [
            "",
            "/",
            "/file",
            "dir/",
            "a//b",
            ".",
            "a/./b",
            "..",
            "a/../b",
            "a..b",
            "a\\b",
            "a:/b",
            "a:stream",
            "a\0b",
            "a\nb",
            "a\tb",
            "a\u{7f}b",
            "a/%2e%2e/b",
            "a%2Fb",
            "a/.GiT/config",
            "git~1/HEAD",
            "x /a",
            " a",
            "a./b",
            "aux",
            "Con .txt",
            "dir/lPt1.bin",
            "a/\u{212a}.psd",
        ] {
            assert_eq!(validate_path(path), Err(InvalidPath), "{path:?}");
        }
        assert_eq!(validate_path("Art/Ship (2)-v1_final.psd"), Ok(()));
        assert_eq!(validate_path(".gitattributes"), Ok(()));
        assert_eq!(validate_path(&"x".repeat(256)), Err(InvalidPath));
        let deep = vec!["a"; MAX_PATH_DEPTH].join("/");
        assert_eq!(validate_path(&deep), Ok(()));
        assert_eq!(validate_path(&format!("{deep}/a")), Err(InvalidPath));
        let long = format!("a/{}", vec!["a".repeat(255); 16].join("/"));
        assert_eq!(long.len(), MAX_PATH_BYTES + 1);
        assert_eq!(validate_path(&long), Err(InvalidPath));
        assert_eq!(validate_path(&long[..MAX_PATH_BYTES]), Ok(()));
    }

    #[test]
    fn exclusive_across_actors_and_case_but_scoped_to_repository() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let owner = grant(&mut table, 1, 1, Writer);
        let other = grant(&mut table, 1, 2, Admin);
        let elsewhere = grant(&mut table, 2, 1, Admin);
        let lock = table.lock(owner, "Art/Car.psd", 42)?;
        assert_eq!(lock.path, "Art/Car.psd");
        assert_eq!(lock.locked_at_secs, 42);
        assert_eq!(lock.owner, owner.actor);
        for actor in [owner, other] {
            for path in ["Art/Car.psd", "art/CAR.PSD"] {
                assert_eq!(
                    table.lock(actor, path, 43),
                    Err(AlreadyLocked(lock.clone()))
                );
            }
        }
        assert_eq!(
            table.unlock(elsewhere, lock.id, true, 44, |_| unreachable!()),
            Err(NotFound)
        );
        let separate = table.lock(elsewhere, "art/car.psd", 43)?;
        assert_eq!(separate.id, lock.id);
        assert_eq!(
            table.unlock(owner, lock.id, false, 44, |_| unreachable!()),
            Ok(lock.clone())
        );
        let replacement = table.lock(other, "art/Car.psd", 45)?;
        assert!(replacement.id > lock.id);
        assert_eq!(
            table.unlock(owner, lock.id, false, 46, |_| unreachable!()),
            Err(NotFound)
        );
        assert_eq!(table.list(other, None, 1)?.locks, [replacement]);
        assert_eq!(table.list(elsewhere, None, 1)?.locks, [separate]);
        Ok(())
    }

    #[test]
    fn unlock_before_acquisition_preserves_lock_without_audit() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let owner = grant(&mut table, 1, 1, Writer);
        let admin = grant(&mut table, 1, 2, Admin);
        let lock = table.lock(owner, "a", 10)?;
        for (actor, force, error) in [
            (owner, false, InvalidTime),
            (admin, false, Denied),
            (admin, true, InvalidTime),
        ] {
            assert_eq!(
                table.unlock(actor, lock.id, force, 9, |_| unreachable!()),
                Err(error)
            );
        }
        assert_eq!(
            table.list(owner, None, 1)?.locks,
            std::slice::from_ref(&lock)
        );
        let mut audited = false;
        let removed = table.unlock(admin, lock.id, true, 10, |event| {
            assert_eq!(event.lock, &lock);
            assert_eq!(event.unlocked_at_secs, lock.locked_at_secs);
            audited = true;
            true
        })?;
        assert!(audited);
        assert_eq!(removed, lock);
        Ok(())
    }

    #[test]
    fn breaking_a_lock_requires_force_admin_and_audit_acknowledgement() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let owner = grant(&mut table, 1, 1, Writer);
        let peer = grant(&mut table, 1, 2, Writer);
        let admin = grant(&mut table, 1, 3, Admin);
        let lock = table.lock(owner, "a", 1)?;
        for (actor, force) in [(peer, false), (peer, true), (admin, false)] {
            assert_eq!(
                table.unlock(actor, lock.id, force, 2, |_| unreachable!()),
                Err(Denied)
            );
        }
        assert_eq!(
            table.unlock(admin, lock.id, true, 3, |_| false),
            Err(AuditFailed)
        );
        assert_eq!(
            table.list(owner, None, 1)?.locks,
            std::slice::from_ref(&lock)
        );
        let mut recorded = false;
        let removed = table.unlock(admin, lock.id, true, 4, |event| {
            assert_eq!(event.admin, admin);
            assert_eq!(event.lock, &lock);
            assert_eq!(event.unlocked_at_secs, 4);
            recorded = true;
            true
        })?;
        assert!(recorded);
        assert_eq!(removed, lock);
        assert_eq!(
            table.unlock(admin, lock.id, true, 5, |_| unreachable!()),
            Err(NotFound)
        );
        Ok(())
    }

    #[test]
    fn unknown_wrong_scope_and_stale_admin_are_denied() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let user = key(1, 1, 1);
        let wrong = AuthorityKey {
            scope: ResourceScope::User(user.actor),
            ..user
        };
        assert_eq!(table.observe_access(wrong, Admin), Err(Denied));
        assert_eq!(table.lock(user, "a", 0), Err(Denied));
        let owner = grant(&mut table, 1, 2, Writer);
        let lock = table.lock(owner, "a", 1)?;
        table.observe_access(user, Admin)?;
        assert_eq!(table.list(wrong, None, 1), Err(Denied));
        let newer = key(1, 1, 2);
        assert_eq!(table.verify(newer, None, 1), Err(Denied));
        table.observe_access(newer, Writer)?;
        assert_eq!(table.observe_access(newer, Admin), Err(StaleGrant));
        assert_eq!(table.observe_access(user, Admin), Err(StaleGrant));
        for actor in [user, newer] {
            assert_eq!(
                table.unlock(actor, lock.id, true, 2, |_| unreachable!()),
                Err(Denied)
            );
        }
        Ok(())
    }

    #[test]
    fn zero_generation_cannot_grant_or_revoke_access() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let zero = key(1, 1, 0);
        for role in [Writer, Admin, Revoked] {
            assert_eq!(table.observe_access(zero, role), Err(Denied));
        }
        assert!(table.grants.is_empty());
        let owner = grant(&mut table, 1, 1, Writer);
        let lock = table.lock(owner, "a", 1)?;
        assert_eq!(table.observe_access(zero, Revoked), Err(Denied));
        assert_eq!(table.lock(zero, "b", 2), Err(Denied));
        assert_eq!(table.list(zero, None, 1), Err(Denied));
        assert_eq!(table.verify(zero, None, 1), Err(Denied));
        assert_eq!(
            table.unlock(zero, lock.id, true, 2, |_| unreachable!()),
            Err(Denied)
        );
        assert_eq!(table.list(owner, None, 1)?.locks, [lock]);
        Ok(())
    }

    #[test]
    fn delayed_revoke_releases_only_its_owner_and_fences_replays() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let admin = key(1, 1, 5);
        table.observe_access(admin, Admin)?;
        let peer = grant(&mut table, 1, 2, Writer);
        let elsewhere = grant(&mut table, 2, 1, Writer);
        table.lock(admin, "a", 1)?;
        table.lock(admin, "b", 1)?;
        let retained = table.lock(peer, "c", 1)?;
        let separate = table.lock(elsewhere, "a", 1)?;
        assert_eq!(table.observe_access(key(1, 1, 3), Revoked), Ok(2));
        assert_eq!(table.observe_access(admin, Revoked), Ok(0));
        assert_eq!(table.observe_access(admin, Admin), Err(StaleGrant));
        assert_eq!(table.lock(admin, "a", 2), Err(Denied));
        assert_eq!(table.list(admin, None, 10), Err(Denied));
        assert_eq!(table.verify(admin, None, 10), Err(Denied));
        assert_eq!(
            table.unlock(admin, retained.id, true, 2, |_| unreachable!()),
            Err(Denied)
        );
        assert_eq!(table.list(peer, None, 10)?.locks, [retained]);
        assert_eq!(table.list(elsewhere, None, 10)?.locks, [separate]);
        table.lock(peer, "A", 2)?;
        let restored = key(1, 1, 6);
        table.observe_access(restored, Writer)?;
        assert_eq!(table.lock(admin, "b", 3), Err(Denied));
        table.lock(restored, "b", 3)?;
        Ok(())
    }

    #[test]
    fn stable_pages_across_deletions_and_new_locks() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let me = grant(&mut table, 1, 1, Writer);
        let peer = grant(&mut table, 1, 2, Writer);
        let elsewhere = grant(&mut table, 2, 1, Writer);
        assert_eq!(
            table.list(me, None, 1)?,
            LockPage {
                locks: vec![],
                next_cursor: None
            }
        );
        let a = table.lock(me, "z", 5)?;
        table.lock(elsewhere, "ignored", 5)?;
        let b = table.lock(peer, "a", 5)?;
        let c = table.lock(me, "c", 5)?;
        assert_eq!((a.id, b.id, c.id), (1, 2, 3));
        assert_eq!(
            table.list(elsewhere, Some("2:1:1:1:3"), 1),
            Err(InvalidCursor)
        );
        let first = table.list(me, None, 2)?;
        table.lock(elsewhere, "unrelated", 5)?;
        assert_eq!(first, table.list(me, None, 2)?);
        assert_eq!(first.locks, [a.clone(), b.clone()]);
        let split = table.verify(me, None, 2)?;
        assert_eq!(split.ours, [a]);
        assert_eq!(split.theirs, std::slice::from_ref(&b));
        assert_eq!(first.next_cursor, split.next_cursor);
        let token = first.next_cursor.as_deref().unwrap();
        for actor in [peer, elsewhere] {
            assert_eq!(table.list(actor, Some(token), 1), Err(InvalidCursor));
        }
        table.unlock(peer, b.id, false, 6, |_| unreachable!())?;
        table.lock(peer, "a", 7)?;
        let last = table.verify(me, Some(token), 1)?;
        assert_eq!(last.ours, [c]);
        assert!(last.theirs.is_empty());
        assert_eq!(last.next_cursor, None);
        let newer = key(1, 1, 2);
        table.observe_access(newer, Writer)?;
        assert_eq!(table.list(newer, Some(token), 1), Err(InvalidCursor));
        Ok(())
    }

    #[test]
    fn reject_malformed_or_unbounded_paging() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let me = grant(&mut table, 1, 1, Writer);
        table.lock(me, "a", 1)?;
        table.lock(me, "b", 1)?;
        for limit in [0, MAX_PAGE_SIZE + 1, usize::MAX] {
            assert_eq!(table.list(me, None, limit), Err(InvalidLimit));
        }
        for token in [
            "",
            "junk",
            "1:1:1:0:2",
            "1:1:1:+1:2",
            "1:1:1:01:2",
            "1:1:1:1:2:3",
            "1:1:1:1:1",
            "1:1:1:2:1",
            "1:1:1:1:3",
            "1:1:1:1:18446744073709551616",
            &"1".repeat(105),
        ] {
            assert_eq!(table.list(me, Some(token), 1), Err(InvalidCursor));
        }
        Ok(())
    }

    #[test]
    fn owner_repository_and_global_caps_recover_on_release() -> Result<(), LockError> {
        let mut table = LockTable::default();
        for repo in 1..=MAX_LOCKS / MAX_REPO_LOCKS {
            for actor in 1..=MAX_REPO_LOCKS / MAX_OWNER_LOCKS {
                let user = grant(&mut table, repo as i64, actor as i64, Writer);
                for i in 0..MAX_OWNER_LOCKS {
                    table.lock(user, &format!("{actor}/{i}"), 1)?;
                }
                assert_eq!(table.lock(user, "extra", 1), Err(LimitExceeded));
            }
            let extra = grant(&mut table, repo as i64, 100, Writer);
            assert_eq!(table.lock(extra, "extra", 1), Err(LimitExceeded));
        }
        let another = grant(&mut table, 100, 1, Writer);
        assert_eq!(table.lock(another, "a", 1), Err(LimitExceeded));
        let owner = key(1, 1, 1);
        table.unlock(owner, 1, false, 2, |_| unreachable!())?;
        table.lock(owner, "extra", 3)?;
        assert_eq!(table.observe_access(owner, Revoked), Ok(MAX_OWNER_LOCKS));
        table.lock(another, "a", 4)?;
        Ok(())
    }

    #[test]
    fn grant_capacity_and_id_exhaustion_fail_closed() -> Result<(), LockError> {
        let mut table = LockTable::default();
        let owner = grant(&mut table, 1, 1, Writer);
        let other = grant(&mut table, 2, 2, Writer);
        for actor in 3..=MAX_GRANTS {
            grant(&mut table, 1, actor as i64, Writer);
        }
        let extra = key(2, 1, 1);
        assert_eq!(table.observe_access(extra, Admin), Err(LimitExceeded));
        table.last_id.insert(repository(owner)?, u64::MAX - 1);
        let lock = table.lock(owner, "last", 1)?;
        assert_eq!(lock.id, u64::MAX);
        assert_eq!(table.lock(owner, "overflow", 1), Err(LimitExceeded));
        assert_eq!(table.lock(other, "first", 1)?.id, 1);
        assert_eq!(table.list(owner, None, 2)?.locks, [lock]);
        assert_eq!(table.observe_access(owner, Revoked), Ok(1));
        assert_eq!(table.observe_access(extra, Admin), Err(LimitExceeded));
        Ok(())
    }
}
