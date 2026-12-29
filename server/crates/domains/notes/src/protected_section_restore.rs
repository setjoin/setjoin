//! In-memory protected history (E10). Keep one gate per verified section grant
//! and session, and one history per tenant and page. Supply fresh authorization
//! after Notes admission and monotonic time from the password gate's clock.
//! Never accept grants from a request or cache the projected content.
#![forbid(unsafe_code)]

use crate::conflict_merge_plan::PageScope;
use crate::recovery::{
    Comparison, LiveAccess, PageHistory, PageView, Protection, RecoveryError, Revision, Role,
};
use crate::section_password_lock::{Activity, LockError, PasswordVerifier, SectionPasswordLock};
use std::sync::Arc;
use std::time::Duration;

/// Trusted history stays behind the guard even when multiple sessions share it.
pub struct ProtectedPage {
    scope: PageScope,
    history: PageHistory,
}

impl ProtectedPage {
    /// Load one trusted, ordered revision stream for this exact page.
    pub fn load(scope: PageScope, revisions: Vec<Revision>) -> Result<Self, RecoveryError> {
        if scope.tenant_id <= 0 {
            return Err(RecoveryError::InvalidHistory);
        }
        Ok(Self {
            scope,
            history: PageHistory::load(scope.key, revisions)?,
        })
    }
}

#[derive(Clone, Copy)]
pub struct SectionGrant {
    pub tenant_id: i64,
    pub owner: i64,
    pub section: [u8; 16],
    pub actor: i64,
    /// Rotate on revocation or replacement, even for an identical role.
    pub generation: i64,
}

/// Allocation identity gives each unlock a distinct epoch across gates and
/// reopens. An outstanding handle keeps its old identity from being reused.
pub struct UnlockHandle(Arc<()>);

pub struct Access<'a> {
    pub handle: &'a UnlockHandle,
    pub now: Duration,
    pub activity: Activity,
    pub tenant_id: i64,
    pub grant_generation: i64,
    /// Independent, current decision for the verified actor and target page.
    pub live: LiveAccess,
}

pub struct ProtectedSection<V> {
    grant: SectionGrant,
    gate: SectionPasswordLock<V>,
    epoch: Option<Arc<()>>,
}

impl<V: PasswordVerifier> ProtectedSection<V> {
    pub fn new(grant: SectionGrant, idle_ttl: Duration, verifier: V) -> Result<Self, LockError> {
        if grant.tenant_id <= 0 || grant.generation <= 0 {
            return Err(LockError::InvalidConfiguration);
        }
        let gate =
            SectionPasswordLock::new(grant.owner, grant.section, grant.actor, idle_ttl, verifier)?;
        Ok(Self {
            grant,
            gate,
            epoch: None,
        })
    }

    /// Even a failed replacement attempt invalidates the previous handle.
    pub fn unlock(&mut self, now: Duration, candidate: &[u8]) -> Result<UnlockHandle, LockError> {
        self.epoch = None;
        self.gate.unlock(now, candidate)?;
        let epoch = Arc::new(());
        self.epoch = Some(Arc::clone(&epoch));
        Ok(UnlockHandle(epoch))
    }

    pub fn lock(&mut self) {
        self.epoch = None;
        self.gate.lock();
    }

    /// Polling advances the idle clock without renewing the unlock.
    pub fn is_locked(&mut self, now: Duration) -> bool {
        if self.gate.is_locked(now) {
            self.epoch = None;
        }
        self.epoch.is_none()
    }

    /// Terminal for this grant. Call on session loss or credential change.
    pub fn revoke(&mut self) {
        self.epoch = None;
        self.gate.revoke();
    }

    fn with_access<T>(
        &mut self,
        scope: PageScope,
        access: Access<'_>,
        operation: impl FnOnce(&LiveAccess) -> Result<T, RecoveryError>,
    ) -> Result<T, RecoveryError> {
        let live = access.live;
        if self.is_locked(access.now)
            || access.tenant_id != self.grant.tenant_id
            || scope.tenant_id != access.tenant_id
            || scope.key != live.key
            || live.actor != self.grant.actor
            || live.key.owner != self.grant.owner
            || live.key.section != self.grant.section
            || !self
                .epoch
                .as_ref()
                .is_some_and(|epoch| Arc::ptr_eq(epoch, &access.handle.0))
        {
            return Err(RecoveryError::Unavailable);
        }
        if access.grant_generation != self.grant.generation {
            self.revoke();
            return Err(RecoveryError::Unavailable);
        }
        // The password gate supplies its own lock decision. A separate live
        // denial must win before the gate replaces that field.
        if live.protection != Protection::UnlockedFor(live.actor) {
            self.lock();
            return Err(RecoveryError::Unavailable);
        }
        self.gate
            .with_unlocked(access.now, live, access.activity, operation)
    }

    /// Project only during this operation. A retained deletion is readable
    /// through explicit version history under the same checks as a diff.
    pub fn read_version<T>(
        &mut self,
        page: &ProtectedPage,
        access: Access<'_>,
        revision: i64,
        project: impl FnOnce(PageView<'_>) -> T,
    ) -> Result<T, RecoveryError> {
        self.diff_versions(page, access, revision, revision, |pair| {
            project(pair.before)
        })
    }

    /// Both endpoints and the current head must be readable before projection.
    pub fn diff_versions<T>(
        &mut self,
        page: &ProtectedPage,
        access: Access<'_>,
        before: i64,
        after: i64,
        project: impl FnOnce(Comparison<'_>) -> T,
    ) -> Result<T, RecoveryError> {
        self.with_access(page.scope, access, |live| {
            let pair = page.history.compare(live, before, after)?;
            Ok(project(pair))
        })
    }

    /// Append with current grants only. The history enforces source and head
    /// edit rights, policy, mail access and the optimistic revision check.
    pub fn restore_version(
        &mut self,
        page: &mut ProtectedPage,
        access: Access<'_>,
        expected_head: i64,
        source: i64,
    ) -> Result<i64, RecoveryError> {
        self.restore_selection(page, access, Some((expected_head, source)))
    }

    pub(crate) fn restore_selection(
        &mut self,
        page: &mut ProtectedPage,
        access: Access<'_>,
        selection: Option<(i64, i64)>,
    ) -> Result<i64, RecoveryError> {
        self.with_access(page.scope, access, |live| {
            let (expected_head, source) = selection.ok_or(RecoveryError::Unavailable)?;
            if live.actor != live.key.owner && live.grants.get(&live.actor) != Some(&Role::Editor) {
                return Err(RecoveryError::Forbidden);
            }
            page.history.restore(live, expected_head, source)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{Grants, PageId, PageKey, Policy};
    use serde_json::json;
    use RecoveryError::Unavailable;

    const GRANT: SectionGrant = SectionGrant {
        tenant_id: 7,
        owner: 11,
        section: [2; 16],
        actor: 22,
        generation: 8,
    };
    const SCOPE: PageScope = PageScope {
        tenant_id: GRANT.tenant_id,
        key: PageKey {
            owner: GRANT.owner,
            section: GRANT.section,
            page: PageId::SharedCopy([3; 16]),
        },
    };
    const TTL: Duration = Duration::from_secs(10);

    struct Verifier;

    impl PasswordVerifier for Verifier {
        fn verify_constant_time(&self, candidate: &[u8]) -> bool {
            matches!(candidate, [1])
        }
    }

    fn session() -> (ProtectedSection<Verifier>, UnlockHandle) {
        let mut section = ProtectedSection::new(GRANT, TTL, Verifier).unwrap();
        let handle = section.unlock(Duration::ZERO, &[1]).unwrap();
        (section, handle)
    }

    fn access(handle: &UnlockHandle, seconds: u64) -> Access<'_> {
        Access {
            handle,
            now: Duration::from_secs(seconds),
            activity: Activity::User,
            tenant_id: GRANT.tenant_id,
            grant_generation: GRANT.generation,
            live: LiveAccess {
                key: SCOPE.key,
                actor: GRANT.actor,
                protection: Protection::UnlockedFor(GRANT.actor),
                grants: Grants::from([(GRANT.actor, Role::Editor)]),
                policy: Policy::Clear,
                readable_mail: Default::default(),
            },
        }
    }

    fn version(number: i64, text: &str) -> Revision {
        Revision {
            number,
            deleted: false,
            grants: Grants::from([(GRANT.actor, Role::Editor)]),
            policy: Policy::Clear,
            title: format!("Protected {number}"),
            body: json!({"type": "doc", "content": [{
                "type": "paragraph", "content": [{"type": "text", "text": text}]
            }]}),
            attachments: vec![],
            mail_refs: vec![],
        }
    }

    fn page() -> ProtectedPage {
        ProtectedPage::load(SCOPE, vec![version(2, "Secret draft"), version(5, "Newer")]).unwrap()
    }

    fn assert_denied(
        section: &mut ProtectedSection<Verifier>,
        page: &mut ProtectedPage,
        handle: &UnlockHandle,
        seconds: u64,
    ) {
        let current = || access(handle, seconds);
        let mut projected = false;
        let denied = section.read_version(page, current(), 2, |_| projected = true);
        assert_eq!(denied, Err(Unavailable));
        assert_eq!(
            section.diff_versions(page, current(), 2, 5, |_| projected = true),
            Err(Unavailable)
        );
        assert!(!projected);
        assert_eq!(
            section.restore_version(page, current(), 5, 2),
            Err(Unavailable)
        );
        assert_eq!(format!("{denied:?}"), "Err(Unavailable)");
    }

    #[test]
    fn missing_tenant_or_grant_generation_fails_closed() {
        for grant in [
            SectionGrant {
                tenant_id: 0,
                ..GRANT
            },
            SectionGrant {
                generation: 0,
                ..GRANT
            },
        ] {
            assert!(matches!(
                ProtectedSection::new(grant, TTL, Verifier),
                Err(LockError::InvalidConfiguration)
            ));
        }
        let scope = PageScope {
            tenant_id: 0,
            ..SCOPE
        };
        assert!(matches!(
            ProtectedPage::load(scope, vec![version(1, "Draft")]),
            Err(RecoveryError::InvalidHistory)
        ));
    }

    #[test]
    fn restore_appends_and_preserves_both_versions() {
        let (mut section, handle) = session();
        let mut page = page();
        let current = || access(&handle, 1);
        assert_eq!(
            section.read_version(&page, current(), 2, |v| v.preview),
            Ok("Secret draft".to_owned())
        );
        assert_eq!(
            section.diff_versions(&page, current(), 2, 5, |d| d.content_changed()),
            Ok(true)
        );
        assert_eq!(
            section.restore_version(&mut page, current(), 4, 2),
            Err(RecoveryError::StaleRevision)
        );
        assert_eq!(section.restore_version(&mut page, current(), 5, 2), Ok(6));
        assert_eq!(
            section.diff_versions(&page, current(), 2, 6, |d| {
                (d.content_changed(), d.after.restored_from)
            }),
            Ok((false, Some(2)))
        );
        assert_eq!(
            section.read_version(&page, current(), 5, |v| v.preview),
            Ok("Newer".to_owned())
        );
    }

    #[test]
    fn exact_idle_deadline_and_reunlock_invalidate_old_handles() {
        let (mut section, old) = session();
        let mut page = page();
        let mut background = access(&old, 9);
        background.activity = Activity::Background;
        assert_eq!(section.read_version(&page, background, 2, |_| ()), Ok(()));
        assert_denied(&mut section, &mut page, &old, 10);
        let fresh = section.unlock(TTL, &[1]).unwrap();
        assert_denied(&mut section, &mut page, &old, 10);
        assert_eq!(
            section.restore_version(&mut page, access(&fresh, 10), 5, 2),
            Ok(6)
        );
    }

    #[test]
    fn clock_rollback_relocks_even_after_successful_user_activity() {
        let (mut section, handle) = session();
        let mut page = page();
        assert_eq!(
            section.read_version(&page, access(&handle, 9), 2, |_| ()),
            Ok(())
        );
        assert!(!section.is_locked(TTL));
        assert_denied(&mut section, &mut page, &handle, 9);
        assert_denied(&mut section, &mut page, &handle, 10);
    }

    #[test]
    fn handles_cannot_cross_sessions_or_survive_manual_lock_or_failed_unlock() {
        let (mut section, first) = session();
        let (_, foreign) = session();
        let mut page = page();
        assert_denied(&mut section, &mut page, &foreign, 0);
        section.lock();
        assert_denied(&mut section, &mut page, &first, 0);
        let second = section.unlock(Duration::ZERO, &[1]).unwrap();
        assert_denied(&mut section, &mut page, &first, 0);
        assert!(matches!(
            section.unlock(Duration::ZERO, &[2]),
            Err(LockError::Denied)
        ));
        assert_denied(&mut section, &mut page, &second, 0);
    }

    #[test]
    fn wrong_tenant_actor_owner_section_page_or_copy_kind_never_projects() {
        let (mut section, handle) = session();
        let mut page = page();
        let current = || access(&handle, 9);
        let mut tenant = current();
        tenant.tenant_id += 1;
        let mut actor = current();
        actor.live.actor = GRANT.owner;
        actor.live.protection = Protection::UnlockedFor(GRANT.owner);
        let mut owner = current();
        owner.live.key.owner += 1;
        let mut other_section = current();
        other_section.live.key.section = [4; 16];
        let mut other_page = current();
        other_page.live.key.page = PageId::SharedCopy([4; 16]);
        let mut original = current();
        original.live.key.page = PageId::PrivateOriginal([3; 16]);
        for wrong in [tenant, actor, owner, other_section, other_page, original] {
            assert_eq!(
                section.read_version(&page, wrong, 2, |_| ()),
                Err(Unavailable)
            );
        }
        let foreign = PageScope {
            tenant_id: GRANT.tenant_id + 1,
            ..SCOPE
        };
        let mut foreign_page = ProtectedPage::load(foreign, vec![version(2, "Other")]).unwrap();
        assert_denied(&mut section, &mut foreign_page, &handle, 9);
        // Denied calls did not renew the original idle deadline.
        assert_denied(&mut section, &mut page, &handle, 10);
    }

    #[test]
    fn external_lock_or_grant_loss_requires_a_fresh_unlock() {
        let mut page = page();
        for protection in [
            Protection::Open,
            Protection::Locked,
            Protection::UnlockedFor(GRANT.owner),
        ] {
            let (mut section, handle) = session();
            let mut request = access(&handle, 1);
            request.live.protection = protection;
            assert_eq!(
                section.read_version(&page, request, 2, |_| ()),
                Err(Unavailable)
            );
            assert_denied(&mut section, &mut page, &handle, 1);
        }
        let (mut section, handle) = session();
        let mut revoked = access(&handle, 1);
        revoked.live.grants.clear();
        assert_eq!(
            section.restore_version(&mut page, revoked, 5, 2),
            Err(Unavailable)
        );
        assert_denied(&mut section, &mut page, &handle, 1);
    }

    #[test]
    fn identical_regrant_cannot_replay_an_earlier_generation() {
        let (mut section, handle) = session();
        let mut page = page();
        let mut replaced = access(&handle, 1);
        replaced.grant_generation += 1;
        assert_eq!(
            section.diff_versions(&page, replaced, 2, 5, |_| ()),
            Err(Unavailable)
        );
        assert_denied(&mut section, &mut page, &handle, 1);
        assert!(matches!(section.unlock(TTL, &[1]), Err(LockError::Revoked)));
    }

    #[test]
    fn both_diff_endpoints_need_historical_access() {
        let (mut section, handle) = session();
        let mut old = version(2, "Restricted");
        old.grants.clear();
        let mut page = ProtectedPage::load(SCOPE, vec![old, version(5, "Visible")]).unwrap();
        assert_denied(&mut section, &mut page, &handle, 1);
        assert_eq!(
            section.diff_versions(&page, access(&handle, 1), 5, 2, |_| ()),
            Err(Unavailable)
        );
        assert_eq!(
            section.read_version(&page, access(&handle, 1), 5, |_| ()),
            Ok(())
        );
    }

    #[test]
    fn current_downgrade_and_hold_prevent_restore_without_mutating_history() {
        let (mut section, handle) = session();
        let mut page = page();
        let mut reader = access(&handle, 1);
        reader.live.grants.insert(GRANT.actor, Role::Reader);
        assert_eq!(
            section.restore_version(&mut page, reader, 5, 2),
            Err(RecoveryError::Forbidden)
        );
        let mut held = access(&handle, 1);
        held.live.policy = Policy::LegalHold;
        assert_eq!(
            section.restore_version(&mut page, held, 5, 2),
            Err(RecoveryError::PolicyBlocked(Policy::LegalHold))
        );
        assert_eq!(
            section.restore_version(&mut page, access(&handle, 1), 5, 2),
            Ok(6)
        );
    }
}
