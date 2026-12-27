//! In-memory password gate for one verified actor's grant to a protected section.
//! Keep the same instance across attempts. Revoke it on grant or session loss.
//! Supply monotonic elapsed time from one trusted origin and fresh page grants
//! on every projection. Never cache a projection or persist unlocked search data.
//! This gate stores neither page data nor candidate passwords.
#![forbid(unsafe_code)]

use crate::notes_workspace_facade::{MAX_GRANTS, MAX_MAIL_REFS};
use crate::recovery::{LiveAccess, Protection, RecoveryError};
use std::time::Duration;

pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_IDLE_TTL: Duration = Duration::from_secs(86_400);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Bind the verifier to the section's credential at construction. Implementations
/// must use a constant-time comparison, return false on any verification error,
/// and never log or retain the candidate. There is no fallback verifier.
pub trait PasswordVerifier {
    fn verify_constant_time(&self, candidate: &[u8]) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockError {
    InvalidConfiguration,
    Denied,
    RetryAfter(Duration),
    InvalidTime,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    /// Only a successful, explicit user operation resets the idle deadline.
    User,
    /// Includes automatic previews, search indexing and cache refreshes.
    Background,
}

enum State {
    Locked,
    Backoff { until: Duration, delay: Duration },
    Unlocked { expires: Duration },
    Revoked,
}

pub struct SectionPasswordLock<V> {
    owner: i64,
    section: [u8; 16],
    actor: i64,
    idle_ttl: Duration,
    verifier: V,
    last_seen: Duration,
    state: State,
}

impl<V: PasswordVerifier> SectionPasswordLock<V> {
    pub fn new(
        owner: i64,
        section: [u8; 16],
        actor: i64,
        idle_ttl: Duration,
        verifier: V,
    ) -> Result<Self, LockError> {
        if owner <= 0
            || section == [0; 16]
            || actor <= 0
            || idle_ttl.is_zero()
            || idle_ttl > MAX_IDLE_TTL
        {
            return Err(LockError::InvalidConfiguration);
        }
        Ok(Self {
            owner,
            section,
            actor,
            idle_ttl,
            verifier,
            last_seen: Duration::ZERO,
            state: State::Locked,
        })
    }

    /// Manual lock never clears a pending penalty or reactivates a revoked grant.
    pub fn lock(&mut self) {
        if matches!(self.state, State::Unlocked { .. }) {
            self.state = State::Locked;
        }
    }

    /// Terminal for this grant. A new grant must start locked.
    pub fn revoke(&mut self) {
        self.state = State::Revoked;
    }

    fn advance(&mut self, now: Duration) -> Result<(), LockError> {
        if matches!(self.state, State::Revoked) {
            return Err(LockError::Revoked);
        }
        if now < self.last_seen {
            self.lock();
            return Err(LockError::InvalidTime);
        }
        self.last_seen = now;
        if matches!(self.state, State::Unlocked { expires } if now >= expires) {
            self.lock();
        }
        Ok(())
    }

    fn deadline(&mut self, delay: Duration) -> Result<Duration, LockError> {
        self.last_seen.checked_add(delay).ok_or_else(|| {
            self.revoke();
            LockError::InvalidTime
        })
    }

    /// Polling cannot extend the idle window.
    pub fn is_locked(&mut self, now: Duration) -> bool {
        self.advance(now).is_err() || !matches!(self.state, State::Unlocked { .. })
    }

    /// A fresh attempt replaces any previous unlock. Charge the penalty before
    /// verification and reset it only on success. Early retries skip verification.
    pub fn unlock(&mut self, now: Duration, candidate: &[u8]) -> Result<(), LockError> {
        self.advance(now)?;
        let delay = match self.state {
            State::Backoff { until, delay } => {
                if now < until {
                    return Err(LockError::RetryAfter(until.saturating_sub(now)));
                }
                delay.saturating_mul(2).min(MAX_BACKOFF)
            }
            State::Locked | State::Unlocked { .. } => INITIAL_BACKOFF,
            State::Revoked => return Err(LockError::Revoked),
        };
        let until = self.deadline(delay)?;
        self.state = State::Backoff { until, delay };
        if !(1..=MAX_PASSWORD_BYTES).contains(&candidate.len())
            || !self.verifier.verify_constant_time(candidate)
        {
            return Err(LockError::Denied);
        }
        let expires = self.deadline(self.idle_ttl)?;
        self.state = State::Unlocked { expires };
        Ok(())
    }

    /// Gate page reads, cache hits and index construction before resolving any
    /// content. The operation must still enforce page and source permissions
    /// through PageHistory or NotesWorkspace. Discard the incoming lock decision.
    pub fn with_unlocked<T>(
        &mut self,
        now: Duration,
        mut access: LiveAccess,
        activity: Activity,
        operation: impl FnOnce(&LiveAccess) -> Result<T, RecoveryError>,
    ) -> Result<T, RecoveryError> {
        if self.is_locked(now)
            || access.actor != self.actor
            || access.key.owner != self.owner
            || access.key.section != self.section
        {
            return Err(RecoveryError::Unavailable);
        }
        // Incomplete or missing grants for this scope must not leave an old
        // unlock available when the caller subsequently loads a fresh snapshot.
        if access.grants.len() > MAX_GRANTS
            || access.readable_mail.len() > MAX_MAIL_REFS
            || (self.actor != self.owner && !access.grants.contains_key(&self.actor))
        {
            self.lock();
            return Err(RecoveryError::Unavailable);
        }
        let renewal = match activity {
            Activity::Background => None,
            Activity::User => Some(
                self.deadline(self.idle_ttl)
                    .map_err(|_| RecoveryError::Unavailable)?,
            ),
        };
        access.protection = Protection::UnlockedFor(self.actor);
        let result = operation(&access)?;
        if let Some(expires) = renewal {
            self.state = State::Unlocked { expires };
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{Grants, PageHistory, PageId, PageKey, Policy, Revision, Role};
    use crate::search_tokenizer::SharedIndexDoc;
    use serde_json::json;
    use std::cell::Cell;

    const OWNER: i64 = 11;
    const ACTOR: i64 = 22;
    const SECTION: [u8; 16] = [3; 16];
    const TTL: Duration = Duration::from_secs(10);

    #[derive(Default)]
    struct Verifier {
        calls: Cell<usize>,
        accept: bool,
    }

    impl PasswordVerifier for Verifier {
        fn verify_constant_time(&self, _: &[u8]) -> bool {
            self.calls.set(self.calls.get() + 1);
            self.accept
        }
    }

    fn gate() -> SectionPasswordLock<Verifier> {
        let verifier = Verifier {
            accept: true,
            ..Verifier::default()
        };
        SectionPasswordLock::new(OWNER, SECTION, ACTOR, TTL, verifier).unwrap()
    }

    fn access() -> LiveAccess {
        LiveAccess {
            key: PageKey {
                owner: OWNER,
                section: SECTION,
                page: PageId::SharedCopy([4; 16]),
            },
            actor: ACTOR,
            protection: Protection::Open,
            grants: Grants::from([(ACTOR, Role::Reader)]),
            policy: Policy::Clear,
            readable_mail: Default::default(),
        }
    }

    #[test]
    fn rejects_invalid_scope_and_ttl() {
        for (owner, section, actor, ttl) in [
            (0, SECTION, ACTOR, TTL),
            (OWNER, [0; 16], ACTOR, TTL),
            (OWNER, SECTION, -1, TTL),
            (OWNER, SECTION, ACTOR, Duration::ZERO),
            (
                OWNER,
                SECTION,
                ACTOR,
                MAX_IDLE_TTL + Duration::from_nanos(1),
            ),
        ] {
            assert!(matches!(
                SectionPasswordLock::new(owner, section, actor, ttl, Verifier::default()),
                Err(LockError::InvalidConfiguration)
            ));
        }
    }

    #[test]
    fn exponential_penalty_survives_relocking_and_early_retries() {
        let mut lock = gate();
        lock.verifier.accept = false;
        let mut now = Duration::ZERO;
        for (index, seconds) in [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]
            .into_iter()
            .enumerate()
        {
            assert_eq!(lock.unlock(now, b"x"), Err(LockError::Denied));
            lock.lock();
            assert_eq!(
                lock.unlock(now, b"x"),
                Err(LockError::RetryAfter(Duration::from_secs(seconds)))
            );
            now += Duration::from_secs(seconds);
            let tick = Duration::from_nanos(1);
            assert!(lock.is_locked(now - tick));
            assert_eq!(
                lock.unlock(now - tick, b"x"),
                Err(LockError::RetryAfter(tick))
            );
            assert_eq!(lock.verifier.calls.get(), index + 1);
        }
        lock.verifier.accept = true;
        assert_eq!(lock.unlock(now, b"x"), Ok(()));
        lock.verifier.accept = false;
        assert_eq!(lock.unlock(now, b"x"), Err(LockError::Denied));
        assert!(lock.is_locked(now));
        assert_eq!(
            lock.unlock(now, b"x"),
            Err(LockError::RetryAfter(Duration::from_secs(1)))
        );
    }

    #[test]
    fn malformed_candidates_never_reach_the_verifier() {
        let mut lock = gate();
        assert_eq!(
            lock.unlock(Duration::from_secs(0), &[]),
            Err(LockError::Denied)
        );
        assert_eq!(
            lock.unlock(Duration::from_secs(1), &[0; MAX_PASSWORD_BYTES + 1]),
            Err(LockError::Denied)
        );
        assert_eq!(lock.verifier.calls.get(), 0);
        assert_eq!(
            lock.unlock(Duration::from_secs(3), &[0; MAX_PASSWORD_BYTES]),
            Ok(())
        );
        assert_eq!(lock.verifier.calls.get(), 1);
    }

    #[test]
    fn only_successful_user_activity_renews_before_expiry() {
        let mut lock = gate();
        lock.unlock(Duration::from_secs(0), b"x").unwrap();
        lock.with_unlocked(Duration::from_secs(9), access(), Activity::User, |live| {
            assert_eq!(live.protection, Protection::UnlockedFor(ACTOR));
            Ok(())
        })
        .unwrap();
        assert!(!lock.is_locked(Duration::from_secs(12)));
        lock.with_unlocked(
            Duration::from_secs(16),
            access(),
            Activity::Background,
            |_| Ok(()),
        )
        .unwrap();
        let failed = lock.with_unlocked(Duration::from_secs(18), access(), Activity::User, |_| {
            Err::<(), _>(RecoveryError::Forbidden)
        });
        assert_eq!(failed, Err(RecoveryError::Forbidden));
        assert_eq!(
            lock.with_unlocked(
                Duration::from_secs(19),
                access(),
                Activity::User,
                |_| Ok(())
            ),
            Err(RecoveryError::Unavailable)
        );
        assert!(lock.is_locked(Duration::from_secs(19)));
    }

    #[test]
    fn locked_sections_never_resolve_cached_content_or_build_search_tokens() {
        let live = access();
        let revision = Revision {
            number: 1,
            deleted: false,
            grants: live.grants,
            policy: Policy::Clear,
            title: "Title".into(),
            body: json!({"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"Draft"}]}]}),
            attachments: vec![[5; 16]],
            mail_refs: vec![],
        };
        let history = PageHistory::load(live.key, vec![revision]).unwrap();
        let calls = Cell::new(0);
        let project = |live: &LiveAccess| {
            calls.set(calls.get() + 1);
            let page = history.cached(live, 1)?;
            assert_eq!(page.preview, "Draft");
            assert_eq!(page.attachments, &[[5; 16]]);
            Ok(SharedIndexDoc::from_page(page.title, page.search_text))
        };
        let mut lock = gate();
        let read = |lock: &mut SectionPasswordLock<Verifier>, now| {
            lock.with_unlocked(now, access(), Activity::Background, project)
        };
        assert!(matches!(
            read(&mut lock, Duration::from_secs(0)),
            Err(RecoveryError::Unavailable)
        ));
        lock.unlock(Duration::from_secs(0), b"x").unwrap();
        assert_eq!(
            read(&mut lock, Duration::from_secs(9)).unwrap().tokens(),
            &["title", "draft"]
        );
        assert!(read(&mut lock, TTL).is_err());
        lock.unlock(TTL, b"x").unwrap();
        lock.lock();
        assert!(read(&mut lock, TTL).is_err());
        lock.unlock(TTL, b"x").unwrap();
        lock.revoke();
        lock.lock();
        assert!(read(&mut lock, TTL).is_err());
        assert_eq!(lock.unlock(TTL, b"x"), Err(LockError::Revoked));
        assert_eq!(lock.verifier.calls.get(), 3);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn wrong_scope_never_runs_the_projection_or_refreshes_idle_time() {
        let mut lock = gate();
        lock.unlock(Duration::from_secs(0), b"x").unwrap();
        let mut other_owner = access();
        other_owner.key.owner = 99;
        let mut other_actor = access();
        other_actor.actor = OWNER;
        let mut other_section = access();
        other_section.key.section = [9; 16];
        for live in [other_owner, other_actor, other_section] {
            assert_eq!(
                lock.with_unlocked(Duration::from_secs(9), live, Activity::User, |_| Ok(())),
                Err(RecoveryError::Unavailable)
            );
        }
        assert!(lock.is_locked(TTL));
    }

    #[test]
    fn missing_or_oversized_grants_require_a_fresh_unlock() {
        let mut removed = access();
        removed.grants.clear();
        let mut oversized = access();
        oversized
            .grants
            .extend((1..=MAX_GRANTS + 1).map(|id| (id as i64, Role::Reader)));
        let mut too_many_refs = access();
        too_many_refs
            .readable_mail
            .extend((0..=MAX_MAIL_REFS).map(|id| (id as u128).to_be_bytes()));
        let mut lock = gate();
        for live in [removed, oversized, too_many_refs] {
            lock.unlock(Duration::ZERO, b"x").unwrap();
            for snapshot in [live, access()] {
                assert_eq!(
                    lock.with_unlocked(Duration::ZERO, snapshot, Activity::User, |_| Ok(())),
                    Err(RecoveryError::Unavailable)
                );
            }
        }
    }

    #[test]
    fn time_regression_closes_access_and_cannot_bypass_backoff() {
        let mut lock = gate();
        lock.unlock(Duration::from_secs(5), b"x").unwrap();
        assert!(!lock.is_locked(Duration::from_secs(8)));
        assert!(lock.is_locked(Duration::from_secs(7)));
        assert!(lock.is_locked(Duration::from_secs(8)));
        lock.verifier.accept = false;
        assert_eq!(
            lock.unlock(Duration::from_secs(9), b"x"),
            Err(LockError::Denied)
        );
        assert_eq!(
            lock.unlock(Duration::from_secs(8), b"x"),
            Err(LockError::InvalidTime)
        );
        assert_eq!(
            lock.unlock(Duration::from_secs(9), b"x"),
            Err(LockError::RetryAfter(Duration::from_secs(1)))
        );
        assert_eq!(lock.verifier.calls.get(), 2);
    }

    #[test]
    fn unrepresentable_deadlines_fail_closed() {
        let mut lock = gate();
        assert_eq!(
            lock.unlock(Duration::MAX, b"x"),
            Err(LockError::InvalidTime)
        );
        assert_eq!(lock.verifier.calls.get(), 0);
        assert!(lock.is_locked(Duration::MAX));
        let mut lock = gate();
        let now = Duration::MAX - Duration::from_secs(1);
        assert_eq!(lock.unlock(now, b"x"), Err(LockError::InvalidTime));
        assert!(lock.is_locked(now));
    }
}
