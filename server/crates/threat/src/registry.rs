//! Port of `threat.ProtocolSessionRegistry` for password-authenticated
//! protocol connections (IMAP, later SMTP submission). Only the scope=all
//! revocation applies to them: they carry no token JTI or refresh family.
//! The feed (the `session_revoke` NOTIFY and the periodic reconcile) belongs to
//! the session-denylist refresh in #420; until it calls [`apply`] and
//! [`reconcile`] a Rust listener never sees a revocation.
//!
//! [`apply`]: ProtocolSessionRegistry::apply
//! [`reconcile`]: ProtocolSessionRegistry::reconcile
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::sync::watch;

pub use setjoin_authz::session_denylist::ProtocolRevocationRow as RevocationRow;

/// Closing handle for one connection; the session loop watches it.
pub type Closer = Arc<watch::Sender<bool>>;

struct Entry {
    authenticated_at: SystemTime,
    conn: Closer,
}
struct Watermark {
    not_before: SystemTime,
    expires_at: SystemTime,
}
#[derive(Default)]
struct Inner {
    next: u64,
    sessions: HashMap<i64, HashMap<u64, Entry>>,
    all_before: HashMap<i64, Vec<Watermark>>,
}

#[derive(Default)]
pub struct ProtocolSessionRegistry {
    inner: Mutex<Inner>,
}

/// Idempotent release: runs on drop.
pub struct SessionRelease {
    registry: Option<Arc<ProtocolSessionRegistry>>,
    user: i64,
    id: u64,
}
impl Drop for SessionRelease {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.take() {
            let mut inner = registry.lock();
            if let Some(map) = inner.sessions.get_mut(&self.user) {
                map.remove(&self.id);
                if map.is_empty() {
                    inner.sessions.remove(&self.user);
                }
            }
        }
    }
}

impl ProtocolSessionRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn prune(inner: &mut Inner, now: SystemTime) {
        inner.all_before.retain(|_, marks| {
            marks.retain(|w| w.expires_at > now);
            !marks.is_empty()
        });
    }

    /// Records one authenticated connection. An already-revoked authentication
    /// closes the connection at once and returns a no-op release.
    pub fn register(
        self: &Arc<Self>,
        user: i64,
        authenticated_at: SystemTime,
        conn: Closer,
    ) -> SessionRelease {
        let none = SessionRelease {
            registry: None,
            user,
            id: 0,
        };
        if user <= 0 {
            return none;
        }
        let mut inner = self.lock();
        Self::prune(&mut inner, SystemTime::now());
        if inner
            .all_before
            .get(&user)
            .is_some_and(|marks| marks.iter().any(|w| authenticated_at <= w.not_before))
        {
            drop(inner);
            conn.send_replace(true);
            return none;
        }
        inner.next += 1;
        let id = inner.next;
        inner.sessions.entry(user).or_default().insert(
            id,
            Entry {
                authenticated_at,
                conn,
            },
        );
        SessionRelease {
            registry: Some(self.clone()),
            user,
            id,
        }
    }

    pub fn apply(&self, row: &RevocationRow) {
        if row.user_id <= 0 || !row.scope_all {
            return;
        }
        let now = SystemTime::now();
        let expires_at = match row.expires_at {
            Some(at) if at <= now => return,
            Some(at) => at,
            None => now + Duration::from_secs(31 * 24 * 3600),
        };
        let mut close = Vec::new();
        {
            let mut inner = self.lock();
            Self::prune(&mut inner, now);
            // A later cutoff supersedes an earlier one only if it lasts at least as long.
            let marks = inner.all_before.entry(row.user_id).or_default();
            if !marks
                .iter()
                .any(|w| w.not_before >= row.not_before && w.expires_at >= expires_at)
            {
                marks.retain(|w| w.not_before > row.not_before || w.expires_at > expires_at);
                marks.push(Watermark {
                    not_before: row.not_before,
                    expires_at,
                });
            }
            if let Some(map) = inner.sessions.get_mut(&row.user_id) {
                map.retain(|_, e| {
                    if e.authenticated_at <= row.not_before {
                        close.push(e.conn.clone());
                        false
                    } else {
                        true
                    }
                });
                if map.is_empty() {
                    inner.sessions.remove(&row.user_id);
                }
            }
        }
        for conn in close {
            conn.send_replace(true);
        }
    }

    pub fn reconcile(&self, rows: &[RevocationRow]) {
        {
            let mut inner = self.lock();
            Self::prune(&mut inner, SystemTime::now());
        }
        for row in rows {
            self.apply(row);
        }
    }

    /// Closes every tracked active session across all users (e.g. when an
    /// org-level protocol switch flips OFF on live `config_changed`).
    pub fn evict_all(&self) {
        let mut close = Vec::new();
        {
            let mut inner = self.lock();
            for (_, map) in inner.sessions.drain() {
                for (_, entry) in map {
                    close.push(entry.conn);
                }
            }
        }
        for conn in close {
            conn.send_replace(true);
        }
    }
}

impl setjoin_authz::session_denylist::ProtocolSessionSink for ProtocolSessionRegistry {
    fn reconcile(&self, rows: &[RevocationRow]) {
        self.reconcile(rows);
    }

    fn apply(&self, row: &RevocationRow) {
        self.apply(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closer() -> (Closer, watch::Receiver<bool>) {
        let (tx, rx) = watch::channel(false);
        (Arc::new(tx), rx)
    }
    fn row(user: i64, not_before: SystemTime) -> RevocationRow {
        RevocationRow {
            user_id: user,
            not_before,
            expires_at: None,
            scope_all: true,
        }
    }

    #[test]
    fn apply_closes_only_sessions_authenticated_at_or_before_the_watermark() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let now = SystemTime::now();
        let (old, old_rx) = closer();
        let (new, new_rx) = closer();
        let (other, other_rx) = closer();
        let _a = registry.register(7, now - Duration::from_secs(10), old);
        let _b = registry.register(7, now + Duration::from_secs(10), new);
        let _c = registry.register(8, now - Duration::from_secs(10), other);
        registry.apply(&row(7, now));
        assert!(*old_rx.borrow());
        assert!(!*new_rx.borrow(), "later authentication survives");
        assert!(!*other_rx.borrow(), "other users are untouched");
    }

    #[test]
    fn close_survives_a_gap_before_the_session_subscribes() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let now = SystemTime::now();
        let (active, _) = closer();
        let (late, _) = closer();
        let (other, _) = closer();
        let _a = registry.register(7, now, active.clone());
        let _b = registry.register(8, now, other.clone());
        registry.apply(&row(7, now));
        let _c = registry.register(7, now, late.clone());

        assert!(*active.subscribe().borrow());
        assert!(*late.subscribe().borrow());
        assert!(!*other.subscribe().borrow());
        registry.evict_all();
        assert!(*other.subscribe().borrow());
    }

    #[test]
    fn watermark_closes_a_late_registration_and_expires() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let now = SystemTime::now();
        registry.apply(&row(7, now + Duration::from_secs(3600)));
        let (conn, rx) = closer();
        let _release = registry.register(7, now, conn);
        assert!(*rx.borrow(), "revoked at registration closes at once");
        // A row already past its expiry is ignored entirely.
        let registry = Arc::new(ProtocolSessionRegistry::default());
        registry.apply(&RevocationRow {
            expires_at: Some(now - Duration::from_secs(1)),
            ..row(7, now + Duration::from_secs(3600))
        });
        let (conn, rx) = closer();
        let _release = registry.register(7, now, conn);
        assert!(!*rx.borrow());
    }

    #[test]
    fn overlapping_revocations_expire_independently_in_either_order() {
        let now = SystemTime::now();
        let earlier = now - Duration::from_secs(60);
        let first_expiry = now + Duration::from_secs(3600);
        let last_expiry = now + Duration::from_secs(7200);
        for reverse in [false, true] {
            let registry = Arc::new(ProtocolSessionRegistry::default());
            let mut rows = [
                RevocationRow {
                    expires_at: Some(last_expiry),
                    ..row(7, earlier)
                },
                RevocationRow {
                    expires_at: Some(first_expiry),
                    ..row(7, now)
                },
            ];
            if reverse {
                rows.reverse();
            }
            registry.reconcile(&rows);
            registry.reconcile(&rows);
            assert_eq!(registry.lock().all_before[&7].len(), 2);

            ProtocolSessionRegistry::prune(&mut registry.lock(), first_expiry);
            let (old, old_rx) = closer();
            let (new, new_rx) = closer();
            let _a = registry.register(7, earlier, old);
            let _b = registry.register(7, now, new);
            assert!(*old_rx.borrow());
            assert!(!*new_rx.borrow());
            ProtocolSessionRegistry::prune(&mut registry.lock(), last_expiry);
            assert!(registry.lock().all_before.is_empty());
        }
    }

    #[test]
    fn narrower_scopes_and_invalid_users_never_revoke_password_sessions() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let now = SystemTime::now();
        let (conn, rx) = closer();
        let _release = registry.register(7, now - Duration::from_secs(1), conn);
        registry.apply(&RevocationRow {
            scope_all: false,
            ..row(7, now)
        });
        registry.apply(&row(0, now));
        assert!(!*rx.borrow());
    }

    #[test]
    fn release_forgets_the_session_and_reconcile_reapplies_rows() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let now = SystemTime::now();
        let (conn, rx) = closer();
        let release = registry.register(7, now - Duration::from_secs(1), conn);
        drop(release);
        registry.apply(&row(7, now));
        assert!(!*rx.borrow(), "a released session is not closed");
        let (conn, rx) = closer();
        let _live = registry.register(9, now - Duration::from_secs(1), conn);
        registry.reconcile(&[row(9, now)]);
        assert!(*rx.borrow());
    }

    #[test]
    fn evict_all_closes_every_tracked_session_across_users() {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let now = SystemTime::now();
        let (c1, rx1) = closer();
        let (c2, rx2) = closer();
        let rel1 = registry.register(10, now, c1);
        let rel2 = registry.register(20, now, c2);
        registry.evict_all();
        assert!(*rx1.borrow());
        assert!(*rx2.borrow());
        drop(rel1);
        drop(rel2);
    }
}
