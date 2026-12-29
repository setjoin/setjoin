//! Per-user connection slots (`tlsutil.ConnTracker`): 0 or negative means unlimited.
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicI32, Ordering},
        Arc, Mutex,
    },
};

type UserCounts = Arc<Mutex<HashMap<i64, i32>>>;

#[derive(Default)]
pub struct ConnTracker {
    max: AtomicI32,
    users: UserCounts,
}

/// Holds one slot until dropped; dropping is the release callback.
pub struct UserSlot(Option<(UserCounts, i64)>);

impl Drop for UserSlot {
    fn drop(&mut self) {
        if let Some((users, user)) = self.0.take() {
            let mut users = users.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = users.get_mut(&user) {
                *count -= 1;
                if *count == 0 {
                    users.remove(&user);
                }
            }
        }
    }
}

impl ConnTracker {
    /// Clamp to i32 so large values never wrap negative.
    pub fn set_max(&self, n: i64) {
        self.max
            .store(n.clamp(-1, i32::MAX as i64) as i32, Ordering::SeqCst);
    }

    #[allow(clippy::result_unit_err)]
    pub fn try_acquire(&self, user: i64) -> Result<UserSlot, ()> {
        let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());
        let count = users.entry(user).or_default();
        let limit = self.max.load(Ordering::SeqCst);
        if limit > 0 && *count >= limit {
            return Err(());
        }
        *count = count.checked_add(1).ok_or(())?;
        Ok(UserSlot(Some((Arc::clone(&self.users), user))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_release_and_independent_users() {
        let tracker = ConnTracker::default();
        tracker.set_max(1);
        let first = tracker.try_acquire(1).unwrap();
        assert!(tracker.try_acquire(1).is_err());
        assert!(tracker.try_acquire(2).is_ok(), "per-user accounting");
        drop(first);
        assert!(tracker.try_acquire(1).is_ok(), "release restores the slot");
    }

    #[test]
    fn enabling_a_limit_counts_slots_acquired_while_unlimited() {
        for unlimited in [0, -1] {
            let tracker = ConnTracker::default();
            tracker.set_max(unlimited);
            let first = tracker.try_acquire(1).unwrap();
            let second = tracker.try_acquire(1).unwrap();
            tracker.set_max(1);
            assert!(tracker.try_acquire(1).is_err());
            assert!(tracker.try_acquire(2).is_ok());
            drop(first);
            assert!(tracker.try_acquire(1).is_err());
            drop(second);
            assert!(tracker.try_acquire(1).is_ok());
            assert!(tracker.users.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn last_release_reclaims_only_idle_users() {
        let tracker = ConnTracker::default();
        tracker.set_max(2);
        let first = tracker.try_acquire(1).unwrap();
        let second = tracker.try_acquire(1).unwrap();
        assert!(tracker.try_acquire(1).is_err());
        drop(first);
        for user in 2..=100 {
            drop(tracker.try_acquire(user).unwrap());
        }
        assert_eq!(tracker.users.lock().unwrap().len(), 1);
        let replacement = tracker.try_acquire(1).unwrap();
        assert!(tracker.try_acquire(1).is_err());
        drop((second, replacement));
        assert!(tracker.users.lock().unwrap().is_empty());
    }

    #[test]
    fn saturated_counter_refuses_without_incrementing() {
        let tracker = ConnTracker::default();
        tracker.set_max(i64::MAX);
        tracker.users.lock().unwrap().insert(1, i32::MAX);
        assert!(tracker.try_acquire(1).is_err());
        tracker.set_max(0);
        assert!(tracker.try_acquire(1).is_err());
        assert_eq!(tracker.users.lock().unwrap()[&1], i32::MAX);
    }

    #[test]
    fn zero_negative_and_overflow_limits() {
        let tracker = ConnTracker::default();
        assert!(tracker.try_acquire(1).is_ok() && tracker.try_acquire(1).is_ok());
        tracker.set_max(-5);
        let _held: Vec<_> = (0..4).map(|_| tracker.try_acquire(1).unwrap()).collect();
        tracker.set_max(i64::MAX);
        assert_eq!(tracker.max.load(Ordering::SeqCst), i32::MAX);
    }
}
