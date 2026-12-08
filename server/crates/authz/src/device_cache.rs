//! Process-local 5 s device denylist (#678).
//!
//! Global reads use only the explicitly supplied `AdminWorkerPool`
//! (`setjoin_worker`, `BYPASSRLS`); `AppPool` is used only for the
//! `feature.device_trust_enforcement` toggle.

use crate::policy_gate::{BoxFuture, DeviceRevocationView};
use setjoin_pg::{AdminWorkerPool, AppPool};
use sha2::Digest;
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Default)]
pub struct DeviceCache(Mutex<Option<(Instant, HashSet<Vec<u8>>)>>);

impl DeviceCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear cached device revocation hashes (e.g. on `device_policy` `ListenHub` notification).
    pub async fn invalidate(&self) {
        *self.0.lock().await = None;
    }

    /// Check whether `fingerprint` is wiped or offline-revoked when
    /// `feature.device_trust_enforcement` is enabled.
    pub async fn revoked(
        &self,
        exec: &AppPool,
        worker: Option<&AdminWorkerPool>,
        fingerprint: &str,
    ) -> bool {
        if fingerprint.is_empty() {
            return false;
        }
        let enabled = exec
            .run_public_read_pipelined(
                "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.device_trust_enforcement'),false)",
                &[],
            )
            .await;
        match enabled {
            Ok(rows) if !rows[0].get::<_, bool>(0) => return false,
            Err(_) => return true,
            _ => {}
        }
        self.revoked_enabled(worker, fingerprint).await
    }

    /// Check device revocation when `feature.device_trust_enforcement` is
    /// already verified to be enabled for this request.
    pub async fn revoked_enabled(
        &self,
        worker: Option<&AdminWorkerPool>,
        fingerprint: &str,
    ) -> bool {
        if fingerprint.is_empty() {
            return false;
        }
        let mut cached = self.0.lock().await;
        if cached
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(5))
        {
            if let Some(worker) = worker {
                let loaded = worker
                    .run_pre_auth_read_pipelined(
                        "SELECT fingerprint_hash FROM user_devices \
                         WHERE fingerprint_hash IS NOT NULL \
                           AND (wipe_requested = true OR offline_approval = 'revoked')",
                        &[],
                    )
                    .await
                    .map(|rows| {
                        rows.into_iter()
                            .map(|r| r.get::<_, Vec<u8>>(0))
                            .collect::<HashSet<Vec<u8>>>()
                    });
                let Ok(set) = loaded else {
                    return true;
                };
                *cached = Some((Instant::now(), set));
            } else {
                return true;
            }
        }
        let hash = sha2::Sha256::digest(fingerprint.as_bytes()).to_vec();
        cached.as_ref().is_none_or(|(_, set)| set.contains(&hash))
    }

    /// Wrap this [`DeviceCache`] as a [`DeviceRevocationView`] for [`crate::policy_gate::PolicyGate`].
    pub fn into_revocation_view(
        self: Arc<Self>,
        pool: AppPool,
        admin_pool: Option<AdminWorkerPool>,
    ) -> Arc<dyn DeviceRevocationView> {
        Arc::new(DeviceCacheRevocationView {
            cache: self,
            pool,
            admin_pool,
        })
    }
}

struct DeviceCacheRevocationView {
    cache: Arc<DeviceCache>,
    pool: AppPool,
    admin_pool: Option<AdminWorkerPool>,
}

impl DeviceRevocationView for DeviceCacheRevocationView {
    fn is_device_revoked<'a>(&'a self, device_id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.cache
                .revoked(&self.pool, self.admin_pool.as_ref(), device_id)
                .await
        })
    }

    fn is_device_revoked_when_enabled<'a>(&'a self, device_id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.cache
                .revoked_enabled(self.admin_pool.as_ref(), device_id)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn device_cache_new_and_unreachable_db_fail_closed() {
        let cache = Arc::new(DeviceCache::new());
        let app = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let admin = AdminWorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1)
            .unwrap();
        // No admin pool -> fail-closed true.
        assert!(cache.revoked_enabled(None, "fp-1").await);
        // Unreachable DB -> fail-closed true via view.
        let view = cache.clone().into_revocation_view(app, Some(admin));
        assert!(view.is_device_revoked_when_enabled("fp-1").await);
        assert!(view.is_device_revoked("fp-1").await);
    }
}
