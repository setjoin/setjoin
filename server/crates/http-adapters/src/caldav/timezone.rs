//! Gateway `AppPool` + `ListenHub`/`DirectListener` lifecycle wrapper over `TimezoneCache`.
use setjoin_calendar::http::caldav::timezone::TimezoneCache;
use setjoin_pg::{workers::DirectListener, AppPool};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Default)]
pub(super) struct Timezones {
    cache: TimezoneCache,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    listening: AtomicBool,
}

impl Timezones {
    pub async fn warm(exec: &AppPool) -> Arc<Self> {
        let tz = Arc::new(Self::default());
        tz.reload(exec).await;
        tz
    }

    pub fn cache(&self) -> &TimezoneCache {
        &self.cache
    }

    async fn reload(&self, exec: &AppPool) {
        let rows = exec
            .run_public_read_pipelined(setjoin_calendar::sql::DAV_TIMEZONE_CATALOG.sql, &[])
            .await
            .and_then(|r| setjoin_calendar::dav::decode_timezone_catalog(&r));
        match rows {
            Ok(catalog) => self.cache.replace_catalog(catalog),
            // Invalidate old values and let each request load its owned definition.
            Err(_) => self.cache.replace_catalog(Vec::new()),
        }
    }

    pub fn listening(&self) -> bool {
        self.listening.load(Ordering::SeqCst)
    }

    pub fn start(self: &Arc<Self>, exec: AppPool, direct: String) {
        let mut task = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if task.is_some() {
            return;
        }
        let cache = Arc::downgrade(self);
        *task = Some(tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                if cache.strong_count() == 0 {
                    return;
                }
                let connection = tokio::time::timeout(
                    Duration::from_secs(2),
                    DirectListener::connect(&direct, "timezone_changed"),
                )
                .await;
                if let Ok(Ok(mut listener)) = connection {
                    backoff = Duration::from_secs(1);
                    if let Some(cache) = cache.upgrade() {
                        cache.listening.store(true, Ordering::SeqCst);
                    } else {
                        return;
                    }
                    while listener.recv().await.is_some() {
                        if let Some(cache) = cache.upgrade() {
                            cache.reload(&exec).await;
                        } else {
                            return;
                        }
                    }
                    if let Some(cache) = cache.upgrade() {
                        cache.listening.store(false, Ordering::SeqCst);
                    }
                    let _ = listener.close().await;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }));
    }

    pub fn start_with_hub(self: &Arc<Self>, exec: AppPool, hub: setjoin_pg::ListenHub) {
        let mut task = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if task.is_some() {
            return;
        }
        let cache = Arc::downgrade(self);
        *task = Some(tokio::spawn(async move {
            let Ok(mut sub) = hub.subscribe("timezone_changed").await else {
                return;
            };
            if let Some(cache) = cache.upgrade() {
                cache.listening.store(true, Ordering::SeqCst);
            } else {
                return;
            }
            while sub.recv().await.is_some() {
                if let Some(cache) = cache.upgrade() {
                    cache.reload(&exec).await;
                } else {
                    return;
                }
            }
            if let Some(cache) = cache.upgrade() {
                cache.listening.store(false, Ordering::SeqCst);
            }
        }));
    }

    pub fn stop(&self) {
        if let Some(task) = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
        self.listening.store(false, Ordering::SeqCst);
    }
}

impl Drop for Timezones {
    fn drop(&mut self) {
        if let Ok(task) = self.task.get_mut() {
            if let Some(task) = task.take() {
                task.abort();
            }
        }
    }
}
