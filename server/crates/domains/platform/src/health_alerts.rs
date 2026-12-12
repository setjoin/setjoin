//! `system.health_alert` (#457, #684): keeps `prevStatus` per check and emits
//! `system.health_alert` on each ok-to-error transition (not on every poll of a
//! persistent error).

use serde_json::json;
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow sink implemented by `bins/setjoind` over `webhook::Dispatcher`.
pub trait HealthAlertSink: Send + Sync {
    fn emit<'a>(
        &'a self,
        source: &'a str,
        kind: &'a str,
        data: serde_json::Value,
    ) -> BoxFuture<'a, ()>;
}

pub struct HealthAlertsTracker {
    previous: Mutex<HashMap<String, String>>,
    sink: Arc<dyn HealthAlertSink>,
}

impl HealthAlertsTracker {
    pub fn new(sink: Arc<dyn HealthAlertSink>) -> Arc<Self> {
        Arc::new(Self {
            previous: Mutex::new(HashMap::new()),
            sink,
        })
    }

    pub async fn observe(&self, rows: Vec<(String, String)>) {
        for (check, status) in rows {
            let alert = {
                let mut previous = self
                    .previous
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let before = previous.insert(check.clone(), status.clone());
                status == "error" && before.as_deref() != Some("error")
            };
            if alert {
                self.sink
                    .emit(
                        "mailserver/gateway",
                        "system.health_alert",
                        json!({
                            "check": check,
                            "status": "failed",
                        }),
                    )
                    .await;
            }
        }
    }
}
