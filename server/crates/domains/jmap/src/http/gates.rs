//! Business feature toggles for native JMAP Email extensions.

use crate::ports::JmapWorkerPort;

pub async fn toggle_state(worker: &dyn JmapWorkerPort, key: &str) -> Option<bool> {
    worker.toggle_state(key).await
}

/// `feature.stale_nudges`, the gate of `Email/nudges` and `Email/nudgeDismiss`.
pub const NUDGES_FLAG: &str = "feature.stale_nudges";
