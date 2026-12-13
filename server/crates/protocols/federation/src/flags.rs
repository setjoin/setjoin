use std::sync::atomic::{AtomicBool, Ordering};

/// Read the current `feature.federation` setting.
/// Production supplies the platform feature snapshot; the default is OFF.
pub trait Flags: Send + Sync {
    fn federation_enabled(&self) -> bool;
}

impl Flags for AtomicBool {
    fn federation_enabled(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}
