//! `smime-trust-listener` (#328, #684): cache-invalidation state machine for
//! `smime_trust_changed` notifications.
//!
//! Owner-approved security fix 2026-11-05 (#465): serves no cached pool while the
//! LISTEN connection is down (every lookup reads the database) and clears the cache
//! once the subscription is re-established, so an outage can never leave a removed
//! anchor trusted.

use crate::smime::trust::TrustCache;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const NAME: &str = "smime-trust-listener";
pub const CHANNEL: &str = "smime_trust_changed";

#[cfg(feature = "oracle-mutants")]
fn mutant(id: &str) -> bool {
    std::env::var("SETJOIN_MAILSEC_MUTANT").is_ok_and(|v| v == id)
}
#[cfg(not(feature = "oracle-mutants"))]
fn mutant(_: &str) -> bool {
    false
}

/// Fail-closed controller for the process-local S/MIME [`TrustCache`].
pub struct SmimeTrustController {
    cache: Arc<TrustCache>,
    listening: AtomicBool,
}

impl SmimeTrustController {
    pub fn new(cache: Arc<TrustCache>) -> Self {
        // No subscription yet: nothing may be cached until the listener is established.
        cache.set_cached(false);
        Self {
            cache,
            listening: AtomicBool::new(false),
        }
    }

    pub fn listening(&self) -> bool {
        self.listening.load(Ordering::SeqCst)
    }

    pub fn on_connected(&self) {
        if !mutant("smime-no-reconnect-reload") {
            // Anything removed while the subscription was down produced no notification.
            self.cache.invalidate();
        }
        self.cache.set_cached(true);
        self.listening.store(true, Ordering::SeqCst);
    }

    pub fn on_notification(&self) {
        self.cache.invalidate();
    }

    pub fn on_disconnected(&self) {
        self.listening.store(false, Ordering::SeqCst);
        if !mutant("smime-no-reconnect-reload") {
            self.cache.set_cached(false);
        }
    }
}
