//! Explicit seams for behaviour owned by other tickets.
//!
//! The shared interceptor lives in `setjoin-threat` (#420). Its protocol seam
//! is re-exported here so existing callers retain the same API. A server must
//! choose an explicit ThreatPolicy. Activation requires `Enforced` with the real shared gate.
use futures_util::future::BoxFuture;
use std::num::NonZeroU32;
use std::sync::Arc;
use tokio::sync::broadcast;

pub use setjoin_authz::basic::Verified as BearerIdentity;
pub use setjoin_threat::{ConnectionMeta, ThreatAction, ThreatGate};

/// Verify the access token for IMAP, including issuer, audience, expiration,
/// scope, revocation and account eligibility. Return the canonical local
/// identity only on success. Never log or cache the supplied credential.
pub trait AuthHooks: Send + Sync {
    fn verify_bearer<'a>(&'a self, _token: &'a str) -> BoxFuture<'a, Option<BearerIdentity>> {
        Box::pin(async { None })
    }
}

/// Committed changes in wire order for one selected folder. EXPUNGE uses the
/// current one-based position before removal and the UID for QRESYNC clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxChange {
    Exists(u32),
    Expunge {
        sequence: NonZeroU32,
        uid: NonZeroU32,
    },
}

/// Return a fresh receiver scoped to this authorized user, mailbox and tag.
/// The publisher must preserve removal order and send absolute EXISTS counts.
pub trait MailboxChanges: Send + Sync {
    fn subscribe(
        &self,
        user_id: i64,
        mailbox_id: i64,
        tag_id: i64,
    ) -> Option<broadcast::Receiver<MailboxChange>>;
}

#[derive(Clone)]
pub enum ThreatPolicy {
    Enforced(Arc<dyn ThreatGate>),
    /// Test fixtures only. No gate is consulted and no result is recorded.
    Unwired,
}
impl ThreatPolicy {
    pub fn is_enforced(&self) -> bool {
        matches!(self, Self::Enforced(_))
    }
}

/// `mailserver/auth` CloudEvents the IMAP login dispatches. The gateway's sink
/// hands them to the shared webhook dispatcher (#302/#457); `WebhookPolicy::Unwired`
/// drops them and exists for protocol tests only (activation refuses it, see
/// `Server::webhooks_wired`).
pub trait AuthWebhooks: Send + Sync {
    fn login<'a>(&'a self, email: &'a str, provider: &'a str, ip: &'a str) -> BoxFuture<'a, ()>;
    fn login_failed<'a>(
        &'a self,
        email: &'a str,
        provider: &'a str,
        ip: &'a str,
    ) -> BoxFuture<'a, ()>;
}

#[derive(Clone)]
pub enum WebhookPolicy {
    Wired(Arc<dyn AuthWebhooks>),
    Unwired,
}
