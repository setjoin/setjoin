//! Durable operation receipt metadata and operation ID formatting.
use setjoin_contracts::ids::{ActorId, MailboxId, OperationId};

/// Lowercase hexadecimal operation ID for transaction correlation.
pub fn operation_hex(operation: OperationId) -> String {
    operation
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether the operation's transactional receipt exists under current authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationLookup {
    Committed,
    Absent,
}

/// The same domain-separated key names the advisory lock and the opaque
/// persisted marker. A bare operation UUID cannot establish mailbox scope.
pub(crate) fn submission_key(mailbox: MailboxId, actor: ActorId, operation: OperationId) -> String {
    format!(
        "setjoin-jmap-submission:{}:{}:{}",
        mailbox.get(),
        actor.get(),
        operation_hex(operation)
    )
}

/// Accepted mail effects recorded in a worker transaction. JMAP submissions
/// have their own scoped protocol, including the lock before any row locks.
#[cfg(feature = "worker-pool")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailEffect {
    SmtpSubmission,
    SmtpInbound,
    ExternalSendRelease,
    GroupModerationRelease,
}

#[cfg(feature = "worker-pool")]
impl MailEffect {
    pub(crate) const fn catalog(self) -> (&'static str, &'static str) {
        match self {
            Self::SmtpSubmission => ("smtp", "submission"),
            Self::SmtpInbound => ("smtp", "inbound"),
            Self::ExternalSendRelease => ("mail", "external_send"),
            Self::GroupModerationRelease => ("mail", "group_moderation"),
        }
    }
}

/// Worker-only evidence for a single accepted webhook dispatch. The second
/// opaque key binds the original envelope after the delivery log is pruned.
pub const WEBHOOK_DISPATCH: (&str, &str) = ("webhook", "dispatch");
pub const WEBHOOK_DISPATCH_PAYLOAD: (&str, &str) = ("webhook", "dispatch_payload");
