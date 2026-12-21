//! Bounded, in-memory observations for human review of a single stored grant.
//! No wire format, database access or authority to issue or change a grant.
use std::time::SystemTime;

use setjoin_contracts::ids::ActorId;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GrantKey<'a> {
    pub domain_id: i64,
    pub owner: ActorId,
    pub grant_id: &'a str,
}

/// The caller supplies all stored scopes, even when a live policy suppresses some.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub key: GrantKey<'a>,
    pub stored_scopes: &'a [&'a str],
    pub created_at: SystemTime,
    pub latest_scope_addition: Option<SystemTime>,
    pub last_used_at: SystemTime,
    pub expires_at: SystemTime,
    pub idle_ttl_seconds: u32,
    pub owner_active: bool,
    pub agent_access_enabled: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    ConfirmationRequired,
    /// A verified missing or policy-blocked scope. A generic BZ330 is insufficient.
    ScopeDeniedBz330,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    HumanRejection,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source<'a> {
    Audit { id: i64, outcome: AuditOutcome },
    PendingAction { id: &'a str, decision: Decision },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    pub key: GrantKey<'a>,
    pub scope: &'a str,
    /// Audit occurrence time or the time of the pending decision.
    pub at: SystemTime,
    pub source: Source<'a>,
}

/// The caller has verified a single snapshot for both event streams.
/// A partition gap, missing attribution or query limit invalidates completeness.
#[derive(Clone, Copy)]
pub struct History<'a> {
    pub from: SystemTime,
    pub through: SystemTime,
    pub complete: bool,
    pub events: &'a [Event<'a>],
}

#[derive(PartialEq, Eq)]
pub struct Signals {
    pub scope: &'static str,
    pub denials: usize,
    pub rejections: usize,
}

#[derive(PartialEq, Eq)]
pub struct Observations {
    /// Leave empty when no stored scope has observed use.
    pub unused: Vec<&'static str>,
    /// Counts can refer to a known scope outside the grant. They imply no change.
    pub signals: Vec<Signals>,
}

pub fn observe(
    _as_of: SystemTime,
    _grant: Grant<'_>,
    _history: History<'_>,
) -> Option<Observations> {
    None
}

#[cfg(test)]
mod tests;
