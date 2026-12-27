//! Bounded, in-memory observations for human review of a single stored grant.
//! No wire format, database access or authority to issue or change a grant.
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId};

use crate::oauth::ALL_SUPPORTED_SCOPES;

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

const WINDOW: Duration = Duration::from_secs(14 * 86_400);
const MAX_GRANT_LIFETIME: Duration = Duration::from_secs(90 * 86_400);
const MAX_EVENTS: usize = 4096;

/// Return no observations if ownership, freshness or completeness is unproven.
/// This never computes authorization or recommends widening or revocation.
pub fn observe(as_of: SystemTime, grant: Grant<'_>, history: History<'_>) -> Option<Observations> {
    let start = as_of.checked_sub(WINDOW)?;
    if history.events.len() > MAX_EVENTS
        || !history.complete
        || history.from > start
        || history.through != as_of
    {
        return None;
    }
    let mut scopes = grant.snapshot(start, as_of)?;
    let mut seen = BTreeMap::new();
    for event in history.events {
        if event.key != grant.key || event.at < grant.created_at || event.at > as_of {
            return None;
        }
        let index = scope_index(event.scope)?;
        let key = event.validated_identity()?;
        if let Some(first) = seen.insert(key, event) {
            if first != event {
                return None;
            }
            continue;
        }
        // Validate and deduplicate the complete input before excluding old history.
        if event.at >= start {
            scopes.get_mut(index)?.record(event.source)?;
        }
    }
    Some(summarize(&scopes))
}

pub(crate) fn canonical_uuid(id: &str) -> bool {
    id.len() == 36 && parse_nonzero_uuid(id).as_deref() == Some(id)
}

fn scope_index(scope: &str) -> Option<usize> {
    ALL_SUPPORTED_SCOPES
        .iter()
        .position(|&known| known == scope)
}

impl Grant<'_> {
    fn snapshot(self, start: SystemTime, as_of: SystemTime) -> Option<Vec<Usage>> {
        if self.key.domain_id <= 0
            || !canonical_uuid(self.key.grant_id)
            || !self.owner_active
            || !self.agent_access_enabled
            || self.revoked
        {
            return None;
        }
        let changed = self.latest_scope_addition?;
        if changed < self.created_at
            || changed > start
            || self.expires_at <= as_of
            || self.expires_at.duration_since(self.created_at).ok()? > MAX_GRANT_LIFETIME
            || self.last_used_at < self.created_at
            || self.last_used_at > as_of
            || !(60..=7_776_000).contains(&self.idle_ttl_seconds)
        {
            return None;
        }
        let idle = Duration::from_secs(u64::from(self.idle_ttl_seconds));
        if self.last_used_at.checked_add(idle)? <= as_of
            || self.stored_scopes.is_empty()
            || self.stored_scopes.len() > ALL_SUPPORTED_SCOPES.len()
        {
            return None;
        }
        let mut scopes = vec![Usage::default(); ALL_SUPPORTED_SCOPES.len()];
        for name in self.stored_scopes {
            let scope = scopes.get_mut(scope_index(name)?)?;
            if scope.granted {
                return None;
            }
            scope.granted = true;
        }
        Some(scopes)
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum EventId<'a> {
    Audit(i64),
    PendingAction(&'a str),
}

impl<'a> Event<'a> {
    fn validated_identity(&self) -> Option<EventId<'a>> {
        match self.source {
            Source::Audit { id, outcome } if id > 0 => {
                if outcome == AuditOutcome::ConfirmationRequired && !self.scope.ends_with(":act") {
                    return None;
                }
                Some(EventId::Audit(id))
            }
            Source::PendingAction { id, .. }
                if canonical_uuid(id) && self.scope.ends_with(":act") =>
            {
                Some(EventId::PendingAction(id))
            }
            _ => None,
        }
    }
}

#[derive(Default, Clone)]
struct Usage {
    granted: bool,
    used: bool,
    denials: usize,
    rejections: usize,
}

impl Usage {
    fn record(&mut self, source: Source<'_>) -> Option<()> {
        match source {
            Source::Audit {
                outcome: AuditOutcome::Success | AuditOutcome::ConfirmationRequired,
                ..
            } => self.used = true,
            Source::Audit {
                outcome: AuditOutcome::ScopeDeniedBz330,
                ..
            } => self.denials = self.denials.checked_add(1)?,
            Source::PendingAction {
                decision: Decision::HumanRejection,
                ..
            } => self.rejections = self.rejections.checked_add(1)?,
            Source::Audit {
                outcome: AuditOutcome::Other,
                ..
            }
            | Source::PendingAction {
                decision: Decision::Other,
                ..
            } => {}
        }
        Some(())
    }
}

fn summarize(usage: &[Usage]) -> Observations {
    // Usage of a removed scope cannot keep a grant alive. Only flag an unused
    // stored scope when at least one other stored scope has observed use.
    let has_used_scope = usage.iter().any(|u| u.granted && u.used);
    let mut unused = Vec::new();
    let mut signals = Vec::new();
    for (&scope, u) in ALL_SUPPORTED_SCOPES.iter().zip(usage) {
        if has_used_scope && u.granted && !u.used {
            unused.push(scope);
        }
        if u.denials != 0 || u.rejections != 0 {
            signals.push(Signals {
                scope,
                denials: u.denials,
                rejections: u.rejections,
            });
        }
    }
    Observations { unused, signals }
}

#[cfg(test)]
mod tests;
