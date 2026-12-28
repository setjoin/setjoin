//! Stage B guard for one transactional outbox row. PostgreSQL owns uniqueness,
//! commit, claim and settlement. Never construct a fresh guard for a replay.
//! Times are whole seconds from the same trusted clock.

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use crate::{EnqueueReceipt, WorkRequest};

pub const MAX_LEASE_SECS: i64 = 300;
pub const MAX_ATTEMPTS: i32 = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub originator_id: i64,
    pub originator_generation: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub scope: Scope,
    pub item_id: i64,
    pub worker_id: i64,
    pub generation: i32,
}

/// Independently read current scope and claim, including the live grant generation.
pub struct Authorization {
    pub lease: Lease,
    pub checked_at: i64,
    pub allowed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    UnconfirmedCommit,
    InvalidScope,
    InvalidEvent,
    KeyMismatch,
    PayloadConflict,
    InvalidLease,
    LeaseLost,
    InvalidState,
    Paused,
}

/// Original immutable delivery data. Retries use the same receiver deduplication key.
#[derive(PartialEq, Eq)]
pub struct Event {
    kind: String,
    key: String,
    payload: Value,
}

impl Event {
    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn payload(&self) -> &Value {
        &self.payload
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    TransientFailure,
    Poison,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadLetterReason {
    Poison,
    RetriesExhausted,
    LeaseExpired,
}

/// One frozen handoff to the settlement transaction. No replay or mutation API.
#[derive(PartialEq, Eq)]
pub struct DeadLetterHandoff {
    event: Arc<Event>,
    lease: Lease,
    attempts: i32,
    max_attempts: i32,
    failed_at: i64,
    reason: DeadLetterReason,
}

impl DeadLetterHandoff {
    pub fn event(&self) -> &Event {
        &self.event
    }

    pub fn lease(&self) -> Lease {
        self.lease
    }

    pub fn attempts(&self) -> i32 {
        self.attempts
    }

    pub fn max_attempts(&self) -> i32 {
        self.max_attempts
    }

    pub fn failed_at(&self) -> i64 {
        self.failed_at
    }

    pub fn reason(&self) -> DeadLetterReason {
        self.reason
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use = "persist the settlement and any dead letter atomically"]
pub enum Settlement {
    Delivered,
    Retry,
    DeadLettered(DeadLetterHandoff),
}

struct ActiveLease {
    lease: Lease,
    expires_at: i64,
    dispatched: bool,
}

enum State {
    Pending,
    Leased(ActiveLease),
    Paused,
    Finished,
}

pub struct OutboxGuard {
    scope: Scope,
    item_id: i64,
    event: Arc<Event>,
    max_attempts: i32,
    attempts: i32,
    last_transition: i64,
    state: State,
}

macro_rules! redacted_debug {
    ($($ty:ty),+) => {
        $(
            impl fmt::Debug for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($ty), "([redacted])"))
                }
            }
        )+
    };
}

redacted_debug!(
    Scope,
    Lease,
    Authorization,
    Event,
    DeadLetterHandoff,
    OutboxGuard
);

impl OutboxGuard {
    /// Supply the original request and authenticated scope only after confirmed
    /// commit. A coalesced receipt alone cannot prove what payload was stored.
    pub fn from_commit(
        scope: Scope,
        receipt: Option<EnqueueReceipt>,
        request: &WorkRequest,
    ) -> Result<Self, GuardError> {
        let Some(EnqueueReceipt {
            id,
            coalesced: false,
        }) = receipt
        else {
            return Err(GuardError::UnconfirmedCommit);
        };
        if id <= 0
            || scope.tenant_id <= 0
            || scope.owner_id <= 0
            || scope.originator_id <= 0
            || scope.originator_generation <= 0
        {
            return Err(GuardError::InvalidScope);
        }
        let key = request
            .idempotency_key
            .as_deref()
            .ok_or(GuardError::InvalidEvent)?;
        let kind = &request.kind;
        if !(1..=256).contains(&key.len())
            || !key.bytes().all(|b| b.is_ascii_graphic())
            || kind.len() > 128
            || !kind.starts_with(|c: char| c.is_ascii_lowercase())
            || !kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:-".contains(&b))
            || !request.payload.is_object()
            || !(1..=MAX_ATTEMPTS).contains(&request.max_attempts)
            || serde_json::to_vec(&request.payload)
                .map_err(|_| GuardError::InvalidEvent)?
                .len()
                > 65_536
        {
            return Err(GuardError::InvalidEvent);
        }
        Ok(Self {
            scope,
            item_id: id,
            event: Arc::new(Event {
                kind: kind.clone(),
                key: key.to_owned(),
                payload: request.payload.clone(),
            }),
            max_attempts: request.max_attempts,
            attempts: 0,
            last_transition: 0,
            state: State::Pending,
        })
    }

    /// Compare against the authoritative original inside the enqueue transaction.
    /// A duplicate never replaces policy, resets attempts or revives terminal work.
    pub fn deduplicate(
        &self,
        scope: Scope,
        request: &WorkRequest,
    ) -> Result<EnqueueReceipt, GuardError> {
        if scope != self.scope {
            return Err(GuardError::InvalidScope);
        }
        if request.kind != self.event.kind
            || request.idempotency_key.as_deref() != Some(self.event.key())
        {
            return Err(GuardError::KeyMismatch);
        }
        if request.payload != self.event.payload {
            return Err(GuardError::PayloadConflict);
        }
        Ok(EnqueueReceipt {
            id: self.item_id,
            coalesced: true,
        })
    }

    /// Admit the next reducer-issued claim. This guard has no uncharged release,
    /// so a generation gap means we lack the previous attempt history.
    pub fn claim(&mut self, lease: Lease, now: i64, ttl_secs: i64) -> Result<(), GuardError> {
        if !matches!(self.state, State::Pending) || self.attempts >= self.max_attempts {
            return Err(GuardError::InvalidState);
        }
        if lease.scope != self.scope
            || lease.item_id != self.item_id
            || lease.worker_id <= 0
            || lease.generation != self.attempts + 1
            || now < self.last_transition
            || !(1..=MAX_LEASE_SECS).contains(&ttl_secs)
        {
            return Err(GuardError::InvalidLease);
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(GuardError::InvalidLease)?;
        self.attempts = lease.generation;
        self.last_transition = now;
        self.state = State::Leased(ActiveLease {
            lease,
            expires_at,
            dispatched: false,
        });
        Ok(())
    }

    fn matching_claim(&mut self, lease: Lease, now: i64) -> Result<&mut ActiveLease, GuardError> {
        let State::Leased(active) = &mut self.state else {
            return Err(GuardError::InvalidState);
        };
        if lease != active.lease || now < self.last_transition {
            return Err(GuardError::LeaseLost);
        }
        // An observed expiry must stay expired even if the clock moves backwards.
        self.last_transition = now;
        Ok(active)
    }

    fn live_claim(&mut self, lease: Lease, now: i64) -> Result<&mut ActiveLease, GuardError> {
        let active = self.matching_claim(lease, now)?;
        if now >= active.expires_at {
            return Err(GuardError::LeaseLost);
        }
        Ok(active)
    }

    /// Re-read authority immediately before starting one external send. The
    /// callback must check the live lease, originator and destination grant.
    /// Missing, revoked, stale or mismatched evidence permanently pauses this guard.
    pub fn dispatch<T>(
        &mut self,
        lease: Lease,
        now: i64,
        recheck: impl FnOnce() -> Option<Authorization>,
        send: impl FnOnce(&Event) -> T,
    ) -> Result<T, GuardError> {
        let active = self.live_claim(lease, now)?;
        if active.dispatched {
            return Err(GuardError::InvalidState);
        }
        let authorized = recheck()
            .is_some_and(|auth| auth.allowed && auth.lease == lease && auth.checked_at == now);
        if !authorized {
            self.state = State::Paused;
            return Err(GuardError::Paused);
        }
        active.dispatched = true;
        Ok(send(&self.event))
    }

    pub fn settle(
        &mut self,
        lease: Lease,
        now: i64,
        outcome: Outcome,
    ) -> Result<Settlement, GuardError> {
        let dispatched = self.live_claim(lease, now)?.dispatched;
        match outcome {
            Outcome::Delivered if !dispatched => Err(GuardError::InvalidState),
            Outcome::Delivered => {
                self.state = State::Finished;
                Ok(Settlement::Delivered)
            }
            Outcome::TransientFailure => {
                Ok(self.fail(lease, now, DeadLetterReason::RetriesExhausted))
            }
            Outcome::Poison => Ok(self.fail(lease, now, DeadLetterReason::Poison)),
        }
    }

    /// Only the matching expired claim can be reclaimed, including on the final attempt.
    pub fn reclaim_expired(&mut self, lease: Lease, now: i64) -> Result<Settlement, GuardError> {
        if now < self.matching_claim(lease, now)?.expires_at {
            return Err(GuardError::LeaseLost);
        }
        Ok(self.fail(lease, now, DeadLetterReason::LeaseExpired))
    }

    fn fail(&mut self, lease: Lease, now: i64, reason: DeadLetterReason) -> Settlement {
        if reason != DeadLetterReason::Poison && self.attempts < self.max_attempts {
            self.state = State::Pending;
            return Settlement::Retry;
        }
        self.state = State::Finished;
        Settlement::DeadLettered(DeadLetterHandoff {
            event: Arc::clone(&self.event),
            lease,
            attempts: self.attempts,
            max_attempts: self.max_attempts,
            failed_at: now,
            reason,
        })
    }
}

#[cfg(test)]
mod tests;
