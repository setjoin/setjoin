//! Drive offline replay, receipt recovery and account switches (#1039, #1040, #1041).
//!
//! Keep one fence per mirror slot across switches. Serialize checks and effects with
//! revocation. The host supplies authenticated grants and journals writes before I/O.
//! Keys and attempt handles are process-local. After restart, discard the memory cache
//! and reconcile the durable outbox before issuing new writes.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Pinned server and managed mirror identities. Paths and display names have no authority.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Account {
    pub origin_id: u128,
    pub tenant_id: i64,
    pub domain_id: i64,
    pub account_id: i64,
    pub owner_id: i64,
    pub space_id: i64,
    pub device_id: u128,
    pub root_id: u128,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    pub account: Account,
    pub generation: u64,
    /// Drive permits zero for the initial ACL epoch.
    pub acl_epoch: i64,
}

impl Scope {
    fn valid(self) -> bool {
        let a = self.account;
        a.origin_id != 0
            && a.tenant_id > 0
            && a.domain_id > 0
            && a.account_id > 0
            && a.owner_id > 0
            && a.space_id > 0
            && a.device_id != 0
            && a.root_id != 0
            && self.generation != 0
            && self.acl_epoch >= 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

/// Independently verified live rights. Pass None for missing, expired or revoked access.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    /// None only for root admission. File grants include verified ancestry.
    pub node_id: Option<i64>,
    pub access: Access,
}

/// Capture at attach time and retain on each asynchronous request.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Session(u64);

/// Use the entire key for managed cache reads and writes, including late fills.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CachePartitionKey {
    scope: Scope,
    session: Session,
    node_id: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Write {
    /// Original scope captured with the offline edit, never inferred at replay.
    pub scope: Scope,
    pub node_id: i64,
    /// Stable server operation ID, unchanged on retry.
    pub operation_id: [u8; 16],
    /// Digest of the complete intended mutation, including its kind.
    pub payload: [u8; 32],
    pub base_version: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub session: Session,
    pub write: Write,
    pub sequence: u64,
}

macro_rules! redacted_debug {
    ($($ty:ident),+) => {
        $(impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "(redacted)"))
            }
        })+
    };
}

redacted_debug!(
    Account,
    Scope,
    Grant,
    Session,
    CachePartitionKey,
    Write,
    Attempt
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Decision {
    Dispatch(Attempt),
    Verify(Attempt),
    AlreadyConfirmed,
}

/// Bind authenticated evidence to the originating callback and independently observed write.
/// Only a definitive lookup after settlement can establish absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Direct dispatch reply, admissible only while awaiting that reply.
    Committed(Attempt),
    /// Authoritative readback after losing the reply.
    Present(Attempt),
    Absent(Attempt),
    /// Includes a dropped reply, timeout or inconclusive lookup.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Confirmed,
    AlreadyConfirmed,
    PendingVerification,
    Retryable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Denied,
    StaleSession,
    InvalidWrite,
    OperationConflict,
    EvidenceMismatch,
    JournalFull,
    Exhausted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitingReply,
    Verifying,
    Retryable,
    Confirmed,
}

struct Entry {
    attempt: Attempt,
    state: State,
}

/// One bounded window per account. Never evict a deduplication record to admit a write.
const MAX_OPERATIONS: usize = 256;

#[derive(Default)]
struct Journal {
    generation: u64,
    acl_epoch: i64,
    entries: HashMap<[u8; 16], Entry>,
}

#[derive(Clone, Copy)]
struct Attachment {
    session: Session,
    scope: Scope,
    access: Option<Access>,
}

#[derive(Default)]
pub struct SyncFence {
    current: Option<Attachment>,
    journals: HashMap<Account, Journal>,
}

impl SyncFence {
    pub fn stop(&mut self) {
        self.current = None;
    }

    /// Retire the old account before waiting for live authorization, even on invalid input.
    pub fn start_attach(&mut self, scope: Scope) -> Result<Session, Refusal> {
        self.stop();
        if !scope.valid() {
            return Err(Refusal::Denied);
        }
        // A replacement fence sharing the same memory cache must also get fresh keys.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let serial = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Refusal::Exhausted)?;
        let session = Session(serial);
        self.current = Some(Attachment {
            session,
            scope,
            access: None,
        });
        Ok(session)
    }

    fn current(&self, session: Session) -> Result<Attachment, Refusal> {
        self.current
            .filter(|a| a.session == session)
            .ok_or(Refusal::StaleSession)
    }

    pub fn admit(&mut self, session: Session, live: Option<Grant>) -> Result<(), Refusal> {
        let mut active = self.current(session)?;
        let scope = active.scope;
        let Some(grant) =
            live.filter(|g| active.access.is_none() && g.scope == scope && g.node_id.is_none())
        else {
            self.stop();
            return Err(Refusal::Denied);
        };
        let journal = self.journals.entry(scope.account).or_default();
        if scope.generation < journal.generation || scope.acl_epoch < journal.acl_epoch {
            self.stop();
            return Err(Refusal::Denied);
        }
        journal.generation = scope.generation;
        journal.acl_epoch = scope.acl_epoch;
        active.access = Some(grant.access);
        self.current = Some(active);
        Ok(())
    }

    fn authorize(
        &mut self,
        session: Session,
        node_id: i64,
        required: Access,
        live: Option<Grant>,
    ) -> Result<Scope, Refusal> {
        let active = self.current(session)?;
        if let (Some(cap), Some(grant)) = (active.access, live) {
            if node_id > 0
                && grant.scope == active.scope
                && grant.node_id == Some(node_id)
                && (required == Access::ReadOnly || (cap == required && grant.access == required))
            {
                return Ok(active.scope);
            }
        }
        self.stop();
        Err(Refusal::Denied)
    }

    /// Recompute under the slot lock immediately before each cache effect.
    pub fn cache_key(
        &mut self,
        session: Session,
        node_id: i64,
        live: Option<Grant>,
    ) -> Result<CachePartitionKey, Refusal> {
        let scope = self.authorize(session, node_id, Access::ReadOnly, live)?;
        Ok(CachePartitionKey {
            scope,
            session,
            node_id,
        })
    }

    /// Reserve before dispatch. Losing the entire callback leaves the write verification-only.
    /// The caller owns backoff and retry budgets.
    pub fn prepare(
        &mut self,
        session: Session,
        write: Write,
        live: Option<Grant>,
    ) -> Result<Decision, Refusal> {
        let scope = self.authorize(session, write.node_id, Access::ReadWrite, live)?;
        if write.scope != scope {
            return Err(Refusal::Denied);
        }
        if write.operation_id == [0; 16]
            || write.payload == [0; 32]
            || write.base_version.is_some_and(|v| v <= 0)
        {
            return Err(Refusal::InvalidWrite);
        }
        let journal = self
            .journals
            .get_mut(&scope.account)
            .ok_or(Refusal::Denied)?;
        let mut attempt = Attempt {
            session,
            write,
            sequence: 1,
        };
        if let Some(entry) = journal.entries.get_mut(&write.operation_id) {
            if entry.attempt.write != write {
                return Err(Refusal::OperationConflict);
            }
            if entry.state == State::Confirmed {
                return Ok(Decision::AlreadyConfirmed);
            }
            if entry.state != State::Retryable || entry.attempt.session != session {
                // A previous session's absence check cannot authorize dispatch here.
                entry.attempt.session = session;
                entry.state = State::Verifying;
                return Ok(Decision::Verify(entry.attempt));
            }
            attempt.sequence = entry
                .attempt
                .sequence
                .checked_add(1)
                .ok_or(Refusal::Exhausted)?;
        } else if journal.entries.len() >= MAX_OPERATIONS {
            return Err(Refusal::JournalFull);
        }
        journal.entries.insert(
            write.operation_id,
            Entry {
                attempt,
                state: State::AwaitingReply,
            },
        );
        Ok(Decision::Dispatch(attempt))
    }

    /// Apply the confirmation effect only on the first transition to Confirmed.
    pub fn resolve(
        &mut self,
        expected: Attempt,
        live: Option<Grant>,
        evidence: Evidence,
    ) -> Result<Resolution, Refusal> {
        let session = expected.session;
        let scope = self.authorize(session, expected.write.node_id, Access::ReadWrite, live)?;
        let entry = self
            .journals
            .get_mut(&scope.account)
            .and_then(|j| j.entries.get_mut(&expected.write.operation_id))
            .filter(|e| e.attempt == expected)
            .ok_or(Refusal::EvidenceMismatch)?;
        let (state, result) = match (entry.state, evidence) {
            (State::AwaitingReply, Evidence::Committed(a))
            | (State::Verifying, Evidence::Present(a))
                if a == expected =>
            {
                (State::Confirmed, Resolution::Confirmed)
            }
            (State::Confirmed, Evidence::Committed(a) | Evidence::Present(a)) if a == expected => {
                return Ok(Resolution::AlreadyConfirmed);
            }
            (State::Verifying, Evidence::Absent(a)) if a == expected => {
                (State::Retryable, Resolution::Retryable)
            }
            (State::AwaitingReply | State::Verifying, Evidence::Unknown) => {
                (State::Verifying, Resolution::PendingVerification)
            }
            _ => return Err(Refusal::EvidenceMismatch),
        };
        entry.state = state;
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
