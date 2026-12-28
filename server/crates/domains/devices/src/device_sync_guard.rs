//! Stage B (#1039, #1040, #1041). One in-memory FIFO per device sync epoch.
//! Resolve live facts on every transition, including receipt lookup. The caller
//! serializes revocation with dispatch and repeats authorization and idempotency
//! checks in the committing reducer. Never infer a commit from a lost response.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use setjoin_http_wire::eas_sync::RemoteWipe;
use std::collections::VecDeque;
use std::fmt;
use std::time::Instant;

pub const MAX_PENDING: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Scope {
    binding: Binding,
    mailbox: MailboxId,
    generation: Generation,
    epoch: u64,
}

/// Single-use snapshot. Pass missing or denied authority through as `None`
/// so the guard discards the old account even on a failed refresh.
pub struct Access(Scope);

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Access([redacted])")
    }
}

impl Access {
    /// Supply the live enrollment, effective offline policy state, wipe ledger
    /// and a server-issued epoch rotated on every account switch or reset.
    pub fn resolve(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
        state: Option<State>,
        wipe: RemoteWipe,
        epoch: u64,
    ) -> Option<Self> {
        if user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
            || !mailbox.authority().is_owner()
            || user.user() != mailbox.actor()
            || user.generation() != mailbox.generation()
        {
            return None;
        }
        let scope = Scope {
            binding,
            mailbox: mailbox.mailbox(),
            generation: mailbox.generation(),
            epoch,
        };
        Self::checked(scope, user.domain_id()?, user.user(), state, wipe)
    }

    fn checked(
        scope: Scope,
        tenant: i64,
        owner: ActorId,
        state: Option<State>,
        wipe: RemoteWipe,
    ) -> Option<Self> {
        (tenant > 0
            && scope.binding.tenant_id == tenant
            && scope.binding.enrollment.owner == owner
            && scope.generation.0 > 0
            && scope.epoch > 0
            && state == Some(State::Allowed)
            && wipe == RemoteWipe::None)
            .then_some(Self(scope))
    }
}

/// Opaque position in one epoch. Zero is the initial checkpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    scope: Scope,
    position: u64,
}

impl Cursor {
    pub fn position(self) -> u64 {
        self.position
    }
}

impl fmt::Debug for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cursor([redacted])")
    }
}

/// Operation IDs increase strictly within the epoch. Compute the digest over
/// the canonical delta including its target. Never trust a client digest.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Delta {
    pub base: Cursor,
    pub operation_id: u64,
    pub digest: Digest,
}

impl Delta {
    fn end(self) -> Result<Cursor, Denial> {
        let position = self.base.position.checked_add(1).ok_or(Denial::Exhausted)?;
        Ok(Cursor {
            position,
            ..self.base
        })
    }
}

impl fmt::Debug for Delta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Delta([redacted])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Stopped,
    WrongCursor,
    InvalidDelta,
    Conflict,
    Full,
    Exhausted,
    WrongAttempt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Speculative base for the next queued delta only.
    Pending(Cursor),
    /// Exact replay of the most recently confirmed operation.
    Committed(Cursor),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    delta: Delta,
    number: u64,
}

impl Attempt {
    pub fn delta(self) -> Delta {
        self.delta
    }
}

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attempt([redacted])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    Idle,
    Throttled(Instant),
    Send(Attempt),
    /// Outcome unknown. Look up the original operation without applying it.
    Lookup(Attempt),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Ready,
    Throttled(Instant),
    InFlight(Attempt),
}

struct Session {
    committed: Cursor,
    last: Option<Attempt>,
    pending: VecDeque<Delta>,
    delivery: Delivery,
    attempts: u64,
}

/// A stopped guard cannot be reactivated. Discard payloads in the caller's
/// outbox on stop as well. This guard retains only identifiers and digests.
pub struct SyncGuard(Option<Session>);

impl fmt::Debug for SyncGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncGuard([redacted])")
    }
}

impl SyncGuard {
    /// Start at a trusted snapshot position in a fresh epoch.
    pub fn start(live: Option<Access>, position: u64) -> Result<Self, Denial> {
        let scope = live.ok_or(Denial::Stopped)?.0;
        Ok(Self(Some(Session {
            committed: Cursor { scope, position },
            last: None,
            pending: VecDeque::new(),
            delivery: Delivery::Ready,
            attempts: 0,
        })))
    }

    pub fn stop(&mut self) {
        self.0 = None;
    }

    fn session(&mut self, live: Option<Access>) -> Result<&mut Session, Denial> {
        let session = self.0.as_ref().ok_or(Denial::Stopped)?;
        if live.map(|access| access.0) != Some(session.committed.scope) {
            self.stop();
            return Err(Denial::Stopped);
        }
        self.0.as_mut().ok_or(Denial::Stopped)
    }

    /// Refresh on account or policy changes, even while offline or throttled.
    pub fn checkpoint(&mut self, live: Option<Access>) -> Result<Cursor, Denial> {
        Ok(self.session(live)?.committed)
    }

    pub fn enqueue(&mut self, live: Option<Access>, delta: Delta) -> Result<Admission, Denial> {
        let session = self.session(live)?;
        if delta.base.scope != session.committed.scope {
            return Err(Denial::WrongCursor);
        }
        if delta.operation_id == 0 || delta.digest.0 == [0; 32] {
            return Err(Denial::InvalidDelta);
        }
        let last = session.last.map(Attempt::delta);
        if last == Some(delta) {
            return Ok(Admission::Committed(session.committed));
        }
        if session.pending.contains(&delta) {
            return Ok(Admission::Pending(delta.end()?));
        }
        let tail = session.pending.back().copied();
        if tail
            .or(last)
            .is_some_and(|d| d.operation_id >= delta.operation_id)
        {
            return Err(Denial::Conflict);
        }
        let expected = tail
            .map(Delta::end)
            .transpose()?
            .unwrap_or(session.committed);
        if delta.base != expected {
            return Err(Denial::WrongCursor);
        }
        if session.pending.len() >= MAX_PENDING {
            return Err(Denial::Full);
        }
        let end = delta.end()?;
        session.pending.push_back(delta);
        Ok(Admission::Pending(end))
    }

    /// A dropped reply leaves the head in flight. Only a definitive rejection
    /// can make that operation eligible for another send.
    pub fn resume(&mut self, live: Option<Access>, now: Instant) -> Result<Dispatch, Denial> {
        let session = self.session(live)?;
        match session.delivery {
            Delivery::InFlight(attempt) => return Ok(Dispatch::Lookup(attempt)),
            Delivery::Throttled(deadline) if now < deadline => {
                return Ok(Dispatch::Throttled(deadline));
            }
            _ => {}
        }
        let Some(&delta) = session.pending.front() else {
            return Ok(Dispatch::Idle);
        };
        let number = session.attempts.checked_add(1).ok_or(Denial::Exhausted)?;
        let attempt = Attempt { delta, number };
        session.attempts = number;
        session.delivery = Delivery::InFlight(attempt);
        Ok(Dispatch::Send(attempt))
    }

    /// Supply the server's monotonic retry deadline only after verified
    /// non-commit. A missing reply or inconclusive lookup must stay in flight.
    pub fn retry_after(
        &mut self,
        live: Option<Access>,
        attempt: Attempt,
        deadline: Instant,
    ) -> Result<(), Denial> {
        let session = self.session(live)?;
        if session.delivery != Delivery::InFlight(attempt) {
            return Err(Denial::WrongAttempt);
        }
        session.delivery = Delivery::Throttled(deadline);
        Ok(())
    }

    /// Compare the independently verified reducer receipt to the sent delta.
    pub fn confirm(
        &mut self,
        live: Option<Access>,
        attempt: Attempt,
        receipt: Delta,
    ) -> Result<Cursor, Denial> {
        let session = self.session(live)?;
        if receipt != attempt.delta {
            return Err(Denial::Conflict);
        }
        if session.last == Some(attempt) {
            return Ok(session.committed);
        }
        if session.delivery != Delivery::InFlight(attempt) {
            return Err(Denial::WrongAttempt);
        }
        let end = attempt.delta.end()?;
        session.pending.pop_front();
        session.delivery = Delivery::Ready;
        session.last = Some(attempt);
        session.committed = end;
        Ok(end)
    }
}

#[cfg(test)]
mod tests;
