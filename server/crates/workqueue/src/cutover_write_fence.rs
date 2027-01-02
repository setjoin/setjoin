//! Restartable migration work for one mailbox. All times are positive UTC
//! Unix seconds supplied by the trusted caller. Both streams have immutable,
//! dense, one-based positions, including tombstones.
//!
//! The mailbox adapter owns authorization, the drained source attestation,
//! signed cutover evidence and reversible target journal. It must route *every*
//! production write through the same mailbox transaction as [`Store::commit`].
//! Copy and recovery populate staging/reconciliation data only. Neither grants
//! a second production writer. Reload after a conflict or unknown outcome.

use std::sync::atomic::{AtomicU64, Ordering};

use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};

pub type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub run_id: i64,
    pub holder_id: i64,
}

impl Scope {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.mailbox_id > 0 && self.run_id > 0 && self.holder_id > 0
    }
}

/// Independently protected storage metadata. A revision fences competing
/// workers even when the routing epoch has not changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub scope: Scope,
    pub epoch: u64,
    pub revision: u64,
    pub sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub batch_size: u32,
    pub lease_secs: u32,
    pub retry_secs: u32,
    /// Coalesce new target writes without delaying already scheduled work.
    pub delta_delay_secs: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Source,
    Frozen,
    Target { approval_sha256: Digest },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Source,
    Target,
}

/// Stable idempotency key across worker crashes and retries. Source means
/// initial copy and final drain. Target means post-cutover journal recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub scope: Scope,
    pub side: Side,
    pub after: u64,
    pub through: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub batch: Batch,
    pub generation: u64,
    pub expires_utc: i64,
}

/// A durable application receipt, including the immutable journal image digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub sequence: u64,
    pub sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Schedule {
    CaughtUp,
    WaitUntil(i64),
    Ready(Batch),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Advanced,
    AlreadyCommitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    InvalidCheckpoint,
    ClockRegression,
    Overflow,
    Conflict,
    Storage,
    Fenced,
    Incomplete,
    NotDue,
    LeaseLost,
    ReplayMismatch,
}

/// The effect that must accompany a successful checkpoint replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect<'a> {
    Start,
    Write(Side, Entry),
    Freeze,
    Cutover(Digest),
    Schedule,
    Apply(Batch, &'a [Entry]),
}

/// Back this with one durable row per (tenant, mailbox), never one per worker.
/// Load the protected version independently of the checkpoint bytes. Missing
/// state is an error on resume. `None` is insert-only for a new mailbox fence.
///
/// Compare the entire expected version under the mailbox lock. In that same
/// transaction verify the effect against the authoritative inventory/journal,
/// apply it exactly once and persist the supplied version and bytes. Check the
/// signed approval against the frozen version on cutover. Reject competing
/// runs, stale claims and mismatched images. Return success only after a
/// confirmed commit. Never dispatch from an uncommitted claim.
pub trait Store {
    fn load(&mut self, scope: Scope) -> Result<(Version, Vec<u8>), Error>;

    fn commit(
        &mut self,
        expected: Option<Version>,
        next: Version,
        bytes: &[u8],
        effect: Effect<'_>,
    ) -> Result<(), Error>;
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    claim: Claim,
    sha256: Digest,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    head: u64,
    last: Option<Receipt>,
}

impl Progress {
    fn cursor(&self) -> u64 {
        self.last.map_or(0, |r| r.claim.batch.through)
    }

    fn validate(&self, state: &State, side: Side) -> Result<(), Error> {
        let Some(receipt) = self.last else {
            return Ok(());
        };
        let claim = receipt.claim;
        let batch = claim.batch;
        let count = batch
            .through
            .checked_sub(batch.after)
            .ok_or(Error::InvalidCheckpoint)?;
        let claimed_utc = claim
            .expires_utc
            .checked_sub(i64::from(state.policy.lease_secs))
            .ok_or(Error::InvalidCheckpoint)?;
        if batch.scope != state.scope
            || batch.side != side
            || batch.through > self.head
            || !(1..=u64::from(state.policy.batch_size)).contains(&count)
            || !(2..state.revision).contains(&claim.generation)
            || !(1..=state.updated_utc).contains(&claimed_utc)
            || receipt.sha256 == [0; 32]
        {
            return Err(Error::InvalidCheckpoint);
        }
        // Only the revision immediately after a claim is known to be its
        // checkpoint. Later updates may legitimately outlive the lease.
        if claim.generation == state.revision - 1 && claim.expires_utc <= state.updated_utc {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Pending {
    Idle,
    // A retry pins the old upper bound even if the journal has grown.
    Waiting { due_utc: i64, through: Option<u64> },
    Leased(Claim),
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format: u8,
    scope: Scope,
    epoch: u64,
    revision: u64,
    updated_utc: i64,
    policy: Policy,
    phase: Phase,
    source: Progress,
    target: Progress,
    pending: Pending,
}

fn hash(bytes: &[u8]) -> Digest {
    let mut result = [0; 32];
    result.copy_from_slice(digest(&SHA256, bytes).as_ref());
    result
}

fn deadline(now: i64, seconds: u32) -> Result<i64, Error> {
    now.checked_add(i64::from(seconds)).ok_or(Error::Overflow)
}

impl State {
    fn progress(&self, side: Side) -> &Progress {
        match side {
            Side::Source => &self.source,
            Side::Target => &self.target,
        }
    }

    fn progress_mut(&mut self, side: Side) -> &mut Progress {
        match side {
            Side::Source => &mut self.source,
            Side::Target => &mut self.target,
        }
    }

    fn active(&self) -> (Side, &Progress) {
        match self.phase {
            Phase::Source | Phase::Frozen => (Side::Source, &self.source),
            Phase::Target { .. } => (Side::Target, &self.target),
        }
    }

    fn batch(&self, through: Option<u64>) -> Result<Batch, Error> {
        let (side, progress) = self.active();
        let after = progress.cursor();
        let remaining = progress
            .head
            .checked_sub(after)
            .ok_or(Error::InvalidCheckpoint)?;
        let limit = remaining.min(u64::from(self.policy.batch_size));
        let upper = after.checked_add(limit).ok_or(Error::Overflow)?;
        let through = through.unwrap_or(upper);
        if through <= after || through > upper {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(Batch {
            scope: self.scope,
            side,
            after,
            through,
        })
    }

    fn validate(&self) -> Result<(), Error> {
        let p = self.policy;
        if self.format != 1
            || !self.scope.valid()
            || self.epoch == 0
            || self.revision == 0
            || self.updated_utc <= 0
            || self.source.head == 0
            || p.batch_size == 0
            || p.lease_secs == 0
            || p.retry_secs == 0
            || p.delta_delay_secs == 0
        {
            return Err(Error::InvalidCheckpoint);
        }
        match self.phase {
            Phase::Source | Phase::Frozen if self.target.head != 0 => {
                return Err(Error::InvalidCheckpoint)
            }
            Phase::Target { approval_sha256 }
                if approval_sha256 == [0; 32] || self.source.cursor() != self.source.head =>
            {
                return Err(Error::InvalidCheckpoint)
            }
            _ => {}
        }
        self.source.validate(self, Side::Source)?;
        self.target.validate(self, Side::Target)?;
        let (side, progress) = self.active();
        match self.pending {
            Pending::Idle if progress.cursor() == progress.head => Ok(()),
            Pending::Waiting { due_utc, through } if due_utc > 0 => {
                self.batch(through)?;
                // Later writes can shorten the remaining wait but never extend it.
                let max_wait = match (through, side) {
                    (Some(_), _) => p.retry_secs,
                    (None, Side::Target) => p.delta_delay_secs,
                    (None, Side::Source) => 0,
                };
                if due_utc - self.updated_utc > i64::from(max_wait) {
                    return Err(Error::InvalidCheckpoint);
                }
                deadline(due_utc.max(self.updated_utc), p.lease_secs)?;
                Ok(())
            }
            Pending::Leased(c)
                if c.generation >= 2
                    && c.generation <= self.revision
                    && progress
                        .last
                        .is_none_or(|last| last.claim.generation < c.generation)
                    && c.expires_utc > 0
                    && c.batch == self.batch(Some(c.batch.through))? =>
            {
                let claimed_utc = c.expires_utc - i64::from(p.lease_secs);
                if !(1..=self.updated_utc).contains(&claimed_utc)
                    || (c.generation == self.revision && claimed_utc != self.updated_utc)
                {
                    return Err(Error::InvalidCheckpoint);
                }
                if c.batch.through < progress.head {
                    deadline(self.updated_utc, p.lease_secs)?;
                }
                Ok(())
            }
            _ => Err(Error::InvalidCheckpoint),
        }
    }

    fn encode(&self) -> Result<(Version, Vec<u8>), Error> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| Error::InvalidCheckpoint)?;
        let version = Version {
            scope: self.scope,
            epoch: self.epoch,
            revision: self.revision,
            sha256: hash(&bytes),
        };
        Ok((version, bytes))
    }
}

/// A verified view of committed state. Mutations stage a copy and publish it
/// locally only after the store confirms the conditional commit.
pub struct Fence {
    state: State,
    version: Version,
    expired_generation: AtomicU64,
}

impl Fence {
    /// Start from an independently measured, nonempty source inventory.
    pub fn start(
        store: &mut impl Store,
        scope: Scope,
        epoch: u64,
        source_head: u64,
        policy: Policy,
        now_utc: i64,
    ) -> Result<Self, Error> {
        epoch.checked_add(2).ok_or(Error::Overflow)?;
        let state = State {
            format: 1,
            scope,
            epoch,
            revision: 1,
            updated_utc: now_utc,
            policy,
            phase: Phase::Source,
            source: Progress {
                head: source_head,
                last: None,
            },
            target: Progress::default(),
            pending: Pending::Waiting {
                due_utc: now_utc,
                through: None,
            },
        };
        let (version, bytes) = state.encode().map_err(|error| match error {
            Error::InvalidCheckpoint => Error::InvalidInput,
            other => other,
        })?;
        store.commit(None, version, &bytes, Effect::Start)?;
        Ok(Self {
            state,
            version,
            expired_generation: AtomicU64::new(0),
        })
    }

    pub fn resume(store: &mut impl Store, scope: Scope) -> Result<Self, Error> {
        if !scope.valid() {
            return Err(Error::InvalidInput);
        }
        let (version, bytes) = store.load(scope)?;
        // Require our exact format, including explicit nulls and unique fields.
        // State has fixed size and contains no per-entry data.
        if version.scope != scope || bytes.len() > 8192 || hash(&bytes) != version.sha256 {
            return Err(Error::InvalidCheckpoint);
        }
        let state: State = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidCheckpoint)?;
        let (actual, canonical) = state.encode()?;
        if actual != version || canonical != bytes {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(Self {
            state,
            version,
            expired_generation: AtomicU64::new(0),
        })
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn phase(&self) -> Phase {
        self.state.phase
    }

    /// (last confirmed position, inclusive journal head).
    pub fn progress(&self, side: Side) -> (u64, u64) {
        let progress = self.state.progress(side);
        (progress.cursor(), progress.head)
    }

    fn check_time(&self, now_utc: i64) -> Result<(), Error> {
        if now_utc < self.state.updated_utc {
            return Err(Error::ClockRegression);
        }
        // Observing expiry need not commit a revision. A clock rollback must
        // still never revive that generation on this fence.
        if let Pending::Leased(c) = self.state.pending {
            if now_utc >= c.expires_utc {
                self.expired_generation
                    .store(c.generation, Ordering::Relaxed);
            } else if self.expired_generation.load(Ordering::Relaxed) == c.generation {
                return Err(Error::ClockRegression);
            }
        }
        Ok(())
    }

    fn next(&self, now_utc: i64) -> Result<State, Error> {
        self.check_time(now_utc)?;
        let mut next = self.state;
        next.revision = next.revision.checked_add(1).ok_or(Error::Overflow)?;
        next.updated_utc = now_utc;
        Ok(next)
    }

    fn save(
        &mut self,
        store: &mut impl Store,
        next: State,
        effect: Effect<'_>,
    ) -> Result<(), Error> {
        let (version, bytes) = next.encode()?;
        store.commit(Some(self.version), version, &bytes, effect)?;
        self.state = next;
        self.version = version;
        Ok(())
    }

    /// Append exactly one production mutation under the current writer's
    /// independently supplied epoch. Leased and retry ranges stay pinned.
    pub fn write(
        &mut self,
        store: &mut impl Store,
        epoch: u64,
        side: Side,
        entry: Entry,
        now_utc: i64,
    ) -> Result<(), Error> {
        if epoch != self.state.epoch
            || !matches!(
                (self.state.phase, side),
                (Phase::Source, Side::Source) | (Phase::Target { .. }, Side::Target)
            )
        {
            return Err(Error::Fenced);
        }
        let mut next = self.next(now_utc)?;
        let progress = next.progress_mut(side);
        if entry.sha256 == [0; 32]
            || entry.sequence != progress.head.checked_add(1).ok_or(Error::Overflow)?
        {
            return Err(Error::InvalidInput);
        }
        progress.head = entry.sequence;
        if matches!(next.pending, Pending::Idle) {
            let due_utc = match side {
                Side::Source => now_utc,
                Side::Target => deadline(now_utc, next.policy.delta_delay_secs)?,
            };
            next.pending = Pending::Waiting {
                due_utc,
                through: None,
            };
        }
        self.save(store, next, Effect::Write(side, entry))
    }

    /// Close both sides, invalidating any in-flight copy. Final drain can
    /// reclaim the identical range immediately under the new epoch.
    pub fn freeze(
        &mut self,
        store: &mut impl Store,
        drained_head: u64,
        now_utc: i64,
    ) -> Result<(), Error> {
        if self.state.phase != Phase::Source {
            return Err(Error::Fenced);
        }
        if drained_head != self.state.source.head {
            return Err(Error::Incomplete);
        }
        let mut next = self.next(now_utc)?;
        next.epoch = next.epoch.checked_add(1).ok_or(Error::Overflow)?;
        next.phase = Phase::Frozen;
        if let Pending::Leased(c) = next.pending {
            next.pending = Pending::Waiting {
                due_utc: now_utc,
                through: Some(c.batch.through),
            };
        }
        self.save(store, next, Effect::Freeze)
    }

    /// Bind the independently verified signed approval to the exact frozen
    /// checkpoint. A partial drain never opens target writes.
    pub fn cutover(
        &mut self,
        store: &mut impl Store,
        approved: Version,
        approval_sha256: Digest,
        now_utc: i64,
    ) -> Result<(), Error> {
        if self.state.phase != Phase::Frozen
            || self.version != approved
            || approval_sha256 == [0; 32]
        {
            return Err(Error::Fenced);
        }
        if !matches!(self.state.pending, Pending::Idle) {
            return Err(Error::Incomplete);
        }
        let mut next = self.next(now_utc)?;
        next.epoch = next.epoch.checked_add(1).ok_or(Error::Overflow)?;
        next.phase = Phase::Target { approval_sha256 };
        self.save(store, next, Effect::Cutover(approval_sha256))
    }

    /// Read-only scheduling hint. Only a successful claim authorizes dispatch.
    pub fn schedule(&self, now_utc: i64) -> Result<Schedule, Error> {
        self.check_time(now_utc)?;
        let (due, through) = match self.state.pending {
            Pending::Idle => return Ok(Schedule::CaughtUp),
            Pending::Waiting { due_utc, through } => (due_utc, through),
            Pending::Leased(c) => (c.expires_utc, Some(c.batch.through)),
        };
        if now_utc < due {
            return Ok(Schedule::WaitUntil(due));
        }
        Ok(Schedule::Ready(self.state.batch(through)?))
    }

    pub fn claim(&mut self, store: &mut impl Store, now_utc: i64) -> Result<Claim, Error> {
        let Schedule::Ready(batch) = self.schedule(now_utc)? else {
            return Err(Error::NotDue);
        };
        let mut next = self.next(now_utc)?;
        let claim = Claim {
            batch,
            generation: next.revision,
            expires_utc: deadline(now_utc, next.policy.lease_secs)?,
        };
        next.pending = Pending::Leased(claim);
        self.save(store, next, Effect::Schedule)?;
        Ok(claim)
    }

    fn require_live(&self, claim: Claim, now_utc: i64) -> Result<(), Error> {
        if !matches!(self.state.pending, Pending::Leased(current) if current == claim)
            || now_utc >= claim.expires_utc
        {
            return Err(Error::LeaseLost);
        }
        Ok(())
    }

    /// Delay the same range after a failed attempt. No failure, expiry or
    /// restart advances the durable cursor.
    pub fn retry(
        &mut self,
        store: &mut impl Store,
        claim: Claim,
        now_utc: i64,
    ) -> Result<(), Error> {
        self.check_time(now_utc)?;
        self.require_live(claim, now_utc)?;
        let mut next = self.next(now_utc)?;
        next.pending = Pending::Waiting {
            due_utc: deadline(now_utc, next.policy.retry_secs)?,
            through: Some(claim.batch.through),
        };
        self.save(store, next, Effect::Schedule)
    }

    /// Accept only a complete, ordered range. The last confirmed claim per
    /// stream can be retried after a lost reply, even across a restart. Older
    /// or conflicting evidence never authorizes a new effect.
    pub fn checkpoint(
        &mut self,
        store: &mut impl Store,
        claim: Claim,
        entries: &[Entry],
        now_utc: i64,
    ) -> Result<Outcome, Error> {
        self.check_time(now_utc)?;
        let last = self.state.progress(claim.batch.side).last;
        if let Some(last) = last.filter(|r| r.claim == claim) {
            return if verify_range(claim.batch, entries)? == last.sha256 {
                Ok(Outcome::AlreadyCommitted)
            } else {
                Err(Error::ReplayMismatch)
            };
        }
        self.require_live(claim, now_utc)?;
        let mut next = self.next(now_utc)?;
        let sha256 = verify_range(claim.batch, entries)?;
        let progress = next.progress_mut(claim.batch.side);
        progress.last = Some(Receipt { claim, sha256 });
        next.pending = if progress.cursor() == progress.head {
            Pending::Idle
        } else {
            Pending::Waiting {
                due_utc: now_utc,
                through: None,
            }
        };
        self.save(store, next, Effect::Apply(claim.batch, entries))?;
        Ok(Outcome::Advanced)
    }
}

fn verify_range(batch: Batch, entries: &[Entry]) -> Result<Digest, Error> {
    let mut cursor = batch.after;
    let mut images = ring::digest::Context::new(&SHA256);
    for entry in entries {
        cursor = cursor.checked_add(1).ok_or(Error::Overflow)?;
        if entry.sequence != cursor || cursor > batch.through || entry.sha256 == [0; 32] {
            return Err(Error::Incomplete);
        }
        images.update(&entry.sha256);
    }
    if entries.is_empty() || cursor != batch.through {
        return Err(Error::Incomplete);
    }
    let mut result = [0; 32];
    result.copy_from_slice(images.finish().as_ref());
    Ok(result)
}

#[cfg(test)]
mod tests;
