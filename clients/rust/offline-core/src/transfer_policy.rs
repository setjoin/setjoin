//! F12 in-memory upload policy. The host supplies authenticated identities,
//! missing chunks, storage growth, link state and monotonic whole seconds.
//! Keep one ledger per account across files, reconnects and policy changes.
//! No transport, clock, persistence or version writes happen here.

#![forbid(unsafe_code)]

pub use crate::conflict::{ObjectId, Scope};
use std::collections::{btree_map::Entry, BTreeMap};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UploadId {
    pub scope: Scope,
    pub object_id: ObjectId,
    /// Stable across retries, unique per logical edit within the account.
    pub operation_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chunk {
    pub sha256: [u8; 32],
    pub bytes: u64,
}

pub struct UploadPlan {
    /// SHA-256 of the entire target, including reused chunks.
    pub file_sha256: [u8; 32],
    /// Additional storage charged for this edit, independent of wire bytes.
    pub storage_growth: u64,
    /// Missing content in manifest order. Repeated hashes transfer once.
    pub missing: Vec<Chunk>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Offline,
    Online { metered: bool, roaming: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub allow_roaming: bool,
    pub allow_metered: bool,
    pub bytes_per_second: u64,
    /// Cumulative allowance for this ledger, including failed attempts.
    pub metered_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaLevel {
    Account,
    Space,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quota {
    pub used: u64,
    pub limit: u64,
}

impl Quota {
    fn reserve(self, growth: u64, level: QuotaLevel) -> Result<u64, Refusal> {
        // The sum of two u64 values always fits. Report the full deficit
        // even if the existing usage already exceeds a reduced limit.
        let total = u128::from(self.used) + u128::from(growth);
        let shortfall = total.saturating_sub(u128::from(self.limit));
        if shortfall > 0 {
            return Err(Refusal::Quota { level, shortfall });
        }
        u64::try_from(total).map_err(|_| Refusal::Overflow)
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Refusal {
    #[error("wrong account, space or object")]
    WrongScope,
    #[error("missing identity, empty chunk or inconsistent content length")]
    InvalidPlan,
    #[error("space or operation already registered, reuse the existing entry")]
    AlreadyRegistered,
    #[error("unknown operation")]
    UnknownUpload,
    #[error("user paused this file")]
    Paused,
    #[error("wait for connectivity")]
    Offline,
    #[error("roaming disabled")]
    Roaming,
    #[error("metered transfers disabled")]
    Metered,
    #[error("{level:?} quota short by {shortfall} bytes")]
    Quota { level: QuotaLevel, shortfall: u128 },
    #[error("metered budget short by {shortfall} bytes for remaining content")]
    MeteredBudget { shortfall: u128 },
    #[error("increase the zero bandwidth limit")]
    BandwidthDisabled,
    #[error("bandwidth exhausted, retry at second {retry_at}")]
    Throttled { retry_at: u64 },
    #[error("monotonic clock moved backwards")]
    ClockRollback,
    #[error("byte count or time out of range")]
    Overflow,
    #[error("settle the outstanding range first")]
    InFlight,
    #[error("stale, duplicate or oversized acknowledgement")]
    InvalidAck,
    #[error("all missing bytes confirmed, verify the final digest")]
    ReadyToVerify,
    #[error("missing bytes remain unconfirmed")]
    Incomplete,
    #[error("final content digest mismatch")]
    Integrity,
    #[error("version already completed")]
    Completed,
    #[error("upload cancelled, start a new operation")]
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Interrupted,
    Integrity,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum State {
    #[default]
    Active,
    Paused,
    Cancelled,
    Completed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub total_missing: u64,
    pub dispatched: u64,
    pub confirmed: u64,
    pub completed_chunks: usize,
    pub state: State,
    pub failure: Option<Failure>,
}

/// A single dispatch. Return the original grant with its confirmed prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    id: UploadId,
    attempt: u64,
    pub chunk: Chunk,
    pub offset: u64,
    pub bytes: u64,
}

struct Upload {
    id: UploadId,
    plan: UploadPlan,
    progress: Progress,
    offset: u64,
    pending: Option<Grant>,
}

impl Upload {
    fn check(&self, id: &UploadId) -> Result<(), Refusal> {
        if self.id != *id {
            return Err(Refusal::WrongScope);
        }
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), Refusal> {
        match self.progress.state {
            State::Completed => Err(Refusal::Completed),
            State::Cancelled => Err(Refusal::Cancelled),
            State::Active | State::Paused => Ok(()),
        }
    }

    fn close(&mut self, state: State) {
        self.progress.state = state;
        self.progress.failure = None;
        // Retain the identity and receipt to reject replay, not a large manifest.
        self.plan.missing = Vec::new();
    }
}

/// Usage includes all outstanding storage reservations. Finishing converts
/// a reservation to committed usage without a second charge.
pub struct TransferPolicy {
    account_id: String,
    account: Quota,
    spaces: BTreeMap<String, Quota>,
    uploads: BTreeMap<String, Upload>,
    pub limits: Limits,
    second: u64,
    dispatched_this_second: u64,
    metered_used: u64,
}

impl TransferPolicy {
    pub fn new(account_id: String, account: Quota, limits: Limits) -> Self {
        Self {
            account_id,
            account,
            spaces: BTreeMap::new(),
            uploads: BTreeMap::new(),
            limits,
            second: 0,
            dispatched_this_second: 0,
            metered_used: 0,
        }
    }

    pub fn register_space(&mut self, scope: &Scope, quota: Quota) -> Result<(), Refusal> {
        if scope.account_id != self.account_id
            || scope.account_id.trim().is_empty()
            || scope.space_id.trim().is_empty()
        {
            return Err(Refusal::WrongScope);
        }
        match self.spaces.entry(scope.space_id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(quota);
                Ok(())
            }
            Entry::Occupied(_) => Err(Refusal::AlreadyRegistered),
        }
    }

    fn space(&self, scope: &Scope) -> Result<&Quota, Refusal> {
        if scope.account_id != self.account_id {
            return Err(Refusal::WrongScope);
        }
        self.spaces.get(&scope.space_id).ok_or(Refusal::WrongScope)
    }

    /// Changing caps never resets usage, pending ranges or the user's pause.
    pub fn set_quotas(
        &mut self,
        scope: &Scope,
        account_limit: u64,
        space_limit: u64,
    ) -> Result<(), Refusal> {
        self.space(scope)?;
        let space = self
            .spaces
            .get_mut(&scope.space_id)
            .ok_or(Refusal::WrongScope)?;
        space.limit = space_limit;
        self.account.limit = account_limit;
        Ok(())
    }

    pub fn start(&mut self, id: &UploadId, mut plan: UploadPlan) -> Result<(), Refusal> {
        let space = self.space(&id.scope)?;
        if id.object_id.0.trim().is_empty() || id.operation_id.trim().is_empty() {
            return Err(Refusal::InvalidPlan);
        }
        if self.uploads.contains_key(&id.operation_id) {
            return Err(Refusal::AlreadyRegistered);
        }
        let mut seen = BTreeMap::new();
        let mut total_missing = 0_u64;
        for chunk in &plan.missing {
            if chunk.bytes == 0 {
                return Err(Refusal::InvalidPlan);
            }
            match seen.insert(chunk.sha256, chunk.bytes) {
                Some(bytes) if bytes != chunk.bytes => return Err(Refusal::InvalidPlan),
                Some(_) => continue,
                None => {
                    total_missing = total_missing
                        .checked_add(chunk.bytes)
                        .ok_or(Refusal::Overflow)?;
                }
            }
        }
        plan.missing
            .retain(|chunk| seen.remove(&chunk.sha256).is_some());
        let account_used = self
            .account
            .reserve(plan.storage_growth, QuotaLevel::Account)?;
        let space_used = space.reserve(plan.storage_growth, QuotaLevel::Space)?;
        let space = self
            .spaces
            .get_mut(&id.scope.space_id)
            .ok_or(Refusal::WrongScope)?;
        space.used = space_used;
        self.account.used = account_used;
        self.uploads.insert(
            id.operation_id.clone(),
            Upload {
                id: id.clone(),
                plan,
                progress: Progress {
                    total_missing,
                    ..Progress::default()
                },
                offset: 0,
                pending: None,
            },
        );
        Ok(())
    }

    fn upload(&self, id: &UploadId) -> Result<&Upload, Refusal> {
        let upload = self
            .uploads
            .get(&id.operation_id)
            .ok_or(Refusal::UnknownUpload)?;
        upload.check(id)?;
        Ok(upload)
    }

    fn upload_mut(&mut self, id: &UploadId) -> Result<&mut Upload, Refusal> {
        let upload = self
            .uploads
            .get_mut(&id.operation_id)
            .ok_or(Refusal::UnknownUpload)?;
        upload.check(id)?;
        Ok(upload)
    }

    pub fn progress(&self, id: &UploadId) -> Result<Progress, Refusal> {
        Ok(self.upload(id)?.progress)
    }

    pub fn failed_files<'a>(
        &'a self,
        scope: &'a Scope,
    ) -> impl Iterator<Item = (&'a UploadId, Failure)> {
        self.uploads.values().filter_map(move |upload| {
            let failure = upload.progress.failure?;
            (&upload.id.scope == scope).then_some((&upload.id, failure))
        })
    }

    pub fn set_paused(&mut self, id: &UploadId, paused: bool) -> Result<(), Refusal> {
        let upload = self.upload_mut(id)?;
        upload.ensure_open()?;
        upload.progress.state = if paused { State::Paused } else { State::Active };
        Ok(())
    }

    /// Abandon an unpublished edit. Release its storage reservation only,
    /// leaving dispatched bytes charged and the operation ID retired.
    pub fn cancel(&mut self, id: &UploadId) -> Result<(), Refusal> {
        let upload = self.upload(id)?;
        upload.ensure_open()?;
        if upload.pending.is_some() {
            return Err(Refusal::InFlight);
        }
        let growth = upload.plan.storage_growth;
        let account_used = self
            .account
            .used
            .checked_sub(growth)
            .ok_or(Refusal::Overflow)?;
        let space = self
            .spaces
            .get_mut(&id.scope.space_id)
            .ok_or(Refusal::WrongScope)?;
        let space_used = space.used.checked_sub(growth).ok_or(Refusal::Overflow)?;
        let upload = self
            .uploads
            .get_mut(&id.operation_id)
            .ok_or(Refusal::UnknownUpload)?;
        upload.close(State::Cancelled);
        space.used = space_used;
        self.account.used = account_used;
        Ok(())
    }

    fn ready(&self, id: &UploadId, network: Network) -> Result<&Upload, Refusal> {
        let upload = self.upload(id)?;
        upload.ensure_open()?;
        if upload.progress.state == State::Paused {
            return Err(Refusal::Paused);
        }
        if upload.pending.is_some() {
            return Err(Refusal::InFlight);
        }
        let Network::Online { roaming, metered } = network else {
            return Err(Refusal::Offline);
        };
        if roaming && !self.limits.allow_roaming {
            return Err(Refusal::Roaming);
        }
        if metered && !self.limits.allow_metered {
            return Err(Refusal::Metered);
        }
        self.account.reserve(0, QuotaLevel::Account)?;
        self.space(&id.scope)?.reserve(0, QuotaLevel::Space)?;
        Ok(upload)
    }

    /// Charge at dispatch, including retries. Unconfirmed bytes never refund
    /// network budget. Each grant is bounded by one chunk and one fixed second.
    pub fn dispatch(
        &mut self,
        id: &UploadId,
        network: Network,
        second: u64,
    ) -> Result<Grant, Refusal> {
        let upload = self.ready(id, network)?;
        let progress = upload.progress;
        let chunk = *upload
            .plan
            .missing
            .get(progress.completed_chunks)
            .ok_or(Refusal::ReadyToVerify)?;
        if second < self.second {
            return Err(Refusal::ClockRollback);
        }
        let spent = if second == self.second {
            self.dispatched_this_second
        } else {
            0
        };
        let rate = self.limits.bytes_per_second;
        if rate == 0 {
            return Err(Refusal::BandwidthDisabled);
        }
        let available = rate.saturating_sub(spent);
        if available == 0 {
            return Err(Refusal::Throttled {
                retry_at: second.checked_add(1).ok_or(Refusal::Overflow)?,
            });
        }
        let mut bytes = chunk
            .bytes
            .checked_sub(upload.offset)
            .ok_or(Refusal::Overflow)?
            .min(available);
        let mut metered_used = self.metered_used;
        if matches!(network, Network::Online { metered: true, .. }) {
            let budget = self.limits.metered_bytes.saturating_sub(metered_used);
            if budget == 0 {
                let remaining = progress
                    .total_missing
                    .checked_sub(progress.confirmed)
                    .ok_or(Refusal::Overflow)?;
                let over = metered_used.saturating_sub(self.limits.metered_bytes);
                let shortfall = u128::from(over) + u128::from(remaining);
                return Err(Refusal::MeteredBudget { shortfall });
            }
            bytes = bytes.min(budget);
            metered_used = metered_used.checked_add(bytes).ok_or(Refusal::Overflow)?;
        }
        let dispatched = progress
            .dispatched
            .checked_add(bytes)
            .ok_or(Refusal::Overflow)?;
        let window = spent.checked_add(bytes).ok_or(Refusal::Overflow)?;
        let grant = Grant {
            id: id.clone(),
            attempt: dispatched,
            chunk,
            offset: upload.offset,
            bytes,
        };
        let upload = self.upload_mut(id)?;
        upload.progress.dispatched = dispatched;
        upload.pending = Some(grant.clone());
        self.second = second;
        self.dispatched_this_second = window;
        self.metered_used = metered_used;
        Ok(grant)
    }

    /// Settle once, even while paused or offline. Report only the contiguous
    /// prefix confirmed by the receiver, zero for a wholly unconfirmed attempt.
    pub fn acknowledge(&mut self, grant: &Grant, confirmed: u64) -> Result<(), Refusal> {
        let upload = self.upload_mut(&grant.id)?;
        if upload.pending.as_ref() != Some(grant) || confirmed > grant.bytes {
            return Err(Refusal::InvalidAck);
        }
        let mut progress = upload.progress;
        progress.confirmed = progress
            .confirmed
            .checked_add(confirmed)
            .ok_or(Refusal::Overflow)?;
        let mut offset = upload
            .offset
            .checked_add(confirmed)
            .ok_or(Refusal::Overflow)?;
        if offset == grant.chunk.bytes {
            progress.completed_chunks = progress
                .completed_chunks
                .checked_add(1)
                .ok_or(Refusal::Overflow)?;
            offset = 0;
        }
        progress.failure = (confirmed < grant.bytes).then_some(Failure::Interrupted);
        upload.progress = progress;
        upload.offset = offset;
        upload.pending = None;
        Ok(())
    }

    /// Supply the measured digest of the assembled file. Only the first
    /// successful transition may authorize a version for this operation ID.
    pub fn finish(
        &mut self,
        id: &UploadId,
        network: Network,
        measured_sha256: [u8; 32],
    ) -> Result<(), Refusal> {
        let upload = self.ready(id, network)?;
        if upload.progress.confirmed != upload.progress.total_missing {
            return Err(Refusal::Incomplete);
        }
        if upload.plan.file_sha256 != measured_sha256 {
            self.upload_mut(id)?.progress.failure = Some(Failure::Integrity);
            return Err(Refusal::Integrity);
        }
        self.upload_mut(id)?.close(State::Completed);
        Ok(())
    }
}
