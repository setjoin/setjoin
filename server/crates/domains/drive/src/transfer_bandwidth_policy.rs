//! F12 Stage A. Keep one in-memory controller per authenticated account across
//! reconnects and policy changes. The host supplies trusted missing chunks,
//! storage growth, network observations and monotonic whole seconds. Only the
//! receiver can confirm bytes. Drive still owns live authorization, durable
//! replay protection and atomic publication under the original operation ID.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, NodeId, OperationId, SpaceId};
use sha2::{Digest, Sha256};
use std::collections::{btree_map::Entry, BTreeMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferId {
    pub account: ActorId,
    pub space: SpaceId,
    pub file: NodeId,
    pub operation: OperationId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub sha256: [u8; 32],
    pub bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UploadPlan {
    /// Whole target, including retained content.
    pub file_bytes: u64,
    pub file_sha256: [u8; 32],
    /// Incremental storage charge, independent of wire traffic.
    pub storage_growth: u64,
    /// Missing chunks in manifest order. Repeated content travels once.
    pub missing: Vec<Chunk>,
}

impl UploadPlan {
    fn normalize(&mut self) -> Result<u64, Refusal> {
        let mut seen = BTreeMap::new();
        let mut total = 0_u64;
        let mut manifest_bytes = 0_u64;
        for chunk in &self.missing {
            if chunk.bytes == 0 {
                return Err(Refusal::InvalidPlan);
            }
            match seen.insert(chunk.sha256, chunk.bytes) {
                Some(size) if size != chunk.bytes => return Err(Refusal::InvalidPlan),
                Some(_) => {}
                None => total = total.checked_add(chunk.bytes).ok_or(Refusal::Overflow)?,
            }
            // Repeated chunks occupy space at every ordinal but travel only once.
            manifest_bytes = manifest_bytes
                .checked_add(chunk.bytes)
                .ok_or(Refusal::Overflow)?;
        }
        if manifest_bytes > self.file_bytes || self.file_bytes.checked_mul(8).is_none() {
            // SHA-256 encodes the message length in a 64-bit bit count.
            return Err(Refusal::InvalidPlan);
        }
        self.missing.retain(|c| seen.remove(&c.sha256).is_some());
        Ok(total)
    }

    fn verify(&self, assembled: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Result<(), Refusal> {
        let mut remaining = self.file_bytes;
        let mut hash = Sha256::new();
        for part in assembled {
            let bytes = part.as_ref();
            let len = u64::try_from(bytes.len()).map_err(|_| Refusal::Overflow)?;
            remaining = remaining.checked_sub(len).ok_or(Refusal::Integrity)?;
            hash.update(bytes);
        }
        let measured: [u8; 32] = hash.finalize().into();
        if remaining != 0 || measured != self.file_sha256 {
            return Err(Refusal::Integrity);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Offline,
    Online { roaming: bool, metered: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub allow_roaming: bool,
    pub allow_metered: bool,
    pub bytes_per_second: u64,
    /// Cumulative allowance for this account, including retries.
    pub metered_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    pub used: u64,
    pub limit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaLevel {
    Account,
    Space,
}

impl Quota {
    fn reserve(self, growth: u64, level: QuotaLevel) -> Result<u64, Refusal> {
        let total = u128::from(self.used)
            .checked_add(u128::from(growth))
            .ok_or(Refusal::Overflow)?;
        let shortfall = total.saturating_sub(u128::from(self.limit));
        if shortfall > 0 {
            return Err(Refusal::Quota { level, shortfall });
        }
        u64::try_from(total).map_err(|_| Refusal::Overflow)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    WrongScope,
    DuplicateSpace,
    UnknownTransfer,
    InvalidPlan,
    ConflictingReplay,
    UserPaused,
    Offline,
    Roaming,
    Metered,
    Quota { level: QuotaLevel, shortfall: u128 },
    MeteredBudget { shortfall: u128 },
    BandwidthDisabled,
    Throttled { retry_at: u64 },
    ClockRollback,
    Overflow,
    InFlight,
    InvalidAck,
    ReadyToVerify,
    Incomplete,
    Integrity,
    AlreadyVerified,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    UserPaused,
    Verified,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Interrupted,
    Integrity,
}

/// Return this exact grant with the receiver's confirmed prefix. The attempt
/// distinguishes retries even when the chunk, offset and size are identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    id: TransferId,
    attempt: u64,
    pub chunk: Chunk,
    /// Receiver-confirmed offset within this chunk.
    pub offset: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub state: State,
    pub failure: Option<Failure>,
    pub total_missing: u64,
    /// The only progress numerator. Excludes reused and unacknowledged bytes.
    pub confirmed: u64,
    /// Network cost only. Retries can make this exceed total_missing.
    pub dispatched: u64,
    pub completed_chunks: usize,
    /// Reconcile this attempt with the receiver before dispatching again.
    pub pending: Option<Grant>,
}

struct Upload {
    id: TransferId,
    plan: UploadPlan,
    progress: Progress,
    offset: u64,
}

impl Upload {
    fn check_id(&self, id: TransferId) -> Result<(), Refusal> {
        if self.id != id {
            return Err(Refusal::WrongScope);
        }
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), Refusal> {
        match self.progress.state {
            State::Verified => Err(Refusal::AlreadyVerified),
            State::Cancelled => Err(Refusal::Cancelled),
            State::UserPaused | State::Active => Ok(()),
        }
    }

    fn close(&mut self, state: State) {
        self.progress.state = state;
        self.progress.failure = None;
        self.plan.missing = Vec::new();
    }
}

#[derive(Clone, Copy, Default)]
struct Bandwidth {
    second: u64,
    spent: u64,
    metered_used: u64,
}

/// Account and space usage both include outstanding reservations. Sharing
/// one rate window across spaces prevents reconnects from resetting spend.
pub struct TransferBandwidthPolicy {
    account: ActorId,
    quota: Quota,
    spaces: BTreeMap<SpaceId, Quota>,
    uploads: BTreeMap<[u8; 16], Upload>,
    pub limits: Limits,
    bandwidth: Bandwidth,
}

impl TransferBandwidthPolicy {
    pub fn new(account: ActorId, quota: Quota, limits: Limits) -> Self {
        Self {
            account,
            quota,
            spaces: BTreeMap::new(),
            uploads: BTreeMap::new(),
            limits,
            bandwidth: Bandwidth::default(),
        }
    }

    pub fn register_space(&mut self, space: SpaceId, quota: Quota) -> Result<(), Refusal> {
        let Entry::Vacant(entry) = self.spaces.entry(space) else {
            return Err(Refusal::DuplicateSpace);
        };
        entry.insert(quota);
        Ok(())
    }

    /// Recheck new caps on every dispatch and final verification. Preserve
    /// reservations, explicit pauses and previously spent bandwidth.
    pub fn set_quotas(
        &mut self,
        space: SpaceId,
        account_limit: u64,
        space_limit: u64,
    ) -> Result<(), Refusal> {
        self.spaces
            .get_mut(&space)
            .ok_or(Refusal::WrongScope)?
            .limit = space_limit;
        self.quota.limit = account_limit;
        Ok(())
    }

    fn upload(&self, id: TransferId) -> Result<&Upload, Refusal> {
        let upload = self
            .uploads
            .get(&id.operation.0)
            .ok_or(Refusal::UnknownTransfer)?;
        upload.check_id(id)?;
        Ok(upload)
    }

    fn upload_mut(&mut self, id: TransferId) -> Result<&mut Upload, Refusal> {
        let upload = self
            .uploads
            .get_mut(&id.operation.0)
            .ok_or(Refusal::UnknownTransfer)?;
        upload.check_id(id)?;
        Ok(upload)
    }

    pub fn progress(&self, id: TransferId) -> Result<Progress, Refusal> {
        Ok(self.upload(id)?.progress)
    }

    /// An identical retry returns the existing checkpoint, including any
    /// unsettled grant. It never clears a pause or reserves storage twice.
    pub fn start_or_resume(
        &mut self,
        id: TransferId,
        mut plan: UploadPlan,
    ) -> Result<Progress, Refusal> {
        if id.account != self.account {
            return Err(Refusal::WrongScope);
        }
        if id.operation.0 == [0; 16] {
            return Err(Refusal::InvalidPlan);
        }
        let total_missing = plan.normalize()?;
        let slot = match self.uploads.entry(id.operation.0) {
            Entry::Vacant(slot) => slot,
            Entry::Occupied(existing) => {
                let upload = existing.get();
                upload.check_id(id)?;
                upload.ensure_open()?;
                if upload.plan != plan {
                    return Err(Refusal::ConflictingReplay);
                }
                return Ok(upload.progress);
            }
        };
        let space = self.spaces.get_mut(&id.space).ok_or(Refusal::WrongScope)?;
        let account_used = self
            .quota
            .reserve(plan.storage_growth, QuotaLevel::Account)?;
        let space_used = space.reserve(plan.storage_growth, QuotaLevel::Space)?;
        let progress = Progress {
            state: State::Active,
            failure: None,
            total_missing,
            confirmed: 0,
            dispatched: 0,
            completed_chunks: 0,
            pending: None,
        };
        space.used = space_used;
        self.quota.used = account_used;
        slot.insert(Upload {
            id,
            plan,
            progress,
            offset: 0,
        });
        Ok(progress)
    }

    pub fn set_paused(&mut self, id: TransferId, paused: bool) -> Result<(), Refusal> {
        let upload = self.upload_mut(id)?;
        upload.ensure_open()?;
        upload.progress.state = if paused {
            State::UserPaused
        } else {
            State::Active
        };
        Ok(())
    }

    /// Release only uncommitted storage. Keep the operation retired and all
    /// attempts charged to their original network budgets.
    pub fn cancel(&mut self, id: TransferId) -> Result<(), Refusal> {
        let upload = self.upload(id)?;
        upload.ensure_open()?;
        if upload.progress.pending.is_some() {
            return Err(Refusal::InFlight);
        }
        let growth = upload.plan.storage_growth;
        let space = self.spaces.get_mut(&id.space).ok_or(Refusal::WrongScope)?;
        let account_used = self
            .quota
            .used
            .checked_sub(growth)
            .ok_or(Refusal::Overflow)?;
        let space_used = space.used.checked_sub(growth).ok_or(Refusal::Overflow)?;
        let upload = self
            .uploads
            .get_mut(&id.operation.0)
            .ok_or(Refusal::UnknownTransfer)?;
        upload.close(State::Cancelled);
        self.quota.used = account_used;
        space.used = space_used;
        Ok(())
    }

    fn ready(&self, id: TransferId, network: Network) -> Result<&Upload, Refusal> {
        let upload = self.upload(id)?;
        upload.ensure_open()?;
        if upload.progress.state == State::UserPaused {
            return Err(Refusal::UserPaused);
        }
        if upload.progress.pending.is_some() {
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
        self.quota.reserve(0, QuotaLevel::Account)?;
        self.spaces
            .get(&id.space)
            .ok_or(Refusal::WrongScope)?
            .reserve(0, QuotaLevel::Space)?;
        Ok(upload)
    }

    /// Observe the current policy decision without spending bandwidth.
    /// A permitted range never crosses a chunk or a fixed one-second budget.
    pub fn allowance(&self, id: TransferId, network: Network, second: u64) -> Result<u64, Refusal> {
        self.next_grant(id, network, second)
            .map(|(grant, _)| grant.bytes)
    }

    fn next_grant(
        &self,
        id: TransferId,
        network: Network,
        second: u64,
    ) -> Result<(Grant, Bandwidth), Refusal> {
        let upload = self.ready(id, network)?;
        let chunk = *upload
            .plan
            .missing
            .get(upload.progress.completed_chunks)
            .ok_or(Refusal::ReadyToVerify)?;
        let mut budget = self.bandwidth;
        if second < budget.second {
            return Err(Refusal::ClockRollback);
        }
        if self.limits.bytes_per_second == 0 {
            return Err(Refusal::BandwidthDisabled);
        }
        if second > budget.second {
            budget.second = second;
            budget.spent = 0;
        }
        let available = self.limits.bytes_per_second.saturating_sub(budget.spent);
        if available == 0 {
            return Err(Refusal::Throttled {
                retry_at: second.checked_add(1).ok_or(Refusal::Overflow)?,
            });
        }
        let remaining = chunk
            .bytes
            .checked_sub(upload.offset)
            .ok_or(Refusal::Overflow)?;
        let mut bytes = remaining.min(available);
        if matches!(network, Network::Online { metered: true, .. }) {
            bytes = bytes.min(
                self.limits
                    .metered_bytes
                    .saturating_sub(budget.metered_used),
            );
            if bytes == 0 {
                let outstanding = upload
                    .progress
                    .total_missing
                    .checked_sub(upload.progress.confirmed)
                    .ok_or(Refusal::Overflow)?;
                let over = budget
                    .metered_used
                    .saturating_sub(self.limits.metered_bytes);
                let shortfall = u128::from(over)
                    .checked_add(u128::from(outstanding))
                    .ok_or(Refusal::Overflow)?;
                return Err(Refusal::MeteredBudget { shortfall });
            }
            budget.metered_used = budget
                .metered_used
                .checked_add(bytes)
                .ok_or(Refusal::Overflow)?;
        }
        budget.spent = budget.spent.checked_add(bytes).ok_or(Refusal::Overflow)?;
        let attempt = upload
            .progress
            .dispatched
            .checked_add(bytes)
            .ok_or(Refusal::Overflow)?;
        let grant = Grant {
            id,
            attempt,
            chunk,
            offset: upload.offset,
            bytes,
        };
        Ok((grant, budget))
    }

    pub fn dispatch(
        &mut self,
        id: TransferId,
        network: Network,
        second: u64,
    ) -> Result<Grant, Refusal> {
        let (grant, budget) = self.next_grant(id, network, second)?;
        let progress = &mut self.upload_mut(id)?.progress;
        progress.dispatched = grant.attempt;
        progress.pending = Some(grant);
        self.bandwidth = budget;
        Ok(grant)
    }

    /// Settle an attempt once, even offline or paused. On interruption pass
    /// only the confirmed prefix (zero if none). Retry from that exact offset.
    pub fn acknowledge(&mut self, grant: Grant, confirmed: u64) -> Result<(), Refusal> {
        let upload = self.upload_mut(grant.id)?;
        let mut progress = upload.progress;
        if progress.pending != Some(grant) || confirmed > grant.bytes {
            return Err(Refusal::InvalidAck);
        }
        let mut offset = upload
            .offset
            .checked_add(confirmed)
            .ok_or(Refusal::Overflow)?;
        progress.confirmed = progress
            .confirmed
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
        progress.pending = None;
        upload.progress = progress;
        upload.offset = offset;
        Ok(())
    }

    /// Hash the receiver's entire assembled file in order, including reused
    /// content. Only the first success yields a version-save operation.
    pub fn finish(
        &mut self,
        id: TransferId,
        network: Network,
        assembled: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<OperationId, Refusal> {
        let upload = self.ready(id, network)?;
        if upload.progress.confirmed != upload.progress.total_missing {
            return Err(Refusal::Incomplete);
        }
        if let Err(error) = upload.plan.verify(assembled) {
            self.upload_mut(id)?.progress.failure = Some(Failure::Integrity);
            return Err(error);
        }
        self.upload_mut(id)?.close(State::Verified);
        Ok(id.operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIFI: Network = Network::Online {
        roaming: false,
        metered: false,
    };
    const METERED: Network = Network::Online {
        roaming: false,
        metered: true,
    };
    const ROAMING: Network = Network::Online {
        roaming: true,
        metered: true,
    };

    fn id(tag: u8) -> TransferId {
        TransferId {
            account: ActorId::new(1).unwrap(),
            space: SpaceId::new(2).unwrap(),
            file: NodeId::new(3).unwrap(),
            operation: OperationId([tag; 16]),
        }
    }

    fn policy() -> TransferBandwidthPolicy {
        let quota = Quota { used: 0, limit: 6 };
        let limits = Limits {
            allow_roaming: false,
            allow_metered: false,
            bytes_per_second: 10,
            metered_bytes: 10,
        };
        let mut policy = TransferBandwidthPolicy::new(id(1).account, quota, limits);
        policy.register_space(id(1).space, quota).unwrap();
        policy
    }

    fn chunk(bytes: &[u8]) -> Chunk {
        Chunk {
            sha256: Sha256::digest(bytes).into(),
            bytes: u64::try_from(bytes.len()).unwrap(),
        }
    }

    fn plan() -> UploadPlan {
        UploadPlan {
            file_bytes: 6,
            file_sha256: Sha256::digest(b"abcdef").into(),
            storage_growth: 6,
            missing: vec![chunk(b"abcdef")],
        }
    }

    #[test]
    fn repeated_chunks_must_fit_before_reserving_quota() -> Result<(), Refusal> {
        let mut policy = policy();
        let id = id(1);
        let repeated = chunk(b"abc");
        let edit = |count| UploadPlan {
            file_sha256: Sha256::digest(b"abcabc").into(),
            missing: vec![repeated; count],
            ..plan()
        };
        assert_eq!(
            policy.start_or_resume(id, edit(3)),
            Err(Refusal::InvalidPlan)
        );
        assert_eq!(policy.progress(id), Err(Refusal::UnknownTransfer));

        let initial = policy.start_or_resume(id, edit(2))?;
        assert_eq!(initial.total_missing, 3);
        assert_eq!(
            policy.start_or_resume(id, edit(3)),
            Err(Refusal::InvalidPlan)
        );
        assert_eq!(policy.progress(id)?, initial);
        let grant = policy.dispatch(id, WIFI, 0)?;
        policy.acknowledge(grant, 3)?;
        assert_eq!(policy.finish(id, WIFI, [b"abcabc"]), Ok(id.operation));
        Ok(())
    }

    #[test]
    fn partial_edit_counts_missing_content_once_and_hashes_the_whole_file() -> Result<(), Refusal> {
        let mut policy = policy();
        let id = id(1);
        policy.set_quotas(id.space, 0, 0)?;
        let edit = UploadPlan {
            file_bytes: 8,
            file_sha256: Sha256::digest(b"abcdcdxy").into(),
            storage_growth: 0,
            missing: vec![chunk(b"cd"), chunk(b"cd"), chunk(b"xy")],
        };
        let initial = policy.start_or_resume(id, edit)?;
        assert_eq!((initial.confirmed, initial.total_missing), (0, 4));
        assert_eq!(
            policy.finish(id, WIFI, [b"abcdcdxy"]),
            Err(Refusal::Incomplete)
        );
        for expected in [chunk(b"cd"), chunk(b"xy")] {
            let grant = policy.dispatch(id, WIFI, 0)?;
            assert_eq!((grant.chunk, grant.offset, grant.bytes), (expected, 0, 2));
            policy.acknowledge(grant, 2)?;
        }
        let progress = policy.progress(id)?;
        assert_eq!(
            (
                progress.confirmed,
                progress.dispatched,
                progress.completed_chunks
            ),
            (4, 4, 2)
        );
        assert_eq!(policy.allowance(id, WIFI, 0), Err(Refusal::ReadyToVerify));
        for wrong in [b"cdxy".as_slice(), b"zzcdcdxy", b"abcdcdxy!"] {
            assert_eq!(policy.finish(id, WIFI, [wrong]), Err(Refusal::Integrity));
            assert_eq!(policy.progress(id)?.failure, Some(Failure::Integrity));
        }
        assert_eq!(
            policy.finish(id, WIFI, [b"abcd", b"cdxy"]),
            Ok(id.operation)
        );
        assert_eq!(policy.progress(id)?.failure, None);
        assert_eq!(policy.progress(id)?.state, State::Verified);
        assert_eq!(
            policy.finish(id, WIFI, [b"abcdcdxy"]),
            Err(Refusal::AlreadyVerified)
        );
        assert_eq!(
            policy.start_or_resume(id, plan()),
            Err(Refusal::AlreadyVerified)
        );
        assert_eq!(policy.cancel(id), Err(Refusal::AlreadyVerified));
        Ok(())
    }

    #[test]
    fn interrupted_attempts_resume_only_from_the_confirmed_prefix() -> Result<(), Refusal> {
        let mut policy = policy();
        let id = id(1);
        policy.start_or_resume(id, plan())?;
        let first = policy.dispatch(id, WIFI, 0)?;
        let pending = policy.start_or_resume(id, plan())?;
        assert_eq!(pending.pending, Some(first));
        assert_eq!(pending.confirmed, 0);
        assert_eq!(policy.dispatch(id, WIFI, 0), Err(Refusal::InFlight));
        assert_eq!(policy.acknowledge(first, 7), Err(Refusal::InvalidAck));
        assert_eq!(policy.progress(id)?, pending);
        policy.acknowledge(first, 2)?;
        let checkpoint = policy.start_or_resume(id, plan())?;
        assert_eq!(checkpoint.failure, Some(Failure::Interrupted));
        assert_eq!(checkpoint.confirmed, 2);
        assert_eq!(policy.start_or_resume(id, plan())?, checkpoint);
        let lost = policy.dispatch(id, WIFI, 0)?;
        assert_eq!((lost.offset, lost.bytes), (2, 4));
        policy.acknowledge(lost, 0)?;
        let retry = policy.dispatch(id, WIFI, 1)?;
        assert_eq!((retry.offset, retry.bytes), (2, 4));
        assert_eq!(policy.acknowledge(lost, 4), Err(Refusal::InvalidAck));
        assert_eq!(policy.progress(id)?.confirmed, 2);
        policy.acknowledge(retry, 4)?;
        assert_eq!(policy.acknowledge(retry, 4), Err(Refusal::InvalidAck));
        let done = policy.progress(id)?;
        assert_eq!(
            (done.confirmed, done.dispatched, done.failure),
            (6, 14, None)
        );
        assert_eq!(policy.finish(id, WIFI, [b"abcdef"]), Ok(id.operation));
        assert_eq!(policy.dispatch(id, WIFI, 2), Err(Refusal::AlreadyVerified));
        Ok(())
    }

    #[test]
    fn only_explicit_resume_clears_pause_and_rechecks_all_policies() -> Result<(), Refusal> {
        let mut policy = policy();
        let id = id(1);
        policy.start_or_resume(id, plan())?;
        let grant = policy.dispatch(id, WIFI, 1)?;
        policy.set_paused(id, true)?;
        policy.set_quotas(id.space, 5, 4)?;
        assert_eq!(policy.dispatch(id, ROAMING, 0), Err(Refusal::UserPaused));
        policy.acknowledge(grant, 3)?;
        assert_eq!(policy.start_or_resume(id, plan())?.state, State::UserPaused);
        for network in [Network::Offline, ROAMING, METERED, WIFI] {
            assert_eq!(policy.allowance(id, network, 2), Err(Refusal::UserPaused));
            assert_eq!(
                policy.finish(id, network, [b"abcdef"]),
                Err(Refusal::UserPaused)
            );
        }
        policy.set_paused(id, false)?;
        assert_eq!(
            policy.allowance(id, Network::Offline, 2),
            Err(Refusal::Offline)
        );
        assert_eq!(policy.allowance(id, ROAMING, 2), Err(Refusal::Roaming));
        policy.limits.allow_roaming = true;
        assert_eq!(policy.allowance(id, ROAMING, 2), Err(Refusal::Metered));
        policy.limits.allow_metered = true;
        assert_eq!(
            policy.allowance(id, ROAMING, 2),
            Err(Refusal::Quota {
                level: QuotaLevel::Account,
                shortfall: 1
            })
        );
        policy.set_quotas(id.space, 6, 4)?;
        assert_eq!(
            policy.allowance(id, WIFI, 2),
            Err(Refusal::Quota {
                level: QuotaLevel::Space,
                shortfall: 2
            })
        );
        policy.set_quotas(id.space, 6, 6)?;
        let retry = policy.dispatch(id, ROAMING, 2)?;
        assert_eq!((retry.offset, retry.bytes), (3, 3));
        policy.acknowledge(retry, 3)?;
        policy.set_paused(id, true)?;
        assert_eq!(
            policy.finish(id, WIFI, [b"abcdef"]),
            Err(Refusal::UserPaused)
        );
        policy.set_paused(id, false)?;
        policy.set_quotas(id.space, 0, 6)?;
        assert_eq!(
            policy.finish(id, WIFI, [b"abcdef"]),
            Err(Refusal::Quota {
                level: QuotaLevel::Account,
                shortfall: 6
            })
        );
        policy.set_quotas(id.space, 6, 6)?;
        policy.finish(id, WIFI, [b"abcdef"])?;
        Ok(())
    }

    #[test]
    fn retries_share_rate_and_metered_cost_across_spaces() -> Result<(), Refusal> {
        let mut policy = policy();
        let a = id(1);
        let b = TransferId {
            space: SpaceId::new(4).unwrap(),
            ..id(2)
        };
        policy.register_space(b.space, Quota { used: 0, limit: 6 })?;
        policy.set_quotas(a.space, 12, 6)?;
        policy.limits.allow_metered = true;
        policy.limits.metered_bytes = 5;
        policy.limits.bytes_per_second = 4;
        policy.start_or_resume(a, plan())?;
        policy.start_or_resume(b, plan())?;
        assert_eq!(policy.allowance(a, METERED, 10), Ok(4));
        let grant = policy.dispatch(a, METERED, 10)?;
        assert_eq!(grant.bytes, 4);
        policy.acknowledge(grant, 1)?;
        assert_eq!(
            policy.dispatch(b, WIFI, 10),
            Err(Refusal::Throttled { retry_at: 11 })
        );
        assert_eq!(policy.dispatch(b, WIFI, 9), Err(Refusal::ClockRollback));
        let retry = policy.dispatch(a, METERED, 11)?;
        assert_eq!((retry.offset, retry.bytes), (1, 1));
        policy.acknowledge(retry, 0)?;
        assert_eq!(
            policy.dispatch(b, METERED, 11),
            Err(Refusal::MeteredBudget { shortfall: 6 })
        );
        policy.limits.metered_bytes = 3;
        assert_eq!(
            policy.allowance(a, METERED, 11),
            Err(Refusal::MeteredBudget { shortfall: 7 })
        );
        policy.limits.bytes_per_second = 0;
        assert_eq!(
            policy.dispatch(b, WIFI, 11),
            Err(Refusal::BandwidthDisabled)
        );
        policy.limits.bytes_per_second = 4;
        assert_eq!(policy.dispatch(b, WIFI, 11)?.bytes, 3);
        assert_eq!(policy.progress(b)?.confirmed, 0);
        assert_eq!(policy.progress(a)?.confirmed, 1);
        Ok(())
    }

    #[test]
    fn cancellation_releases_only_reserved_storage() -> Result<(), Refusal> {
        let mut policy = policy();
        let a = id(1);
        let b = id(2);
        policy.set_quotas(a.space, 6, 5)?;
        assert_eq!(
            policy.start_or_resume(a, plan()),
            Err(Refusal::Quota {
                level: QuotaLevel::Space,
                shortfall: 1
            })
        );
        policy.set_quotas(a.space, 6, 6)?;
        policy.start_or_resume(a, plan())?;
        assert_eq!(
            policy.start_or_resume(b, plan()),
            Err(Refusal::Quota {
                level: QuotaLevel::Account,
                shortfall: 6
            })
        );
        policy.limits.allow_metered = true;
        policy.limits.metered_bytes = 6;
        let grant = policy.dispatch(a, METERED, 0)?;
        assert_eq!(policy.cancel(a), Err(Refusal::InFlight));
        policy.acknowledge(grant, 0)?;
        policy.cancel(a)?;
        assert_eq!(policy.cancel(a), Err(Refusal::Cancelled));
        assert_eq!(policy.start_or_resume(a, plan()), Err(Refusal::Cancelled));
        policy.start_or_resume(b, plan())?;
        assert_eq!(
            policy.dispatch(b, METERED, 1),
            Err(Refusal::MeteredBudget { shortfall: 6 })
        );
        let grant = policy.dispatch(b, WIFI, 1)?;
        policy.acknowledge(grant, 6)?;
        policy.finish(b, WIFI, [b"abcdef"])?;
        assert_eq!(
            policy.start_or_resume(id(3), plan()),
            Err(Refusal::Quota {
                level: QuotaLevel::Account,
                shortfall: 6
            })
        );
        Ok(())
    }

    #[test]
    fn replays_cannot_rebind_scope_or_replace_an_edit() -> Result<(), Refusal> {
        let mut policy = policy();
        let a = id(1);
        let before = policy.start_or_resume(a, plan())?;
        for wrong in [
            TransferId {
                file: NodeId::new(4).unwrap(),
                ..a
            },
            TransferId {
                account: ActorId::new(4).unwrap(),
                ..a
            },
            TransferId {
                space: SpaceId::new(4).unwrap(),
                ..a
            },
        ] {
            assert_eq!(
                policy.start_or_resume(wrong, plan()),
                Err(Refusal::WrongScope)
            );
            assert_eq!(policy.set_paused(wrong, true), Err(Refusal::WrongScope));
            assert_eq!(policy.progress(wrong), Err(Refusal::WrongScope));
        }
        for changed in [
            UploadPlan {
                file_sha256: [0; 32],
                ..plan()
            },
            UploadPlan {
                missing: vec![],
                ..plan()
            },
            UploadPlan {
                storage_growth: 0,
                ..plan()
            },
        ] {
            assert_eq!(
                policy.start_or_resume(a, changed),
                Err(Refusal::ConflictingReplay)
            );
        }
        assert_eq!(policy.progress(a)?, before);
        Ok(())
    }

    #[test]
    fn fully_reused_file_needs_verification_but_no_bandwidth() -> Result<(), Refusal> {
        let mut policy = policy();
        let id = id(1);
        policy.limits.bytes_per_second = 0;
        let edit = UploadPlan {
            missing: vec![],
            ..plan()
        };
        policy.start_or_resume(id, edit)?;
        assert_eq!(policy.dispatch(id, WIFI, 1), Err(Refusal::ReadyToVerify));
        assert_eq!(
            policy.finish(id, WIFI, [b"abcdeg"]),
            Err(Refusal::Integrity)
        );
        policy.finish(id, WIFI, [b"abcdef"])?;
        assert_eq!(policy.progress(id)?.dispatched, 0);
        Ok(())
    }

    #[test]
    fn invalid_plans_and_retry_time_overflow_are_atomic() -> Result<(), Refusal> {
        let mut policy = policy();
        let a = id(1);
        let huge = Chunk {
            sha256: [1; 32],
            bytes: u64::MAX,
        };
        let conflicting = Chunk { bytes: 1, ..huge };
        for missing in [vec![chunk(b"")], vec![conflicting, huge], vec![huge]] {
            assert_eq!(
                policy.start_or_resume(a, UploadPlan { missing, ..plan() }),
                Err(Refusal::InvalidPlan)
            );
        }
        let too_big = UploadPlan {
            missing: vec![huge, chunk(b"x")],
            ..plan()
        };
        assert_eq!(policy.start_or_resume(a, too_big), Err(Refusal::Overflow));
        assert_eq!(
            policy.start_or_resume(id(0), plan()),
            Err(Refusal::InvalidPlan)
        );
        policy.start_or_resume(a, plan())?;
        policy.limits.bytes_per_second = 1;
        let grant = policy.dispatch(a, WIFI, u64::MAX)?;
        policy.acknowledge(grant, 1)?;
        let before = policy.progress(a)?;
        assert_eq!(policy.dispatch(a, WIFI, u64::MAX), Err(Refusal::Overflow));
        assert_eq!(policy.progress(a)?, before);
        Ok(())
    }

    #[test]
    fn retry_cost_overflow_preserves_the_checkpoint_and_window() -> Result<(), Refusal> {
        let mut policy = policy();
        let a = id(1);
        let bytes = u64::MAX / 8;
        let large = UploadPlan {
            file_bytes: bytes,
            missing: vec![Chunk {
                sha256: [1; 32],
                bytes,
            }],
            ..plan()
        };
        policy.limits.bytes_per_second = u64::MAX;
        policy.start_or_resume(a, large)?;
        for second in 0..8 {
            let grant = policy.dispatch(a, WIFI, second)?;
            assert_eq!(grant.bytes, bytes);
            policy.acknowledge(grant, 0)?;
        }
        let before = policy.progress(a)?;
        assert_eq!(before.confirmed, 0);
        assert_eq!(policy.dispatch(a, WIFI, 8), Err(Refusal::Overflow));
        assert_eq!(policy.progress(a)?, before);
        policy.limits.bytes_per_second = 7;
        assert_eq!(
            policy.dispatch(a, WIFI, 7),
            Err(Refusal::Throttled { retry_at: 8 })
        );
        assert_eq!(policy.dispatch(a, WIFI, 8)?.bytes, 7);
        Ok(())
    }
}
