//! U04/A17 staging under an exclusive worker claim. Rebuild the reviewed manifest
//! from live server evidence on every attempt. The queue pin and checkpoint come
//! from independent authenticated storage, never from the proposed delivery.
//! This guard authorizes neither removal of originals nor release of staged bytes.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_compliance::{
    archive_retention_export_guard::{
        policy::{Capacity, Grant, Operation, Session},
        ItemDigest, Record, MAX_ITEMS, MAX_ITEM_BYTES,
    },
    mail_retention_review as case,
};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{Digest as _, Sha256};
use std::fmt;

/// One staging transaction contains whole messages, including attachments.
pub const MAX_CHUNK_ITEMS: usize = 64;
pub const MAX_CHUNK_BYTES: u64 = MAX_ITEM_BYTES;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Budget {
    pub items: usize,
    pub bytes: u64,
}

/// The logical mailbox owner can differ from the direct administrative actor.
/// Resolve both independently of the queued request. Never widen a mailbox to a tenant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Job {
    pub job_id: i64,
    pub generation: Generation,
    pub owner: ActorId,
    pub grant: Grant,
    pub budget: Budget,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Entry {
    pub record: Record,
    pub version: Generation,
}

/// The complete committed original inventory and current per-record grants,
/// both in selection order. A prefix is never a case receipt.
#[derive(Clone, Copy)]
pub struct ExportEvidence<'a> {
    pub audit: &'a case::AuditReceipt<'a>,
    pub grants: &'a [case::Grant],
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub job: Job,
    /// Full ordered mailbox window, including held and deferred records.
    pub inventory: &'a [Entry],
    /// Charge the entire selection once, excluding this job's own reservation.
    pub capacity: Capacity,
    pub export: Option<ExportEvidence<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidInventory,
    InvalidBudget,
    InsufficientCapacity,
    MissingAudit,
    IntegrityMismatch,
    InvalidCursor,
    Complete,
    AllocationFailed,
}

/// Persist only with the corresponding immutable copies. None means never started.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Cursor {
    pub manifest_sha256: Digest,
    pub next_item: usize,
    pub copied_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Claim {
    pub job: Job,
    pub manifest_sha256: Digest,
    pub committed: Option<Cursor>,
}

#[must_use]
pub struct Manifest {
    job: Job,
    digest: Digest,
    reviewed_at_us: i64,
    selected: Vec<Entry>,
}

#[must_use]
pub struct Chunk {
    entries: Vec<Entry>,
    reviewed_at_us: i64,
    after: Cursor,
    complete: bool,
}

impl fmt::Debug for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cursor([redacted])")
    }
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("selected", &self.selected.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Chunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chunk")
            .field("items", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Enqueue only the independently reviewed pin. Repeat under the live claim
/// before each chunk. Stage A owns window, order, duplicate, size, hold and
/// archive eligibility checks. No message bodies are needed here.
pub fn review(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    live: Snapshot<'_>,
    now_us: i64,
) -> Result<Manifest, Denial> {
    let grant = live.job.grant;
    let session = Session::new(user, Some(admin)).map_err(|_| Denial::Forbidden)?;
    if grant.approved.operation == Operation::Export {
        admin
            .require_global_permission(&["mail.export"])
            .map_err(|_| Denial::Forbidden)?;
    }
    if !(1..=MAX_ITEMS).contains(&live.inventory.len()) {
        return Err(Denial::InvalidInventory);
    }
    let mut records = Vec::new();
    records
        .try_reserve_exact(live.inventory.len())
        .map_err(|_| Denial::AllocationFailed)?;
    records.extend(live.inventory.iter().map(|entry| entry.record));
    let preview = session
        .preview(grant, grant.approved, &records, live.capacity, now_us)
        .map_err(|_| Denial::Forbidden)?;
    let impact = preview.impact();
    if impact.projected_bytes > live.capacity.limit_bytes {
        return Err(Denial::InsufficientCapacity);
    }
    bind(live, preview.selected().copied(), now_us)
}

fn check_export(
    job: Job,
    evidence: ExportEvidence<'_>,
    inventory: &[Entry],
    now: i64,
) -> Result<(), Denial> {
    let audit = evidence.audit;
    let scope = audit.scope;
    if scope.mailbox != job.grant.approved.scope.mailbox
        || scope.actor != job.grant.actor
        || scope.session != job.grant.generation
        || scope.case_id <= 0
        || scope.search_id <= 0
        || scope.export_id <= 0
        || audit.audit_id <= 0
        || audit.originals.len() != inventory.len()
        || evidence.grants.len() != inventory.len()
    {
        return Err(Denial::MissingAudit);
    }
    // Recheck the entire case even on resume. The Stage A verifier consumes
    // complete bodies, so never fabricate a smaller receipt for a worker chunk.
    for ((entry, pin), grant) in inventory.iter().zip(audit.originals).zip(evidence.grants) {
        let record = case::Record {
            mailbox: scope.mailbox,
            item_id: entry.record.content.item_id,
            version: entry.version,
        };
        if grant.scope != scope
            || grant.record != record
            || !grant.case_active
            || !grant.completed_search_match
            || !grant.may_export
            || grant.expires_at <= now
            || grant.expires_at > 253_402_300_799
        {
            return Err(Denial::Forbidden);
        }
        if pin.version != entry.version || pin.content != entry.record.content {
            return Err(Denial::IntegrityMismatch);
        }
    }
    Ok(())
}

// V1 uses fixed-width big-endian integers, raw digests and one byte per flag.
// Commit to skipped rows too, so a hold or eligibility change invalidates retries.
fn header(live: Snapshot<'_>, now_us: i64) -> Result<Sha256, Denial> {
    let job = live.job;
    let request = job.grant.approved;
    let scope = request.scope;
    if job.job_id <= 0
        || job.generation.0 == 0
        || job.grant.generation.0 == 0
        || scope.mailbox.tenant_id <= 0
        || scope.mailbox.mailbox_id <= 0
        || scope.mailbox != live.capacity.mailbox
        || scope.purge_on_export
    {
        return Err(Denial::Forbidden);
    }
    if !(1..=MAX_CHUNK_ITEMS).contains(&job.budget.items)
        || !(1..=MAX_CHUNK_BYTES).contains(&job.budget.bytes)
    {
        return Err(Denial::InvalidBudget);
    }
    let mut hash = Sha256::new()
        .chain_update(b"setjoin/worker/archive-export/v1\0")
        .chain_update(job.job_id.to_be_bytes())
        .chain_update(job.generation.0.to_be_bytes())
        .chain_update(job.owner.get().to_be_bytes())
        .chain_update(job.grant.actor.get().to_be_bytes())
        .chain_update(job.grant.generation.0.to_be_bytes())
        .chain_update(scope.mailbox.tenant_id.to_be_bytes())
        .chain_update(scope.mailbox.mailbox_id.to_be_bytes())
        .chain_update(scope.start_us.to_be_bytes())
        .chain_update(scope.end_us.to_be_bytes())
        .chain_update(live.capacity.used_bytes.to_be_bytes())
        .chain_update(live.capacity.limit_bytes.to_be_bytes())
        .chain_update((job.budget.items as u64).to_be_bytes())
        .chain_update(job.budget.bytes.to_be_bytes());
    match (request.operation, live.export) {
        (Operation::Archive(tag), None) => {
            hash.update([0]);
            hash.update(tag.id.to_be_bytes());
            hash.update(tag.retention_days.ok_or(Denial::Forbidden)?.to_be_bytes());
        }
        (Operation::Export, Some(evidence)) => {
            check_export(job, evidence, live.inventory, now_us / 1_000_000)?;
            let audit = evidence.audit;
            hash.update([1]);
            hash.update(audit.scope.case_id.to_be_bytes());
            hash.update(audit.scope.search_id.to_be_bytes());
            hash.update(audit.scope.export_id.to_be_bytes());
            hash.update(audit.audit_id.to_be_bytes());
        }
        (Operation::Export, None) => return Err(Denial::MissingAudit),
        (Operation::Archive(_), Some(_)) => return Err(Denial::Forbidden),
    }

    hash.update((live.inventory.len() as u64).to_be_bytes());
    Ok(hash)
}

fn bind(
    live: Snapshot<'_>,
    selection: impl Iterator<Item = Record>,
    now_us: i64,
) -> Result<Manifest, Denial> {
    let mut hash = header(live, now_us)?;
    let job = live.job;
    let mut selected = Vec::new();
    selected
        .try_reserve_exact(live.inventory.len())
        .map_err(|_| Denial::AllocationFailed)?;
    let mut selection = selection.peekable();
    for &entry in live.inventory {
        let record = entry.record;
        let holds = record.holds.ok_or(Denial::InvalidInventory)?;
        let take = selection.next_if_eq(&record).is_some();
        if entry.version.0 == 0
            || record.mailbox != job.grant.approved.scope.mailbox
            || record.content.item_id <= 0
            || record.content.byte_count == 0
            || record.content.sha256 == Digest([0; 32])
        {
            return Err(Denial::InvalidInventory);
        }
        if take {
            if live.export.is_none() && (holds.litigation || holds.in_place || holds.retention_lock)
            {
                return Err(Denial::Forbidden);
            }
            if record.content.byte_count > job.budget.bytes {
                return Err(Denial::InvalidBudget);
            }
            selected.push(entry);
        }
        hash.update(record.content.item_id.to_be_bytes());
        hash.update(entry.version.0.to_be_bytes());
        hash.update(record.timestamp_us.to_be_bytes());
        hash.update(record.content.byte_count.to_be_bytes());
        hash.update(record.content.sha256.0);
        hash.update([
            holds.litigation as u8,
            holds.in_place as u8,
            holds.retention_lock as u8,
            take as u8,
        ]);
    }
    if selected.is_empty()
        || selection.next().is_some()
        || (live.export.is_some() && selected.len() != live.inventory.len())
    {
        return Err(Denial::InvalidInventory);
    }
    Ok(Manifest {
        job,
        digest: Digest(hash.finalize().into()),
        reviewed_at_us: now_us,
        selected,
    })
}

impl Manifest {
    pub fn sha256(&self) -> Digest {
        self.digest
    }

    /// Consume this live review for one attempt. Replay the bounded metadata
    /// to reject offsets inside a chunk, including corrupt durable checkpoints.
    pub fn next_chunk(mut self, claim: Claim, resume: Option<Cursor>) -> Result<Chunk, Denial> {
        if claim.job != self.job {
            return Err(Denial::Forbidden);
        }
        if claim.manifest_sha256 == Digest([0; 32]) || claim.manifest_sha256 != self.digest {
            return Err(Denial::IntegrityMismatch);
        }
        if claim.committed != resume {
            return Err(Denial::InvalidCursor);
        }
        let mut before = Cursor {
            manifest_sha256: self.digest,
            next_item: 0,
            copied_bytes: 0,
        };
        let mut expected = None;
        while before.next_item < self.selected.len() {
            let mut bytes = 0_u64;
            let mut count = 0;
            for entry in self
                .selected
                .iter()
                .skip(before.next_item)
                .take(self.job.budget.items)
            {
                let total = bytes
                    .checked_add(entry.record.content.byte_count)
                    .ok_or(Denial::InvalidBudget)?;
                if total > self.job.budget.bytes {
                    break;
                }
                bytes = total;
                count += 1;
            }
            if count == 0 {
                return Err(Denial::InvalidBudget);
            }
            let after = Cursor {
                manifest_sha256: self.digest,
                next_item: before.next_item + count,
                copied_bytes: before
                    .copied_bytes
                    .checked_add(bytes)
                    .ok_or(Denial::InvalidBudget)?,
            };
            if resume == expected {
                let complete = after.next_item == self.selected.len();
                self.selected.truncate(after.next_item);
                self.selected.drain(..before.next_item);
                return Ok(Chunk {
                    entries: self.selected,
                    reviewed_at_us: self.reviewed_at_us,
                    after,
                    complete,
                });
            }
            before = after;
            expected = Some(after);
        }
        Err(if resume == Some(before) {
            Denial::Complete
        } else {
            Denial::InvalidCursor
        })
    }
}

/// Read back the exact staged version and full MIME bytes for each copy.
pub struct Staged<'a> {
    /// Read from the immutable staging record, independent of the claim.
    pub manifest_sha256: Digest,
    pub entry: Entry,
    pub bytes: &'a [u8],
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct Progress {
    pub cursor: Cursor,
    pub complete: bool,
}

impl Chunk {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Repeat review under the commit fence after staging. No prefix progress.
    /// A final checkpoint still requires committed staging and independent
    /// export verification before any release.
    pub fn verify(self, fresh: Manifest, staged: &[Staged<'_>]) -> Result<Progress, Denial> {
        if fresh.reviewed_at_us < self.reviewed_at_us || fresh.digest != self.after.manifest_sha256
        {
            return Err(Denial::Forbidden);
        }
        if staged.len() != self.entries.len()
            || self.entries.iter().zip(staged).any(|(entry, copy)| {
                copy.manifest_sha256 != fresh.digest
                    || *entry != copy.entry
                    || u64::try_from(copy.bytes.len()) != Ok(entry.record.content.byte_count)
            })
        {
            return Err(Denial::IntegrityMismatch);
        }
        for copy in staged {
            let content = copy.entry.record.content;
            if ItemDigest::from_bytes(content.item_id, copy.bytes) != content {
                return Err(Denial::IntegrityMismatch);
            }
        }
        Ok(Progress {
            cursor: self.after,
            complete: self.complete,
        })
    }
}

#[cfg(test)]
mod tests;
