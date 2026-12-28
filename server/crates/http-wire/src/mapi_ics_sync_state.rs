//! MS-OXCFXICS content, membership and read progress for one authorized scope.
//! The host selects the tenant, mailbox, folder and configuration, and owns
//! checkpoint persistence and delivery. ROP framing lives in
//! `mapi_rop`. Counters are ordered within a replica, never across replicas.
//!
//! Checkpoints are server-local. Their CRC detects storage corruption.
//! Authenticate client input separately and retain an independent rollback floor.
#![forbid(unsafe_code)]

use crate::mapi_rop::{MAX_BUFFER_SIZE, MAX_ROPS};
use std::collections::HashSet;

/// Per-set budget, shared by live and retired IDs. Extended checkpoints
/// must also fit the overall byte limit.
pub const MAX_RANGES: usize = 512;
/// Stage A limit on distinct message IDs, including removals. CN intervals
/// stay compressed and may span the full 48-bit change number space.
pub const MAX_IDS: u64 = 1_048_576;
pub const MAX_GLOBCNT: u64 = 0xffff_ffff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidWatermark(WatermarkError),
    ResetRequired,
    InvalidRange,
    UnsortedOrOverlapping,
    TooManyRanges,
    TooManyIds,
    ConflictDetected { item: MessageId, kind: ConflictKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkError {
    WrongScope,
    FloorMismatch,
    Replay,
    CnRegression,
    IdRegression,
    ReadRegression,
    ReadProgressRequiresDownload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncScope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub folder_id: u64,
}

impl SyncScope {
    fn validate(self) -> Result<(), Error> {
        if self.tenant_id <= 0 || self.mailbox_id <= 0 || self.folder_id == 0 {
            return Err(Error::InvalidWatermark(WatermarkError::WrongScope));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageId {
    pub replica: [u8; 16],
    pub counter: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    DuplicateMessageId,
    EditVsDelete,
    ConcurrentEdit,
    StaleChangeKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OstOperation {
    Edit,
    Delete,
}

/// Host-resolved metadata for a pending OST operation. The host retains the
/// original payload until resolution. ChangeKeys are opaque XIDs, never clocks.
pub struct OstChange<'a> {
    pub item: MessageId,
    pub operation: OstOperation,
    /// Key the offline client edited or deleted against.
    pub base_key: &'a [u8],
    /// Independently retained key for this item at the last delivery.
    pub floor_key: &'a [u8],
    /// Absence alone says nothing about deletion outside the folder.
    pub current_key: Option<&'a [u8]>,
}

impl OstChange<'_> {
    fn check(&self, floor: &RangeSet, next: &SyncState) -> Result<(), Error> {
        let item = self.item;
        let conflict = |kind| Error::ConflictDetected { item, kind };
        if !floor.contains(item.replica, item.counter)
            || !valid_key(self.floor_key)
            || self.base_key != self.floor_key
        {
            return Err(conflict(ConflictKind::StaleChangeKey));
        }

        let live = next.idset_given.contains(item.replica, item.counter);
        match (live, self.current_key) {
            (false, None) if self.operation == OstOperation::Delete => {
                if next.deleted_ids.contains(item.replica, item.counter) {
                    Ok(())
                } else {
                    Err(conflict(ConflictKind::StaleChangeKey))
                }
            }
            (false, None) => Err(conflict(ConflictKind::EditVsDelete)),
            (true, Some(key)) if key == self.base_key => Ok(()),
            (true, Some(key)) if valid_key(key) => Err(conflict(match self.operation {
                OstOperation::Delete => ConflictKind::EditVsDelete,
                OstOperation::Edit => ConflictKind::ConcurrentEdit,
            })),
            _ => Err(conflict(ConflictKind::StaleChangeKey)),
        }
    }
}

/// Inclusive GLOBCNT interval. Replica GUIDs use the Logon ReplGuid bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterRange {
    pub replica: [u8; 16],
    pub first: u64,
    pub last: u64,
}

/// Ordered by GUID bytes, then counter. Adjacent intervals are coalesced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet(Vec<CounterRange>);

impl RangeSet {
    fn from_ranges(ranges: &[CounterRange]) -> Result<Self, Error> {
        if ranges.len() > MAX_RANGES {
            return Err(Error::TooManyRanges);
        }
        let mut set = Self::default();
        for &range in ranges {
            set.append(range)?;
        }
        Ok(set)
    }

    fn append(&mut self, range: CounterRange) -> Result<(), Error> {
        if range.replica == [0; 16]
            || range.first == 0
            || range.first > range.last
            || range.last > MAX_GLOBCNT
        {
            return Err(Error::InvalidRange);
        }
        if let Some(prev) = self.0.last_mut() {
            if (range.replica, range.first) <= (prev.replica, prev.last) {
                return Err(Error::UnsortedOrOverlapping);
            }
            if range.replica == prev.replica && prev.last.checked_add(1) == Some(range.first) {
                prev.last = range.last;
                return Ok(());
            }
        }
        if self.0.len() >= MAX_RANGES {
            return Err(Error::TooManyRanges);
        }
        self.0.push(range);
        Ok(())
    }

    pub fn ranges(&self) -> &[CounterRange] {
        &self.0
    }

    /// A high watermark alone does not imply membership in a sparse set.
    pub fn watermark(&self, replica: [u8; 16]) -> Option<u64> {
        self.0
            .iter()
            .rev()
            .find(|r| r.replica == replica)
            .map(|r| r.last)
    }

    pub fn contains(&self, replica: [u8; 16], counter: u64) -> bool {
        self.covering(replica, counter).is_some()
    }

    fn covering(&self, replica: [u8; 16], counter: u64) -> Option<&CounterRange> {
        let index = self
            .0
            .partition_point(|r| (r.replica, r.last) < (replica, counter));
        self.0
            .get(index)
            .filter(|r| r.replica == replica && r.first <= counter)
    }

    fn covers(&self, old: &Self) -> bool {
        old.ranges().iter().all(|r| {
            self.covering(r.replica, r.first)
                .is_some_and(|current| current.last >= r.last)
        })
    }

    // Two forward cursors. A cut spanning several source intervals remains
    // active until the next source has passed it. Never enumerate counters.
    fn difference(&self, other: &Self) -> Result<Self, Error> {
        let mut out = Self::default();
        let mut cuts = other.0.iter().peekable();
        'source: for &range in &self.0 {
            let mut first = range.first;
            while let Some(&cut) = cuts.peek() {
                if (cut.replica, cut.last) < (range.replica, first) {
                    cuts.next();
                    continue;
                }
                if (cut.replica, cut.first) > (range.replica, range.last) {
                    break;
                }
                if first < cut.first {
                    out.append(CounterRange {
                        first,
                        last: cut.first.checked_sub(1).ok_or(Error::InvalidRange)?,
                        ..range
                    })?;
                }
                if cut.last >= range.last {
                    continue 'source;
                }
                first = cut.last.checked_add(1).ok_or(Error::InvalidRange)?;
                cuts.next();
            }
            out.append(CounterRange { first, ..range })?;
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncState {
    scope: SyncScope,
    cnset_seen: RangeSet,
    idset_given: RangeSet,
    // Keep IDs that left the scope so even deleting the highest ID cannot
    // lower the replica's watermark. A move back transfers it to IdsetGiven.
    retired_ids: RangeSet,
    // Only authoritative tombstones distinguish deletions from scope exits.
    deleted_ids: RangeSet,
    read_state_watermark: i64,
    read_ids: RangeSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub unseen_changes: RangeSet,
    pub added_ids: RangeSet,
    /// IDs that left the sync scope, including deletions and moves.
    pub removed_ids: RangeSet,
    /// Subset of removed_ids with a confirmed deletion.
    pub deleted_ids: RangeSet,
    /// Live IDs whose flags must be delivered with this page.
    pub read_ids: RangeSet,
    pub unread_ids: RangeSet,
}

impl SyncState {
    /// Supply complete sorted sets from the authorized store. For initial
    /// sync all three sets are empty. Retirement alone never proves deletion.
    pub fn new(
        scope: SyncScope,
        cnset_seen: &[CounterRange],
        idset_given: &[CounterRange],
        retired_ids: &[CounterRange],
    ) -> Result<Self, Error> {
        scope.validate()?;
        Self::check_id_budget(idset_given.len(), retired_ids.len())?;
        Self::from_sets(
            scope,
            RangeSet::from_ranges(cnset_seen)?,
            RangeSet::from_ranges(idset_given)?,
            RangeSet::from_ranges(retired_ids)?,
        )
    }

    fn check_id_budget(live: usize, retired: usize) -> Result<(), Error> {
        if live.checked_add(retired).is_none_or(|n| n > MAX_RANGES) {
            return Err(Error::TooManyRanges);
        }
        Ok(())
    }

    fn from_sets(
        scope: SyncScope,
        cnset_seen: RangeSet,
        idset_given: RangeSet,
        retired_ids: RangeSet,
    ) -> Result<Self, Error> {
        Self::check_id_budget(idset_given.ranges().len(), retired_ids.ranges().len())?;
        let mut remaining = MAX_IDS;
        for r in idset_given.ranges().iter().chain(retired_ids.ranges()) {
            let count = r
                .last
                .checked_sub(r.first)
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::InvalidRange)?;
            remaining = remaining.checked_sub(count).ok_or(Error::TooManyIds)?;
        }
        if idset_given.difference(&retired_ids)? != idset_given {
            return Err(Error::InvalidRange);
        }
        Ok(Self {
            scope,
            cnset_seen,
            idset_given,
            retired_ids,
            deleted_ids: RangeSet::default(),
            read_state_watermark: 0,
            read_ids: RangeSet::default(),
        })
    }

    /// Supply the complete read subset of IdsetGiven from the same authorized
    /// page. Revision zero is the legacy baseline with no recorded read flags.
    /// For a new read-aware stream start tracking on the first content page.
    pub fn with_read_state(mut self, watermark: i64, ids: &[CounterRange]) -> Result<Self, Error> {
        self.read_state_watermark = watermark;
        self.read_ids = RangeSet::from_ranges(ids)?;
        self.validate_extensions()?;
        Ok(self)
    }

    /// Supply only independently confirmed deletions among retired IDs.
    /// A folder move, filter exclusion or missing key is insufficient.
    pub fn with_confirmed_deletions(mut self, ids: &[CounterRange]) -> Result<Self, Error> {
        self.deleted_ids = RangeSet::from_ranges(ids)?;
        self.validate_extensions()?;
        Ok(self)
    }

    pub fn read_state_watermark(&self) -> i64 {
        self.read_state_watermark
    }

    pub fn read_ids(&self) -> &RangeSet {
        &self.read_ids
    }

    pub fn deleted_ids(&self) -> &RangeSet {
        &self.deleted_ids
    }

    pub fn cnset_seen(&self) -> &RangeSet {
        &self.cnset_seen
    }

    pub fn idset_given(&self) -> &RangeSet {
        &self.idset_given
    }

    pub fn retired_ids(&self) -> &RangeSet {
        &self.retired_ids
    }

    /// Historical high ID even when the current folder membership shrinks.
    pub fn id_watermark(&self, replica: [u8; 16]) -> Option<u64> {
        self.idset_given
            .watermark(replica)
            .max(self.retired_ids.watermark(replica))
    }

    /// Content-only progress, also used to prove that an OST mutation
    /// produced a new CN. A read revision can never satisfy that check.
    pub fn delta_to(&self, next: &Self) -> Result<Delta, Error> {
        let delta = self.compute_delta(next)?;
        if self.read_state_watermark != next.read_state_watermark {
            return Err(Error::InvalidWatermark(
                WatermarkError::ReadProgressRequiresDownload,
            ));
        }
        Ok(delta)
    }

    /// Download a bounded page, including read-only or mixed progress.
    /// Charge expanded CNs and object IDs separately without enumerating them.
    pub fn download_delta_to(&self, next: &Self, limit: usize) -> Result<Delta, Error> {
        if limit == 0 || limit > MAX_ROPS {
            return Err(Error::TooManyIds);
        }
        let delta = self.compute_delta(next)?;
        let debit = |remaining: usize, range: &CounterRange| {
            let count = range.last.checked_sub(range.first)?.checked_add(1)?;
            let count = usize::try_from(count).ok()?;
            remaining.checked_sub(count)
        };
        delta
            .unseen_changes
            .ranges()
            .iter()
            .try_fold(limit, debit)
            .ok_or(Error::TooManyIds)?;
        delta
            .added_ids
            .ranges()
            .iter()
            .chain(delta.removed_ids.ranges())
            .chain(delta.read_ids.ranges())
            .chain(delta.unread_ids.ranges())
            .try_fold(limit, debit)
            .ok_or(Error::TooManyIds)?;
        Ok(delta)
    }

    fn compute_delta(&self, next: &Self) -> Result<Delta, Error> {
        if self.scope != next.scope {
            return Err(Error::InvalidWatermark(WatermarkError::WrongScope));
        }
        if !next.cnset_seen.covers(&self.cnset_seen) {
            return Err(Error::InvalidWatermark(WatermarkError::CnRegression));
        }
        if next.read_state_watermark < self.read_state_watermark {
            return Err(Error::InvalidWatermark(WatermarkError::ReadRegression));
        }
        let read_progress = next.read_state_watermark > self.read_state_watermark;
        // Only content progress can change membership or removal evidence.
        if self.cnset_seen == next.cnset_seen
            && (!read_progress
                || self.idset_given != next.idset_given
                || self.retired_ids != next.retired_ids
                || self.deleted_ids != next.deleted_ids)
        {
            return Err(Error::InvalidWatermark(WatermarkError::Replay));
        }
        let removed_ids = self.idset_given.difference(&next.idset_given)?;
        let added_ids = next.idset_given.difference(&self.idset_given)?;
        // Newly retired IDs must be exactly the live removals. A retired
        // interval may disappear only to the extent that its IDs reappear.
        if next.retired_ids.difference(&self.retired_ids)? != removed_ids
            || !added_ids.covers(&self.retired_ids.difference(&next.retired_ids)?)
        {
            return Err(Error::InvalidWatermark(WatermarkError::IdRegression));
        }
        let deleted_ids = next.deleted_ids.difference(&self.deleted_ids)?;
        if !removed_ids.covers(&deleted_ids)
            || !added_ids.covers(&self.deleted_ids.difference(&next.deleted_ids)?)
        {
            return Err(Error::InvalidWatermark(WatermarkError::IdRegression));
        }
        // Added messages carry their initial flags with the content. A
        // removal must never be reported as a transition to unread.
        let read_ids = next
            .read_ids
            .difference(&self.read_ids)?
            .difference(&added_ids)?;
        // A legacy floor has no known flags. Refresh both values for retained
        // messages on first use, subject to the same download limit.
        let previously_read = if read_progress && self.read_state_watermark == 0 {
            &self.idset_given
        } else {
            &self.read_ids
        };
        let unread_ids = previously_read
            .difference(&next.read_ids)?
            .difference(&removed_ids)?;
        if !read_progress && (!read_ids.ranges().is_empty() || !unread_ids.ranges().is_empty()) {
            return Err(Error::InvalidWatermark(WatermarkError::ReadRegression));
        }
        Ok(Delta {
            unseen_changes: next.cnset_seen.difference(&self.cnset_seen)?,
            added_ids,
            removed_ids,
            deleted_ids,
            read_ids,
            unread_ids,
        })
    }

    /// Check offline operations against the authoritative pre-upload snapshot.
    /// It may equal the floor when the OST write will produce the first new CN.
    pub fn validate_ost(&self, snapshot: &Self, changes: &[OstChange<'_>]) -> Result<(), Error> {
        if self.scope != snapshot.scope {
            return Err(Error::InvalidWatermark(WatermarkError::WrongScope));
        }
        let mut seen = HashSet::new();
        for change in changes {
            if !seen.insert(change.item) {
                return Err(Error::ConflictDetected {
                    item: change.item,
                    kind: ConflictKind::DuplicateMessageId,
                });
            }
            change.check(&self.idset_given, snapshot)?;
        }
        Ok(())
    }

    /// Allow one operation per message in a batch. Report the first conflict
    /// in OST order and replace the snapshot only after all checks succeed.
    pub fn advance(&mut self, next: Self, changes: &[OstChange<'_>]) -> Result<Delta, Error> {
        let read_changed = self.read_state_watermark != next.read_state_watermark;
        let delta = if changes.is_empty() && read_changed {
            self.download_delta_to(&next, MAX_ROPS)?
        } else {
            self.delta_to(&next)?
        };
        self.validate_ost(&next, changes)?;
        *self = next;
        Ok(delta)
    }

    fn extended(&self) -> bool {
        self.read_state_watermark != 0 || !self.deleted_ids.ranges().is_empty()
    }

    fn checkpoint_sets(&self) -> impl Iterator<Item = &RangeSet> {
        [
            &self.cnset_seen,
            &self.idset_given,
            &self.retired_ids,
            &self.read_ids,
            &self.deleted_ids,
        ]
        .into_iter()
        .take(if self.extended() { 5 } else { 3 })
    }

    fn validate_extensions(&self) -> Result<(), Error> {
        if self.read_state_watermark < 0
            || (self.read_state_watermark == 0 && !self.read_ids.ranges().is_empty())
            || !self.idset_given.covers(&self.read_ids)
            || !self.retired_ids.covers(&self.deleted_ids)
        {
            return Err(Error::InvalidRange);
        }
        // Reject unpersistable snapshots before delivery or advance. Each
        // bounded set costs two length bytes, 17 per GUID and 13 per range.
        let sets: usize = self
            .checkpoint_sets()
            .map(|set| {
                let groups = set.ranges().chunk_by(|a, b| a.replica == b.replica).count();
                2 + 17 * groups + 13 * set.ranges().len()
            })
            .sum();
        if 4 + 24 + 8 + sets + 4 > MAX_BUFFER_SIZE {
            return Err(Error::TooManyRanges);
        }
        Ok(())
    }

    /// ICS2 stores the scope and three sets (seen, given, retired). ICS3
    /// appends read and deleted sets followed by the i64 read revision.
    /// Each set has a u16 byte length. Envelope integers and the final CRC-32
    /// are little-endian. IDSETs use GUIDs and GLOBSET Range and End commands.
    pub fn checkpoint(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = if self.extended() { b"ICS3" } else { b"ICS2" }.to_vec();
        bytes.extend(self.scope.tenant_id.to_le_bytes());
        bytes.extend(self.scope.mailbox_id.to_le_bytes());
        bytes.extend(self.scope.folder_id.to_le_bytes());
        for set in self.checkpoint_sets() {
            let mut body = Vec::new();
            for group in set.ranges().chunk_by(|a, b| a.replica == b.replica) {
                let head = group.first().ok_or(Error::ResetRequired)?;
                body.extend(head.replica);
                for r in group {
                    body.push(RANGE);
                    for counter in [r.first, r.last] {
                        let [_, _, a, b, c, d, e, f] = counter.to_be_bytes();
                        body.extend([a, b, c, d, e, f]);
                    }
                }
                body.push(END);
            }
            let len = u16::try_from(body.len()).map_err(|_| Error::ResetRequired)?;
            bytes.extend(len.to_le_bytes());
            bytes.extend(body);
        }
        if self.extended() {
            bytes.extend(self.read_state_watermark.to_le_bytes());
        }
        bytes.extend(crc32(&bytes).to_le_bytes());
        Ok(bytes)
    }

    /// Reload the independent floor after restart. Only pass bytes from the
    /// trusted store for the authorized actor, configuration and scope. The
    /// checksum cannot authenticate a client echo. Use `restore` for that echo.
    pub fn load_trusted_checkpoint(scope: SyncScope, bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_scoped(scope, bytes)
    }

    fn decode_scoped(scope: SyncScope, bytes: &[u8]) -> Result<Self, Error> {
        scope.validate()?;
        let state = Self::decode(bytes).map_err(|_| Error::ResetRequired)?;
        if state.scope != scope {
            return Err(Error::InvalidWatermark(WatermarkError::WrongScope));
        }
        Ok(state)
    }

    /// The request must echo the independently retained checkpoint floor.
    /// Only the host can propose a successor.
    /// Never interpret missing, damaged or legacy mailbox-only bytes as empty.
    pub fn restore(scope: SyncScope, bytes: &[u8], floor: &Self) -> Result<Self, Error> {
        if floor.scope != scope {
            return Err(Error::InvalidWatermark(WatermarkError::WrongScope));
        }
        let state = Self::decode_scoped(scope, bytes)?;
        if &state != floor {
            return Err(Error::InvalidWatermark(WatermarkError::FloorMismatch));
        }
        Ok(state)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BUFFER_SIZE {
            return Err(Error::ResetRequired);
        }
        let (body, checksum) = bytes.split_last_chunk().ok_or(Error::ResetRequired)?;
        if crc32(body) != u32::from_le_bytes(*checksum) {
            return Err(Error::ResetRequired);
        }
        let mut reader = Reader(body);
        let extended = match &reader.take::<4>()? {
            b"ICS2" => false,
            b"ICS3" => true,
            _ => return Err(Error::ResetRequired),
        };
        let scope = SyncScope {
            tenant_id: i64::from_le_bytes(reader.take()?),
            mailbox_id: i64::from_le_bytes(reader.take()?),
            folder_id: u64::from_le_bytes(reader.take()?),
        };
        scope.validate()?;
        let cnset_seen = reader.set()?;
        let idset_given = reader.set()?;
        let retired_ids = reader.set()?;
        let mut state = Self::from_sets(scope, cnset_seen, idset_given, retired_ids)?;
        if extended {
            state.read_ids = reader.set()?;
            state.deleted_ids = reader.set()?;
            state.read_state_watermark = i64::from_le_bytes(reader.take()?);
            if !state.extended() {
                return Err(Error::ResetRequired);
            }
            state.validate_extensions()?;
        }
        if !reader.0.is_empty() {
            return Err(Error::ResetRequired);
        }
        Ok(state)
    }
}

// MS-OXCFXICS XID consists of a GUID and a 1–8 byte local identifier.
fn valid_key(key: &[u8]) -> bool {
    (17..=24).contains(&key.len()) && !key.starts_with(&[0; 16])
}

const RANGE: u8 = 0x52;
const END: u8 = 0;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
        }
    }
    !crc
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::ResetRequired)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn counter(&mut self) -> Result<u64, Error> {
        let [a, b, c, d, e, f] = self.take()?;
        Ok(u64::from_be_bytes([0, 0, a, b, c, d, e, f]))
    }

    fn set(&mut self) -> Result<RangeSet, Error> {
        let size = usize::from(u16::from_le_bytes(self.take()?));
        let (body, rest) = self.0.split_at_checked(size).ok_or(Error::ResetRequired)?;
        self.0 = rest;
        let mut reader = Reader(body);
        let mut set = RangeSet::default();
        while !reader.0.is_empty() {
            let replica = reader.take()?;
            if set.ranges().last().is_some_and(|r| r.replica >= replica) {
                return Err(Error::ResetRequired);
            }
            if reader.take()? != [RANGE] {
                return Err(Error::ResetRequired);
            }
            loop {
                let range = CounterRange {
                    replica,
                    first: reader.counter()?,
                    last: reader.counter()?,
                };
                let before = set.ranges().len();
                set.append(range)?;
                // The encoder never emits adjacent ranges. Reject them here
                // so the input command count is also bounded by MAX_RANGES.
                if set.ranges().len() == before {
                    return Err(Error::ResetRequired);
                }
                match reader.take()? {
                    [END] => break,
                    [RANGE] => {}
                    _ => return Err(Error::ResetRequired),
                }
            }
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [1; 16];
    const B: [u8; 16] = [2; 16];

    const SCOPE: SyncScope = SyncScope {
        tenant_id: 1,
        mailbox_id: 7,
        folder_id: 42,
    };

    fn range(first: u64, last: u64) -> CounterRange {
        CounterRange {
            replica: A,
            first,
            last,
        }
    }

    fn other(first: u64, last: u64) -> CounterRange {
        CounterRange {
            replica: B,
            first,
            last,
        }
    }

    #[test]
    fn validates_scope_and_all_sets_before_coalescing() {
        for scope in [
            SyncScope {
                tenant_id: 0,
                ..SCOPE
            },
            SyncScope {
                mailbox_id: -1,
                ..SCOPE
            },
            SyncScope {
                folder_id: 0,
                ..SCOPE
            },
        ] {
            assert_eq!(
                SyncState::new(scope, &[], &[], &[]),
                Err(Error::InvalidWatermark(WatermarkError::WrongScope))
            );
        }
        for bad in [
            vec![range(0, 1)],
            vec![range(2, 1)],
            vec![range(1, MAX_GLOBCNT + 1)],
            vec![CounterRange {
                replica: [0; 16],
                ..range(1, 1)
            }],
            vec![range(2, 3), range(3, 5)],
            vec![range(3, 4), range(1, 2)],
            vec![other(1, 1), range(2, 2)],
        ] {
            assert!(SyncState::new(SCOPE, &bad, &[], &[]).is_err());
            assert!(SyncState::new(SCOPE, &[], &bad, &[]).is_err());
            assert!(SyncState::new(SCOPE, &[], &[], &bad).is_err());
        }
        let adjacent: Vec<_> = (1..=513).map(|i| range(i, i)).collect();
        assert_eq!(
            SyncState::new(SCOPE, &adjacent, &[], &[]),
            Err(Error::TooManyRanges)
        );
        assert_eq!(
            SyncState::new(SCOPE, &[], &adjacent, &[]),
            Err(Error::TooManyRanges)
        );
    }

    #[test]
    fn trusted_restart_preserves_sparse_floor_before_checking_echoes() -> Result<(), Error> {
        let saved = SyncState::new(
            SCOPE,
            &[range(1, 2), range(5, 5), other(2, 3)],
            &[range(1, 2), other(1, 1)],
            &[range(3, 4)],
        )?;
        let legacy = saved.checkpoint()?;
        assert_eq!(SyncState::load_trusted_checkpoint(SCOPE, &legacy)?, saved);
        let bytes = saved
            .with_read_state(9, &[other(1, 1)])?
            .with_confirmed_deletions(&[range(4, 4)])?
            .checkpoint()?;
        let floor = SyncState::load_trusted_checkpoint(SCOPE, &bytes)?;
        assert!(!floor.cnset_seen().contains(A, 3));
        assert_eq!(floor.id_watermark(A), Some(4));
        assert_eq!(floor.retired_ids().ranges(), &[range(3, 4)]);
        assert_eq!(floor.deleted_ids().ranges(), &[range(4, 4)]);
        assert_eq!(floor.read_state_watermark(), 9);
        assert_eq!(floor.read_ids().ranges(), &[other(1, 1)]);
        assert_eq!(SyncState::restore(SCOPE, &bytes, &floor)?, floor);
        let ahead = floor.clone().with_read_state(10, &[])?.checkpoint()?;
        for echo in [legacy, ahead] {
            assert_eq!(
                SyncState::restore(SCOPE, &echo, &floor),
                Err(Error::InvalidWatermark(WatermarkError::FloorMismatch))
            );
        }
        let foreign = SyncScope {
            folder_id: 9,
            ..SCOPE
        };
        assert_eq!(
            SyncState::load_trusted_checkpoint(foreign, &bytes),
            Err(Error::InvalidWatermark(WatermarkError::WrongScope))
        );
        let mut damaged = bytes;
        damaged[4] ^= 1;
        for bad in [&[][..], &damaged, &damaged[..30]] {
            assert_eq!(
                SyncState::load_trusted_checkpoint(SCOPE, bad),
                Err(Error::ResetRequired)
            );
        }
        Ok(())
    }

    #[test]
    fn read_progress_delivers_both_directions_without_content_changes() -> Result<(), Error> {
        let mut live = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, 4), other(1, 1)], &[])?
            .with_read_state(7, &[range(1, 2), other(1, 1)])?;
        let before = live.checkpoint()?;
        let next = live.clone().with_read_state(8, &[range(2, 4)])?;
        assert_eq!(live.download_delta_to(&next, 3), Err(Error::TooManyIds));
        let delta = live.download_delta_to(&next, 4)?;
        assert!(delta.unseen_changes.ranges().is_empty());
        assert!(delta.added_ids.ranges().is_empty());
        assert!(delta.removed_ids.ranges().is_empty());
        assert_eq!(delta.read_ids.ranges(), &[range(3, 4)]);
        assert_eq!(delta.unread_ids.ranges(), &[range(1, 1), other(1, 1)]);
        // Read progress cannot serve as the adapter's mutation proof.
        assert_eq!(
            live.delta_to(&next),
            Err(Error::InvalidWatermark(
                WatermarkError::ReadProgressRequiresDownload
            ))
        );
        assert_eq!(live.advance(next.clone(), &[])?, delta);
        assert_eq!(live, next);
        assert_eq!(
            SyncState::restore(SCOPE, &before, &live),
            Err(Error::InvalidWatermark(WatermarkError::FloorMismatch))
        );
        assert_eq!(
            live.advance(next, &[]),
            Err(Error::InvalidWatermark(WatermarkError::Replay))
        );
        Ok(())
    }

    #[test]
    fn first_read_revision_refreshes_unknown_flags_on_a_legacy_floor() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 2)], &[range(1, 2)], &[])?;
        let next = floor.clone().with_read_state(1, &[range(1, 1)])?;
        assert_eq!(floor.download_delta_to(&next, 1), Err(Error::TooManyIds));
        let delta = floor.download_delta_to(&next, 2)?;
        assert_eq!(delta.read_ids.ranges(), &[range(1, 1)]);
        assert_eq!(delta.unread_ids.ranges(), &[range(2, 2)]);
        Ok(())
    }

    #[test]
    fn mixed_pages_separate_flag_changes_from_membership_and_deletions() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, 5)], &[])?
            .with_read_state(4, &[range(1, 3)])?;
        let next = SyncState::new(SCOPE, &[range(1, 4)], &[range(3, 6)], &[range(1, 2)])?
            .with_confirmed_deletions(&[range(2, 2)])?
            .with_read_state(5, &[range(4, 4), range(6, 6)])?;
        assert_eq!(floor.download_delta_to(&next, 4), Err(Error::TooManyIds));
        let delta = floor.download_delta_to(&next, 5)?;
        assert_eq!(delta.added_ids.ranges(), &[range(6, 6)]);
        assert_eq!(delta.removed_ids.ranges(), &[range(1, 2)]);
        assert_eq!(delta.deleted_ids.ranges(), &[range(2, 2)]);
        assert_eq!(delta.read_ids.ranges(), &[range(4, 4)]);
        assert_eq!(delta.unread_ids.ranges(), &[range(3, 3)]);
        Ok(())
    }

    #[test]
    fn read_progress_cannot_mask_regressions_or_unordered_removals() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 2)], &[range(1, MAX_IDS)], &[])?
            .with_read_state(3, &[range(1, 1)])?;
        let mut live = floor.clone();
        for rev in [2, 3] {
            let next = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, MAX_IDS)], &[])?
                .with_read_state(rev, &[])?;
            assert_eq!(
                live.advance(next, &[]),
                Err(Error::InvalidWatermark(WatermarkError::ReadRegression))
            );
        }
        let moved = SyncState::new(SCOPE, &[range(1, 2)], &[range(2, MAX_IDS)], &[range(1, 1)])?
            .with_read_state(4, &[])?;
        assert_eq!(
            live.advance(moved, &[]),
            Err(Error::InvalidWatermark(WatermarkError::Replay))
        );
        let huge = floor.clone().with_read_state(4, &[range(1, MAX_IDS)])?;
        assert_eq!(live.advance(huge, &[]), Err(Error::TooManyIds));
        assert_eq!(live, floor);
        Ok(())
    }

    #[test]
    fn extensions_require_canonical_in_scope_evidence_even_with_valid_crc() -> Result<(), Error> {
        let state = SyncState::new(SCOPE, &[], &[range(1, 1)], &[range(2, 2)])?;
        for (rev, id) in [(-1, 1), (0, 1), (1, 2)] {
            assert_eq!(
                state.clone().with_read_state(rev, &[range(id, id)]),
                Err(Error::InvalidRange)
            );
        }
        assert_eq!(
            state.clone().with_confirmed_deletions(&[range(1, 1)]),
            Err(Error::InvalidRange)
        );
        let mut bytes = state.with_read_state(1, &[range(1, 1)])?.checkpoint()?;
        bytes.truncate(bytes.len() - 12);
        bytes.extend(0i64.to_le_bytes());
        bytes.extend(crc32(&bytes).to_le_bytes());
        assert_eq!(
            SyncState::load_trusted_checkpoint(SCOPE, &bytes),
            Err(Error::ResetRequired)
        );
        Ok(())
    }

    #[test]
    fn filling_a_cn_gap_is_progress_but_reusing_the_old_checkpoint_is_not() -> Result<(), Error> {
        let mut live = SyncState::new(SCOPE, &[range(1, 3), range(5, 5)], &[], &[])?;
        let before = live.checkpoint()?;
        let next = SyncState::new(SCOPE, &[range(1, 5)], &[range(1, 1)], &[])?;
        assert_eq!(
            live.advance(next, &[])?.unseen_changes.ranges(),
            &[range(4, 4)]
        );
        assert_eq!(live.cnset_seen().watermark(A), Some(5));
        assert_eq!(live.id_watermark(A), Some(1));
        assert_eq!(
            SyncState::restore(SCOPE, &before, &live),
            Err(Error::InvalidWatermark(WatermarkError::FloorMismatch))
        );
        Ok(())
    }

    #[test]
    fn sparse_watermarks_and_id_churn_are_independent() -> Result<(), Error> {
        let mut old = SyncState::new(
            SCOPE,
            &[range(1, 2), range(3, 4), range(7, 7), other(2, 3)],
            &[range(1, 10), other(1, 5)],
            &[],
        )?;
        assert_eq!(old.cnset_seen().ranges()[0], range(1, 4));
        assert_eq!(old.cnset_seen().watermark(A), Some(7));
        assert_eq!(old.cnset_seen().watermark(B), Some(3));
        assert!(!old.cnset_seen().contains(A, 6));
        assert!(old.cnset_seen().contains(A, 7));
        assert!(!old.cnset_seen().contains(B, 7));
        let next = SyncState::new(
            SCOPE,
            &[range(1, MAX_GLOBCNT), other(2, 4)],
            &[range(2, 3), range(5, 12), other(6, 6)],
            &[range(1, 1), range(4, 4), other(1, 5)],
        )?;
        let delta = old.delta_to(&next)?;
        assert_eq!(
            delta.unseen_changes.ranges(),
            &[range(5, 6), range(8, MAX_GLOBCNT), other(4, 4)]
        );
        assert_eq!(delta.added_ids.ranges(), &[range(11, 12), other(6, 6)]);
        assert_eq!(
            delta.removed_ids.ranges(),
            &[range(1, 1), range(4, 4), other(1, 5)]
        );
        assert_eq!(old.advance(next.clone(), &[])?, delta);
        assert_eq!(old, next);
        assert_eq!(
            old.advance(next, &[]),
            Err(Error::InvalidWatermark(WatermarkError::Replay))
        );
        Ok(())
    }

    #[test]
    fn refuses_lost_intervals_replicas_and_stale_checkpoints() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 9), other(1, 3)], &[range(1, 5)], &[])?;
        let mut live = floor.clone();
        for regressed in [
            vec![range(1, 8), other(1, 4)],
            vec![range(1, 4), range(6, 9), other(1, 3)],
            vec![range(2, 10), other(1, 4)],
            vec![range(1, 10)],
            vec![],
        ] {
            let stale = SyncState::new(SCOPE, &regressed, &[], &[])?;
            assert_eq!(
                SyncState::restore(SCOPE, &stale.checkpoint()?, &floor),
                Err(Error::InvalidWatermark(WatermarkError::FloorMismatch))
            );
            assert_eq!(
                live.advance(stale, &[]),
                Err(Error::InvalidWatermark(WatermarkError::CnRegression))
            );
            assert_eq!(live, floor);
        }
        Ok(())
    }

    #[test]
    fn retirement_preserves_watermark_even_after_last_id_leaves() -> Result<(), Error> {
        let mut live = SyncState::new(SCOPE, &[range(1, 9)], &[range(1, 5)], &[])?;
        let stale = live.checkpoint()?;
        for ids in [
            vec![],
            vec![range(1, 4)],
            vec![range(1, 2), range(4, 6)],
            vec![other(1, 5)],
        ] {
            let regressed = SyncState::new(SCOPE, &[range(1, 10)], &ids, &[])?;
            assert_eq!(
                live.advance(regressed, &[]),
                Err(Error::InvalidWatermark(WatermarkError::IdRegression))
            );
            assert_eq!(live.checkpoint()?, stale);
        }
        let unordered = SyncState::new(SCOPE, &[range(1, 9)], &[], &[range(1, 5)])?;
        assert_eq!(
            live.advance(unordered, &[]),
            Err(Error::InvalidWatermark(WatermarkError::Replay))
        );
        let deleted = SyncState::new(SCOPE, &[range(1, 10)], &[], &[range(1, 5)])?;
        assert_eq!(
            live.advance(deleted, &[])?.removed_ids.ranges(),
            &[range(1, 5)]
        );
        assert_eq!(live.id_watermark(A), Some(5));
        assert_eq!(
            SyncState::restore(SCOPE, &stale, &live),
            Err(Error::InvalidWatermark(WatermarkError::FloorMismatch))
        );
        assert_eq!(SyncState::restore(SCOPE, &live.checkpoint()?, &live)?, live);

        let lost = SyncState::new(SCOPE, &[range(1, 11)], &[], &[range(1, 4)])?;
        assert_eq!(
            live.advance(lost, &[]),
            Err(Error::InvalidWatermark(WatermarkError::IdRegression))
        );
        let returned = SyncState::new(
            SCOPE,
            &[range(1, 11)],
            &[range(2, 3)],
            &[range(1, 1), range(4, 5)],
        )?;
        assert_eq!(
            live.advance(returned, &[])?.added_ids.ranges(),
            &[range(2, 3)]
        );
        assert_eq!(live.id_watermark(A), Some(5));
        Ok(())
    }

    #[test]
    fn refuses_foreign_snapshots_and_floors() -> Result<(), Error> {
        let mut live = SyncState::new(SCOPE, &[], &[], &[])?;
        let before = live.checkpoint()?;
        let wrong = Error::InvalidWatermark(WatermarkError::WrongScope);
        for scope in [
            SyncScope {
                tenant_id: 8,
                ..SCOPE
            },
            SyncScope {
                mailbox_id: 8,
                ..SCOPE
            },
            SyncScope {
                folder_id: 8,
                ..SCOPE
            },
        ] {
            let foreign = SyncState::new(scope, &[range(1, 2)], &[], &[])?;
            assert_eq!(
                SyncState::restore(SCOPE, &foreign.checkpoint()?, &live),
                Err(wrong)
            );
            assert_eq!(SyncState::restore(SCOPE, &before, &foreign), Err(wrong));
            assert_eq!(live.advance(foreign, &[]), Err(wrong));
            assert_eq!(live.checkpoint()?, before);
        }
        Ok(())
    }

    #[test]
    fn limits_count_across_replicas_and_retirements_without_expanding() -> Result<(), Error> {
        for ids in [
            vec![range(1, MAX_GLOBCNT)],
            vec![range(1, MAX_IDS), other(1, 1)],
        ] {
            assert_eq!(
                SyncState::new(SCOPE, &[], &ids, &[]),
                Err(Error::TooManyIds)
            );
        }
        let ids = [range(1, MAX_IDS)];
        assert_eq!(
            SyncState::new(SCOPE, &[], &ids, &[other(1, 1)]),
            Err(Error::TooManyIds)
        );
        assert_eq!(
            SyncState::new(SCOPE, &[], &[range(1, 3)], &[range(3, 4)]),
            Err(Error::InvalidRange)
        );
        let floor = SyncState::new(SCOPE, &[], &ids, &[])?;
        let mut bytes = floor.checkpoint()?;
        // Last byte of the IDSET interval's inclusive end. Keep a valid CRC.
        bytes[60] = 1;
        bytes.truncate(bytes.len() - 4);
        bytes.extend(crc32(&bytes).to_le_bytes());
        assert_eq!(SyncState::decode(&bytes), Err(Error::TooManyIds));
        assert_eq!(
            SyncState::restore(SCOPE, &bytes, &floor),
            Err(Error::ResetRequired)
        );
        Ok(())
    }

    #[test]
    fn duplicate_ost_message_ids_reject_the_batch_atomically() -> Result<(), Error> {
        let ids = [range(1, 1), other(1, 1)];
        let floor = SyncState::new(SCOPE, &[range(1, 2)], &ids, &[])?;
        let next = SyncState::new(SCOPE, &[range(1, 3)], &ids, &[])?;
        let mut live = floor.clone();
        let key = [1; 22];
        let change = |replica, operation| OstChange {
            item: MessageId {
                replica,
                counter: 1,
            },
            operation,
            base_key: &key,
            floor_key: &key,
            current_key: Some(&key),
        };
        for operation in [OstOperation::Edit, OstOperation::Delete] {
            let changes = [
                change(A, OstOperation::Edit),
                change(B, OstOperation::Edit),
                change(A, operation),
            ];
            let duplicate = Error::ConflictDetected {
                item: changes[0].item,
                kind: ConflictKind::DuplicateMessageId,
            };
            assert_eq!(floor.validate_ost(&floor, &changes), Err(duplicate));
            assert_eq!(live.advance(next.clone(), &changes), Err(duplicate));
            assert_eq!(live, floor);
        }
        let distinct = [
            change(A, OstOperation::Edit),
            change(B, OstOperation::Delete),
        ];
        floor.validate_ost(&floor, &distinct)?;
        assert_eq!(
            live.advance(floor.clone(), &distinct),
            Err(Error::InvalidWatermark(WatermarkError::Replay))
        );
        live.advance(next.clone(), &distinct)?;
        assert_eq!(live, next);
        Ok(())
    }

    #[test]
    fn ost_conflicts_leave_the_entire_batch_pending() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 2)], &[range(1, 2)], &[])?;
        let next = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, 2)], &[])?;
        let deleted = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, 1)], &[range(2, 2)])?;
        let original = [1; 22];
        let changed = [2; 22];
        let item = MessageId {
            replica: A,
            counter: 2,
        };
        let clean = || OstChange {
            item: MessageId {
                replica: A,
                counter: 1,
            },
            operation: OstOperation::Edit,
            base_key: &original,
            floor_key: &original,
            current_key: Some(&original),
        };
        for (snapshot, operation, base_key, current_key, kind) in [
            (
                &deleted,
                OstOperation::Edit,
                &original,
                None,
                ConflictKind::EditVsDelete,
            ),
            (
                &next,
                OstOperation::Delete,
                &original,
                Some(&changed[..]),
                ConflictKind::EditVsDelete,
            ),
            (
                &next,
                OstOperation::Edit,
                &original,
                Some(&changed[..]),
                ConflictKind::ConcurrentEdit,
            ),
            (
                &next,
                OstOperation::Edit,
                &changed,
                Some(&original[..]),
                ConflictKind::StaleChangeKey,
            ),
            (
                &next,
                OstOperation::Edit,
                &original,
                None,
                ConflictKind::StaleChangeKey,
            ),
            (
                &next,
                OstOperation::Edit,
                &original,
                Some(&changed[..16]),
                ConflictKind::StaleChangeKey,
            ),
        ] {
            let mut live = floor.clone();
            let changes = [
                clean(),
                OstChange {
                    item,
                    operation,
                    base_key,
                    current_key,
                    ..clean()
                },
            ];
            for _ in 0..2 {
                assert_eq!(
                    live.advance(snapshot.clone(), &changes),
                    Err(Error::ConflictDetected { item, kind })
                );
                assert_eq!(live, floor);
            }
        }
        let mut live = floor.clone();
        let both_deleted = || OstChange {
            item,
            operation: OstOperation::Delete,
            current_key: None,
            ..clean()
        };
        // The same folder snapshot can result from a move or exclusion.
        let conflict = Error::ConflictDetected {
            item,
            kind: ConflictKind::StaleChangeKey,
        };
        assert_eq!(
            floor.validate_ost(&deleted, &[both_deleted()]),
            Err(conflict)
        );
        assert_eq!(
            live.advance(deleted.clone(), &[clean(), both_deleted()]),
            Err(conflict)
        );
        assert_eq!(live, floor);
        let deleted = deleted.with_confirmed_deletions(&[range(2, 2)])?;
        let delta = live.advance(deleted.clone(), &[clean(), both_deleted()])?;
        assert_eq!(delta.deleted_ids.ranges(), &[range(2, 2)]);
        assert_eq!(live, deleted);
        Ok(())
    }

    #[test]
    fn delta_fragmentation_fails_atomically() -> Result<(), Error> {
        let cuts: Vec<_> = (1..=512).map(|i| range(i * 2, i * 2)).collect();
        let mut live = SyncState::new(SCOPE, &[], &[range(1, MAX_IDS)], &[])?;
        let before = live.clone();
        let next = SyncState::new(SCOPE, &[range(1, 2)], &cuts, &[])?;
        assert_eq!(live.advance(next, &[]), Err(Error::TooManyRanges));
        assert_eq!(live, before);
        Ok(())
    }

    #[test]
    fn empty_and_largest_checkpoints_round_trip() -> Result<(), Error> {
        let groups: Vec<_> = (1u128..=512)
            .map(|i| CounterRange {
                replica: i.to_be_bytes(),
                ..range(MAX_GLOBCNT, MAX_GLOBCNT)
            })
            .collect();
        let empty = SyncState::new(SCOPE, &[], &[], &[])?;
        let largest = SyncState::new(SCOPE, &groups, &groups, &[])?;
        assert_eq!(largest.checkpoint()?.len(), 38 + 2 * MAX_RANGES * 30);
        assert_eq!(
            largest.clone().with_read_state(1, &groups),
            Err(Error::TooManyRanges)
        );
        for state in [empty, largest] {
            let bytes = state.checkpoint()?;
            assert!(bytes.len() <= MAX_BUFFER_SIZE);
            assert_eq!(SyncState::restore(SCOPE, &bytes, &state)?, state);
        }
        Ok(())
    }

    #[test]
    fn rejects_excess_ranges_even_with_valid_length_and_crc() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        let split: Vec<_> = (1..=512).map(|i| range(i * 2, i * 2)).collect();
        assert_eq!(
            SyncState::new(SCOPE, &[], &split, &[other(1, 1)]),
            Err(Error::TooManyRanges)
        );
        let mut bytes = floor.checkpoint()?;
        bytes.truncate(30); // Scope and empty CNSET.
        bytes.extend((17u16 + 513 * 13).to_le_bytes());
        bytes.extend(A);
        for i in 1u16..=513 {
            let [hi, lo] = (i * 2).to_be_bytes();
            bytes.extend([RANGE, 0, 0, 0, 0, hi, lo, 0, 0, 0, 0, hi, lo]);
        }
        bytes.push(END);
        bytes.extend(0u16.to_le_bytes());
        bytes.extend(crc32(&bytes).to_le_bytes());
        assert_eq!(SyncState::decode(&bytes), Err(Error::TooManyRanges));
        assert_eq!(
            SyncState::restore(SCOPE, &bytes, &floor),
            Err(Error::ResetRequired)
        );
        Ok(())
    }

    #[test]
    fn every_truncation_and_single_bit_error_requires_reset() -> Result<(), Error> {
        let state = SyncState::new(SCOPE, &[range(1, 2), range(5, 6)], &[other(1, 2)], &[])?;
        let mut bytes = state.checkpoint()?;
        for i in 0..bytes.len() {
            assert_eq!(
                SyncState::restore(SCOPE, &bytes[..i], &state),
                Err(Error::ResetRequired)
            );
            for bit in 0..8 {
                bytes[i] ^= 1 << bit;
                assert_eq!(
                    SyncState::restore(SCOPE, &bytes, &state),
                    Err(Error::ResetRequired)
                );
                bytes[i] ^= 1 << bit;
            }
        }
        bytes.push(0);
        assert_eq!(
            SyncState::restore(SCOPE, &bytes, &state),
            Err(Error::ResetRequired)
        );
        bytes.resize(MAX_BUFFER_SIZE + 1, 0);
        assert_eq!(
            SyncState::restore(SCOPE, &bytes, &state),
            Err(Error::ResetRequired)
        );
        Ok(())
    }

    #[test]
    fn checked_envelope_still_requires_canonical_complete_sets() -> Result<(), Error> {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let mut body = b"ICS2".to_vec();
        body.extend(1i64.to_le_bytes());
        body.extend(7i64.to_le_bytes());
        body.extend(42u64.to_le_bytes());
        body.extend(43u16.to_le_bytes());
        body.extend(A);
        body.extend([0x52, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2]);
        body.extend([0x52, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4, 5, 6]);
        body.extend([0, 0, 0, 0, 0]);
        let state = SyncState::new(SCOPE, &[range(1, 2), range(4, 0x0102_0304_0506)], &[], &[])?;
        let mut valid = body.clone();
        valid.extend(crc32(&body).to_le_bytes());
        assert_eq!(state.checkpoint()?, valid);
        assert_eq!(SyncState::restore(SCOPE, &valid, &state)?, state);
        for (offset, byte) in [
            (3, b'1'),  // legacy version
            (28, 42),   // missing End
            (46, 0),    // empty group
            (59, 0xff), // unknown command
            (65, 2),    // overlap
            (65, 3),    // unmerged adjacency
            (73, 1),    // truncated second set
            (77, 0),    // trailing data
        ] {
            let mut malformed = body.clone();
            if offset == malformed.len() {
                malformed.push(byte);
            } else {
                malformed[offset] = byte;
            }
            malformed.extend(crc32(&malformed).to_le_bytes());
            assert_eq!(
                SyncState::restore(SCOPE, &malformed, &state),
                Err(Error::ResetRequired)
            );
        }
        Ok(())
    }

    #[test]
    fn range_subtraction_matches_all_small_set_pairs() -> Result<(), Error> {
        let sets: Vec<_> = (0u32..64)
            .map(|mask| {
                let points: Vec<_> = (1..=6)
                    .filter(|i| mask & (1 << (i - 1)) != 0)
                    .map(|i| range(i, i))
                    .collect();
                RangeSet::from_ranges(&points)
            })
            .collect::<Result<_, _>>()?;
        for (i, left) in sets.iter().enumerate() {
            for (j, right) in sets.iter().enumerate() {
                let diff = left.difference(right)?;
                assert_eq!(diff, sets[i & !j]);
            }
        }
        Ok(())
    }
}
