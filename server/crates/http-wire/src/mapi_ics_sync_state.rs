//! MS-OXCFXICS CnsetSeen and IdsetGiven for one authorized sync scope.
//! The host selects the mailbox, folder and sync configuration, and persists
//! the new snapshot only after successful delivery. ROP framing lives in
//! `mapi_rop`. Counters are ordered within a replica, never across replicas.
//!
//! Checkpoints are server-local. Their CRC detects storage corruption.
//! Authenticate client input separately and retain an independent rollback floor.
#![forbid(unsafe_code)]

use crate::mapi_rop::MAX_BUFFER_SIZE;

/// Per set, including each delta. Even 512 distinct GUIDs in each of the
/// two sets fit in one bounded checkpoint (30 bytes per singleton group).
pub const MAX_RANGES: usize = 512;
pub const MAX_GLOBCNT: u64 = 0xffff_ffff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidMailbox,
    WrongMailbox,
    InvalidRange,
    UnsortedOrOverlapping,
    TooManyRanges,
    Rollback,
    InvalidCheckpoint,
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
    mailbox_id: i64,
    cnset_seen: RangeSet,
    idset_given: RangeSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub unseen_changes: RangeSet,
    pub added_ids: RangeSet,
    /// IDs that left the sync scope, including deletions and moves.
    pub removed_ids: RangeSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restore {
    FullSync,
    Resume(SyncState),
}

impl SyncState {
    /// Supply the authenticated mailbox ID and complete, sorted sets.
    pub fn new(
        mailbox_id: i64,
        cnset_seen: &[CounterRange],
        idset_given: &[CounterRange],
    ) -> Result<Self, Error> {
        if mailbox_id <= 0 {
            return Err(Error::InvalidMailbox);
        }
        Ok(Self {
            mailbox_id,
            cnset_seen: RangeSet::from_ranges(cnset_seen)?,
            idset_given: RangeSet::from_ranges(idset_given)?,
        })
    }

    pub fn cnset_seen(&self) -> &RangeSet {
        &self.cnset_seen
    }

    pub fn idset_given(&self) -> &RangeSet {
        &self.idset_given
    }

    // Each previously acknowledged interval must still be covered in full.
    // This also catches lost replicas and holes below an unchanged maximum.
    fn check_successor(&self, next: &Self) -> Result<(), Error> {
        if self.mailbox_id != next.mailbox_id {
            return Err(Error::WrongMailbox);
        }
        for old in self.cnset_seen.ranges() {
            let current = next.cnset_seen.covering(old.replica, old.first);
            if current.is_none_or(|r| r.last < old.last) {
                return Err(Error::Rollback);
            }
        }
        Ok(())
    }

    /// Compare against a complete authoritative snapshot without committing it.
    /// CnsetSeen only grows (including filling gaps). IdsetGiven may shrink.
    pub fn delta_to(&self, next: &Self) -> Result<Delta, Error> {
        self.check_successor(next)?;
        Ok(Delta {
            unseen_changes: next.cnset_seen.difference(&self.cnset_seen)?,
            added_ids: next.idset_given.difference(&self.idset_given)?,
            removed_ids: self.idset_given.difference(&next.idset_given)?,
        })
    }

    /// Replace both sets atomically. Errors leave the prior checkpoint intact.
    pub fn advance(&mut self, next: Self) -> Result<Delta, Error> {
        let delta = self.delta_to(&next)?;
        *self = next;
        Ok(delta)
    }

    /// Version, mailbox, CnsetSeen, IdsetGiven, CRC-32. Each set has a u16
    /// byte length. Envelope integers are little-endian. The contained
    /// GUID-based IDSETs use only GLOBSET Range and End commands.
    pub fn checkpoint(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(self.mailbox_id.to_le_bytes());
        for set in [&self.cnset_seen, &self.idset_given] {
            let mut body = Vec::new();
            for group in set.ranges().chunk_by(|a, b| a.replica == b.replica) {
                let head = group.first().ok_or(Error::InvalidCheckpoint)?;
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
            let len = u16::try_from(body.len()).map_err(|_| Error::InvalidCheckpoint)?;
            bytes.extend(len.to_le_bytes());
            bytes.extend(body);
        }
        bytes.extend(crc32(&bytes).to_le_bytes());
        Ok(bytes)
    }

    /// Missing, damaged or ambiguously ordered checkpoints require full sync.
    /// A foreign checkpoint or a CN regression against the last accepted
    /// snapshot is an explicit refusal. Retain that floor during full sync.
    pub fn restore(mailbox_id: i64, bytes: &[u8], floor: Option<&Self>) -> Result<Restore, Error> {
        if mailbox_id <= 0 {
            return Err(Error::InvalidMailbox);
        }
        if floor.is_some_and(|s| s.mailbox_id != mailbox_id) {
            return Err(Error::WrongMailbox);
        }
        let Ok(state) = Self::decode(bytes) else {
            return Ok(Restore::FullSync);
        };
        if state.mailbox_id != mailbox_id {
            return Err(Error::WrongMailbox);
        }
        if let Some(previous) = floor {
            previous.check_successor(&state)?;
            // Membership can change without advancing CnsetSeen. Only the
            // authoritative source can order such snapshots.
            if previous.cnset_seen == state.cnset_seen && previous.idset_given != state.idset_given
            {
                return Ok(Restore::FullSync);
            }
        }
        Ok(Restore::Resume(state))
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BUFFER_SIZE {
            return Err(Error::InvalidCheckpoint);
        }
        let (body, checksum) = bytes.split_last_chunk().ok_or(Error::InvalidCheckpoint)?;
        if crc32(body) != u32::from_le_bytes(*checksum) {
            return Err(Error::InvalidCheckpoint);
        }
        let mut reader = Reader(body.strip_prefix(MAGIC).ok_or(Error::InvalidCheckpoint)?);
        let mailbox_id = i64::from_le_bytes(reader.take()?);
        let cnset_seen = reader.set()?;
        let idset_given = reader.set()?;
        if mailbox_id <= 0 || !reader.0.is_empty() {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(Self {
            mailbox_id,
            cnset_seen,
            idset_given,
        })
    }
}

const MAGIC: &[u8; 4] = b"ICS1";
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
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::InvalidCheckpoint)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn counter(&mut self) -> Result<u64, Error> {
        let [a, b, c, d, e, f] = self.take()?;
        Ok(u64::from_be_bytes([0, 0, a, b, c, d, e, f]))
    }

    fn set(&mut self) -> Result<RangeSet, Error> {
        let size = usize::from(u16::from_le_bytes(self.take()?));
        let (body, rest) = self
            .0
            .split_at_checked(size)
            .ok_or(Error::InvalidCheckpoint)?;
        self.0 = rest;
        let mut reader = Reader(body);
        let mut set = RangeSet::default();
        while !reader.0.is_empty() {
            let replica = reader.take()?;
            if set.ranges().last().is_some_and(|r| r.replica >= replica) {
                return Err(Error::InvalidCheckpoint);
            }
            if reader.take()? != [RANGE] {
                return Err(Error::InvalidCheckpoint);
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
                    return Err(Error::InvalidCheckpoint);
                }
                match reader.take()? {
                    [END] => break,
                    [RANGE] => {}
                    _ => return Err(Error::InvalidCheckpoint),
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
    fn validates_both_sets_before_coalescing() {
        assert_eq!(SyncState::new(0, &[], &[]), Err(Error::InvalidMailbox));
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
            assert!(SyncState::new(1, &bad, &[]).is_err());
            assert!(SyncState::new(1, &[], &bad).is_err());
        }
        let adjacent: Vec<_> = (1..=513).map(|i| range(i, i)).collect();
        assert_eq!(SyncState::new(1, &adjacent, &[]), Err(Error::TooManyRanges));
        assert_eq!(SyncState::new(1, &[], &adjacent), Err(Error::TooManyRanges));
    }

    #[test]
    fn sparse_watermarks_and_id_churn_are_independent() -> Result<(), Error> {
        let mut old = SyncState::new(
            7,
            &[range(1, 2), range(3, 4), range(7, 7), other(2, 3)],
            &[range(1, 10), other(1, 5)],
        )?;
        assert_eq!(old.cnset_seen().ranges()[0], range(1, 4));
        assert_eq!(old.cnset_seen().watermark(A), Some(7));
        assert_eq!(old.cnset_seen().watermark(B), Some(3));
        assert!(!old.cnset_seen().contains(A, 6));
        assert!(old.cnset_seen().contains(A, 7));
        assert!(!old.cnset_seen().contains(B, 7));
        let next = SyncState::new(
            7,
            &[range(1, MAX_GLOBCNT), other(2, 4)],
            &[range(2, 3), range(5, 12), other(6, 6)],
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
        assert_eq!(old.advance(next.clone())?, delta);
        assert_eq!(old, next);
        let replay = old.delta_to(&next)?;
        assert!(replay.unseen_changes.ranges().is_empty());
        assert!(replay.added_ids.ranges().is_empty());
        assert!(replay.removed_ids.ranges().is_empty());
        Ok(())
    }

    #[test]
    fn refuses_lost_intervals_replicas_and_stale_checkpoints() -> Result<(), Error> {
        let floor = SyncState::new(7, &[range(1, 9), other(1, 3)], &[range(1, 5)])?;
        let mut live = floor.clone();
        for regressed in [
            vec![range(1, 8), other(1, 4)],
            vec![range(1, 4), range(6, 9), other(1, 3)],
            vec![range(2, 10), other(1, 4)],
            vec![range(1, 10)],
            vec![],
        ] {
            let stale = SyncState::new(7, &regressed, &[])?;
            assert_eq!(
                SyncState::restore(7, &stale.checkpoint()?, Some(&floor)),
                Err(Error::Rollback)
            );
            assert_eq!(live.advance(stale), Err(Error::Rollback));
            assert_eq!(live, floor);
        }
        Ok(())
    }

    #[test]
    fn id_only_update_cannot_be_reversed_by_checkpoint_replay() -> Result<(), Error> {
        let mut live = SyncState::new(7, &[range(1, 9)], &[range(1, 5)])?;
        let stale = live.checkpoint()?;
        let next = SyncState::new(7, &[range(1, 9)], &[range(1, 4)])?;
        assert_eq!(live.advance(next)?.removed_ids.ranges(), &[range(5, 5)]);
        assert_eq!(
            SyncState::restore(7, &stale, Some(&live))?,
            Restore::FullSync
        );
        assert_eq!(
            SyncState::restore(7, &live.checkpoint()?, Some(&live))?,
            Restore::Resume(live)
        );
        Ok(())
    }

    #[test]
    fn refuses_foreign_snapshots_and_floors() -> Result<(), Error> {
        let mut live = SyncState::new(3, &[], &[])?;
        let foreign = SyncState::new(4, &[range(1, 2)], &[])?;
        assert_eq!(
            SyncState::restore(3, &foreign.checkpoint()?, None),
            Err(Error::WrongMailbox)
        );
        assert_eq!(
            SyncState::restore(3, &[], Some(&foreign)),
            Err(Error::WrongMailbox)
        );
        assert_eq!(live.advance(foreign), Err(Error::WrongMailbox));
        assert_eq!(live, SyncState::new(3, &[], &[])?);
        Ok(())
    }

    #[test]
    fn delta_fragmentation_fails_atomically() -> Result<(), Error> {
        let cuts: Vec<_> = (1..=512).map(|i| range(i * 2, i * 2)).collect();
        let mut live = SyncState::new(3, &[], &[range(1, MAX_GLOBCNT)])?;
        let before = live.clone();
        let next = SyncState::new(3, &[range(1, 2)], &cuts)?;
        assert_eq!(live.advance(next), Err(Error::TooManyRanges));
        assert_eq!(live, before);
        Ok(())
    }

    #[test]
    fn empty_and_largest_checkpoints_round_trip() -> Result<(), Error> {
        let groups: Vec<_> = (1u128..=512)
            .map(|i| CounterRange {
                replica: i.to_be_bytes(),
                ..range(1, MAX_GLOBCNT)
            })
            .collect();
        let empty = SyncState::new(5, &[], &[])?;
        let largest = SyncState::new(5, &groups, &groups)?;
        assert_eq!(largest.checkpoint()?.len(), 20 + 2 * MAX_RANGES * 30);
        for state in [empty.clone(), largest] {
            let bytes = state.checkpoint()?;
            assert!(bytes.len() <= MAX_BUFFER_SIZE);
            assert_eq!(
                SyncState::restore(5, &bytes, Some(&empty))?,
                Restore::Resume(state)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_excess_ranges_even_with_valid_length_and_crc() -> Result<(), Error> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(5i64.to_le_bytes());
        bytes.extend(0u16.to_le_bytes());
        bytes.extend((17u16 + 513 * 13).to_le_bytes());
        bytes.extend(A);
        for i in 1u16..=513 {
            let [hi, lo] = (i * 2).to_be_bytes();
            bytes.extend([RANGE, 0, 0, 0, 0, hi, lo, 0, 0, 0, 0, hi, lo]);
        }
        bytes.push(END);
        bytes.extend(crc32(&bytes).to_le_bytes());
        assert_eq!(SyncState::decode(&bytes), Err(Error::TooManyRanges));
        assert_eq!(SyncState::restore(5, &bytes, None)?, Restore::FullSync);
        Ok(())
    }

    #[test]
    fn every_truncation_and_single_bit_error_forces_full_sync() -> Result<(), Error> {
        let state = SyncState::new(5, &[range(1, 2), range(5, 6)], &[other(1, 2)])?;
        let mut bytes = state.checkpoint()?;
        for i in 0..bytes.len() {
            assert_eq!(
                SyncState::restore(5, &bytes[..i], Some(&state))?,
                Restore::FullSync
            );
            for bit in 0..8 {
                bytes[i] ^= 1 << bit;
                assert_eq!(
                    SyncState::restore(5, &bytes, Some(&state))?,
                    Restore::FullSync
                );
                bytes[i] ^= 1 << bit;
            }
        }
        bytes.push(0);
        assert_eq!(SyncState::restore(5, &bytes, None)?, Restore::FullSync);
        bytes.resize(MAX_BUFFER_SIZE + 1, 0);
        assert_eq!(SyncState::restore(5, &bytes, None)?, Restore::FullSync);
        Ok(())
    }

    #[test]
    fn checked_envelope_still_requires_canonical_complete_sets() -> Result<(), Error> {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let mut body = b"ICS1".to_vec();
        body.extend(5i64.to_le_bytes());
        body.extend(43u16.to_le_bytes());
        body.extend(A);
        body.extend([0x52, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2]);
        body.extend([0x52, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4, 5, 6]);
        body.extend([0, 0, 0]);
        let state = SyncState::new(5, &[range(1, 2), range(4, 0x0102_0304_0506)], &[])?;
        let mut valid = body.clone();
        valid.extend(crc32(&body).to_le_bytes());
        assert_eq!(state.checkpoint()?, valid);
        assert_eq!(SyncState::restore(5, &valid, None)?, Restore::Resume(state));
        for (offset, byte) in [
            (3, b'2'),  // unknown version
            (12, 42),   // missing End
            (30, 0),    // empty group
            (43, 0xff), // unknown command
            (49, 2),    // overlap
            (49, 3),    // unmerged adjacency
            (57, 1),    // truncated second set
            (59, 0),    // trailing data
        ] {
            let mut malformed = body.clone();
            if offset == malformed.len() {
                malformed.push(byte);
            } else {
                malformed[offset] = byte;
            }
            malformed.extend(crc32(&malformed).to_le_bytes());
            assert_eq!(SyncState::restore(5, &malformed, None)?, Restore::FullSync);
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
