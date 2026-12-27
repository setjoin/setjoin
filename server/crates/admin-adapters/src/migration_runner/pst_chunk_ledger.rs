//! Offline ledger for one authorized PST import or export volume. The caller
//! stages bytes and quarantined items, then persists the records and checkpoint
//! with the corresponding effects before acknowledging progress. Discard the
//! in-memory advance on a failed commit. Keep the latest checkpoint in trusted
//! storage. A fingerprint alone cannot authenticate a replacement history.
//!
//! The decoder must bound its output while streaming and supply measured sizes.
//! Only the completion receipt is intended for logs.
#![forbid(unsafe_code)]

use super::pst_export_plan::MAX_VOLUME_BYTES;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{ErrorKind, Read};

pub const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CHUNKS: usize = 65_536;
pub const MAX_BAD_ITEMS: u32 = 10_000;
pub const MAX_EXPANSION_RATIO: u64 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Import,
    Export,
}

#[derive(Clone, Copy)]
pub struct Transfer {
    /// Nonzero fingerprint of the authorized tenant, mailbox, job and volume.
    pub scope: [u8; 32],
    pub direction: Direction,
    pub total_bytes: u64,
    /// SHA-256 of the actual file, distinct from the export plan manifest.
    pub file_sha256: [u8; 32],
    pub max_expanded_bytes: u64,
    /// Both quarantine limits are inclusive. Zero disables quarantine.
    pub max_bad_items: u32,
    pub max_bad_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum QuarantineReason {
    Corrupt,
    Unsupported,
    Oversized,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BadItem {
    /// One-based ordinal in decoder output order across the entire volume.
    pub ordinal: u64,
    pub expanded_bytes: u64,
    pub reason: QuarantineReason,
}

/// Private storage metadata. Bound the number of records and items before
/// materializing them. Charge each item to the chunk where decoding ends.
#[derive(Clone, Eq, PartialEq)]
pub struct ChunkRecord {
    pub offset: u64,
    pub bytes: u64,
    pub sha256: [u8; 32],
    /// Includes quarantined output. Use the input size for uncompressed data.
    pub expanded_bytes: u64,
    pub bad_items: Box<[BadItem]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Appended,
    /// The logical range still advances and consumes all applicable budgets.
    DuplicateContent {
        first_offset: u64,
    },
    Replay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionReceipt {
    pub direction: Direction,
    pub bytes: u64,
    pub expanded_bytes: u64,
    pub chunks: usize,
    pub duplicate_chunks: usize,
    pub quarantined_items: u32,
    pub quarantined_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    InvalidTransfer,
    InvalidChunkSize,
    OffsetMismatch,
    ConflictingReplay,
    ChunkDigestMismatch,
    ExpansionLimit,
    InvalidBadItem,
    QuarantineLimit,
    Capacity,
    Overflow,
    CheckpointMismatch,
    Incomplete,
    ReadFailed,
    FileSizeMismatch,
    FileDigestMismatch,
}

use LedgerError::*;

pub struct PstChunkLedger {
    transfer: Transfer,
    records: Vec<ChunkRecord>,
    first_offsets: HashMap<[u8; 32], u64>,
    fingerprint: Sha256,
    totals: CompletionReceipt,
    last_bad_ordinal: u64,
}

impl PstChunkLedger {
    pub fn new(transfer: Transfer) -> Result<Self, LedgerError> {
        if transfer.scope == [0; 32]
            || !(1..=MAX_VOLUME_BYTES).contains(&transfer.total_bytes)
            || !(1..=MAX_VOLUME_BYTES).contains(&transfer.max_expanded_bytes)
            || transfer.max_bad_items > MAX_BAD_ITEMS
            || transfer.max_bad_bytes > transfer.max_expanded_bytes
        {
            return Err(InvalidTransfer);
        }
        let mut fingerprint = Sha256::new();
        fingerprint.update(b"setjoin:pst-chunk-ledger:v1\0");
        fingerprint.update(transfer.scope);
        fingerprint.update(match transfer.direction {
            Direction::Import => b"I",
            Direction::Export => b"E",
        });
        fingerprint.update(transfer.total_bytes.to_be_bytes());
        fingerprint.update(transfer.file_sha256);
        fingerprint.update(transfer.max_expanded_bytes.to_be_bytes());
        fingerprint.update(transfer.max_bad_items.to_be_bytes());
        fingerprint.update(transfer.max_bad_bytes.to_be_bytes());
        Ok(Self {
            transfer,
            records: Vec::new(),
            first_offsets: HashMap::new(),
            fingerprint,
            totals: CompletionReceipt {
                direction: transfer.direction,
                bytes: 0,
                expanded_bytes: 0,
                chunks: 0,
                duplicate_chunks: 0,
                quarantined_items: 0,
                quarantined_bytes: 0,
            },
            last_bad_ordinal: 0,
        })
    }

    pub fn next_offset(&self) -> u64 {
        self.totals.bytes
    }

    /// Set this ceiling before decoding a new chunk at `next_offset()`.
    /// Stop on excess output even if the archive declared a smaller size.
    pub fn expansion_limit(&self, bytes: u64) -> Result<u64, LedgerError> {
        if self.records.len() >= MAX_CHUNKS {
            return Err(Capacity);
        }
        if !(1..=MAX_CHUNK_BYTES).contains(&bytes)
            || bytes
                > self
                    .transfer
                    .total_bytes
                    .checked_sub(self.next_offset())
                    .ok_or(Overflow)?
        {
            return Err(InvalidChunkSize);
        }
        let remaining = self
            .transfer
            .max_expanded_bytes
            .checked_sub(self.totals.expanded_bytes)
            .ok_or(Overflow)?;
        if remaining == 0 {
            return Err(ExpansionLimit);
        }
        Ok(bytes
            .checked_mul(MAX_EXPANSION_RATIO)
            .ok_or(Overflow)?
            .min(MAX_CHUNK_BYTES)
            .min(remaining))
    }

    pub fn records(&self) -> &[ChunkRecord] {
        &self.records
    }

    pub fn checkpoint(&self) -> [u8; 32] {
        self.fingerprint.clone().finalize().into()
    }

    /// Rebuild only contiguous, committed records. Never accept replay rows
    /// in persisted history or take aggregate counters from storage.
    pub fn resume(
        transfer: Transfer,
        records: impl IntoIterator<Item = ChunkRecord>,
        trusted_checkpoint: [u8; 32],
    ) -> Result<Self, LedgerError> {
        let mut ledger = Self::new(transfer)?;
        for record in records {
            ledger.append(record)?;
        }
        if ledger.checkpoint() != trusted_checkpoint {
            return Err(CheckpointMismatch);
        }
        Ok(ledger)
    }

    /// Verify even a retry against the actual bytes. An old range must match
    /// the entire committed record, including expansion and item dispositions.
    pub fn commit(
        &mut self,
        record: ChunkRecord,
        bytes: &[u8],
    ) -> Result<Disposition, LedgerError> {
        if record.bytes != u64::try_from(bytes.len()).map_err(|_| Overflow)?
            || !(1..=MAX_CHUNK_BYTES).contains(&record.bytes)
        {
            return Err(InvalidChunkSize);
        }
        if <[u8; 32]>::from(Sha256::digest(bytes)) != record.sha256 {
            return Err(ChunkDigestMismatch);
        }
        if record.offset < self.next_offset() {
            let index = self
                .records
                .binary_search_by_key(&record.offset, |r| r.offset)
                .map_err(|_| OffsetMismatch)?;
            return match self.records.get(index) {
                Some(saved) if *saved == record => Ok(Disposition::Replay),
                _ => Err(ConflictingReplay),
            };
        }
        self.append(record)
    }

    fn append(&mut self, record: ChunkRecord) -> Result<Disposition, LedgerError> {
        if record.offset != self.next_offset() {
            return Err(OffsetMismatch);
        }
        let limit = self.expansion_limit(record.bytes)?;
        let mut next = self.totals;
        next.bytes = record.offset.checked_add(record.bytes).ok_or(Overflow)?;
        next.expanded_bytes = next
            .expanded_bytes
            .checked_add(record.expanded_bytes)
            .ok_or(Overflow)?;
        if !(1..=limit).contains(&record.expanded_bytes) {
            return Err(ExpansionLimit);
        }

        let count = u32::try_from(record.bad_items.len()).map_err(|_| QuarantineLimit)?;
        next.quarantined_items = next.quarantined_items.checked_add(count).ok_or(Overflow)?;
        if next.quarantined_items > self.transfer.max_bad_items {
            return Err(QuarantineLimit);
        }
        let mut ordinal = self.last_bad_ordinal;
        let mut bad_bytes = 0_u64;
        for item in &record.bad_items {
            if item.ordinal <= ordinal || item.expanded_bytes == 0 {
                return Err(InvalidBadItem);
            }
            ordinal = item.ordinal;
            bad_bytes = bad_bytes.checked_add(item.expanded_bytes).ok_or(Overflow)?;
            if bad_bytes > record.expanded_bytes {
                return Err(InvalidBadItem);
            }
        }
        next.quarantined_bytes = next
            .quarantined_bytes
            .checked_add(bad_bytes)
            .ok_or(Overflow)?;
        if next.quarantined_bytes > self.transfer.max_bad_bytes {
            return Err(QuarantineLimit);
        }
        next.chunks = next.chunks.checked_add(1).ok_or(Overflow)?;
        let disposition = match self.first_offsets.get(&record.sha256) {
            Some(&first_offset) => {
                next.duplicate_chunks = next.duplicate_chunks.checked_add(1).ok_or(Overflow)?;
                Disposition::DuplicateContent { first_offset }
            }
            None => {
                self.first_offsets.try_reserve(1).map_err(|_| Capacity)?;
                Disposition::Appended
            }
        };
        self.records.try_reserve(1).map_err(|_| Capacity)?;

        // No fallible operations after this point. Fixed-width fields and an
        // explicit item count bind every boundary in the ordered history.
        self.fingerprint.update(record.offset.to_be_bytes());
        self.fingerprint.update(record.bytes.to_be_bytes());
        self.fingerprint.update(record.sha256);
        self.fingerprint.update(record.expanded_bytes.to_be_bytes());
        self.fingerprint.update(count.to_be_bytes());
        for item in &record.bad_items {
            self.fingerprint.update(item.ordinal.to_be_bytes());
            self.fingerprint.update(item.expanded_bytes.to_be_bytes());
            self.fingerprint.update(match item.reason {
                QuarantineReason::Corrupt => b"C",
                QuarantineReason::Unsupported => b"U",
                QuarantineReason::Oversized => b"O",
            });
        }
        if disposition == Disposition::Appended {
            self.first_offsets.insert(record.sha256, record.offset);
        }
        self.records.push(record);
        self.totals = next;
        self.last_bad_ordinal = ordinal;
        Ok(disposition)
    }

    /// Read the staged file from byte zero. Verify each range and the whole
    /// volume, including EOF, before issuing an aggregate-only receipt.
    pub fn complete(&self, mut file: impl Read) -> Result<CompletionReceipt, LedgerError> {
        if self.next_offset() != self.transfer.total_bytes {
            return Err(Incomplete);
        }
        let mut whole = Sha256::new();
        let mut buffer = [0_u8; 16 * 1024];
        for record in &self.records {
            let mut chunk = Sha256::new();
            let mut remaining = usize::try_from(record.bytes).map_err(|_| Overflow)?;
            while remaining > 0 {
                let len = remaining.min(buffer.len());
                let part = buffer.get_mut(..len).ok_or(Overflow)?;
                file.read_exact(part).map_err(|err| match err.kind() {
                    ErrorKind::UnexpectedEof => FileSizeMismatch,
                    _ => ReadFailed,
                })?;
                chunk.update(&*part);
                whole.update(&*part);
                remaining = remaining.checked_sub(len).ok_or(Overflow)?;
            }
            if <[u8; 32]>::from(chunk.finalize()) != record.sha256 {
                return Err(ChunkDigestMismatch);
            }
        }
        loop {
            match file.read(&mut [0]) {
                Ok(0) => break,
                Ok(_) => return Err(FileSizeMismatch),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(ReadFailed),
            }
        }
        if <[u8; 32]>::from(whole.finalize()) != self.transfer.file_sha256 {
            return Err(FileDigestMismatch);
        }
        Ok(self.totals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::*;

    fn transfer(file: &[u8]) -> Transfer {
        Transfer {
            scope: [7; 32],
            direction: Direction::Import,
            total_bytes: file.len() as u64,
            file_sha256: Sha256::digest(file).into(),
            max_expanded_bytes: MAX_VOLUME_BYTES,
            max_bad_items: 2,
            max_bad_bytes: 5,
        }
    }

    fn chunk(offset: u64, bytes: &[u8]) -> ChunkRecord {
        ChunkRecord {
            offset,
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
            expanded_bytes: bytes.len() as u64,
            bad_items: Box::default(),
        }
    }

    fn bad(ordinal: u64, expanded_bytes: u64) -> BadItem {
        BadItem {
            ordinal,
            expanded_bytes,
            reason: QuarantineReason::Corrupt,
        }
    }

    fn with_bad(mut record: ChunkRecord, items: &[BadItem]) -> ChunkRecord {
        record.bad_items = items.into();
        record
    }

    #[test]
    fn both_directions_resume_replay_and_reuse_without_skipping_bytes() -> Result<(), LedgerError> {
        for direction in [Direction::Import, Direction::Export] {
            let file = b"abcabc!";
            let spec = Transfer {
                direction,
                ..transfer(file)
            };
            let first = with_bad(chunk(0, b"abc"), &[bad(1, 3)]);
            let mut ledger = PstChunkLedger::new(spec)?;
            assert_eq!(ledger.commit(first.clone(), b"abc")?, Appended);
            assert_eq!(ledger.complete(&file[..]), Err(Incomplete));
            let checkpoint = ledger.checkpoint();
            let mut resumed =
                PstChunkLedger::resume(spec, ledger.records().iter().cloned(), checkpoint)?;
            assert_eq!(resumed.next_offset(), 3);
            assert_eq!(resumed.commit(first.clone(), b"abc")?, Replay);
            assert_eq!(resumed.checkpoint(), checkpoint);
            let second = with_bad(chunk(3, b"abc"), &[bad(2, 2)]);
            assert_eq!(
                resumed.commit(second, b"abc")?,
                DuplicateContent { first_offset: 0 }
            );
            assert_eq!(resumed.commit(chunk(6, b"!"), b"!")?, Appended);
            let done = resumed.checkpoint();
            assert_eq!(resumed.commit(first, b"abc")?, Replay);
            assert_eq!(resumed.checkpoint(), done);
            assert_eq!(
                resumed.complete(&file[..])?,
                CompletionReceipt {
                    direction,
                    bytes: 7,
                    expanded_bytes: 7,
                    chunks: 3,
                    duplicate_chunks: 1,
                    quarantined_items: 2,
                    quarantined_bytes: 5,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_ranges_and_conflicts_never_advance() -> Result<(), LedgerError> {
        let mut ledger = PstChunkLedger::new(transfer(b"abcd"))?;
        let first = chunk(0, b"abc");
        ledger.commit(first.clone(), b"abc")?;
        let checkpoint = ledger.checkpoint();
        for (record, bytes, error) in [
            (chunk(4, b"x"), &b"x"[..], OffsetMismatch),
            (chunk(u64::MAX, b"x"), b"x", OffsetMismatch),
            (chunk(2, b"cd"), b"cd", OffsetMismatch),
            (chunk(3, b"de"), b"de", InvalidChunkSize),
            (chunk(3, b""), b"", InvalidChunkSize),
            (chunk(3, b"d"), b"dd", InvalidChunkSize),
            (chunk(3, b"d"), b"e", ChunkDigestMismatch),
            (first.clone(), b"abd", ChunkDigestMismatch),
            (chunk(0, b"abd"), b"abd", ConflictingReplay),
            (chunk(0, b"ab"), b"ab", ConflictingReplay),
            (
                ChunkRecord {
                    expanded_bytes: 4,
                    ..first.clone()
                },
                b"abc",
                ConflictingReplay,
            ),
            (
                with_bad(first.clone(), &[bad(1, 1)]),
                b"abc",
                ConflictingReplay,
            ),
        ] {
            assert_eq!(ledger.commit(record, bytes), Err(error));
            assert_eq!(ledger.checkpoint(), checkpoint);
            assert_eq!(ledger.next_offset(), 3);
        }
        assert_eq!(ledger.commit(chunk(3, b"d"), b"d")?, Appended);
        ledger.complete(&b"abcd"[..])?;
        Ok(())
    }

    #[test]
    fn checkpoint_binds_history_policy_and_volume() -> Result<(), LedgerError> {
        let spec = transfer(b"abcd");
        let mut ledger = PstChunkLedger::new(spec)?;
        let first = with_bad(chunk(0, b"abc"), &[bad(1, 1)]);
        ledger.commit(first.clone(), b"abc")?;
        let checkpoint = ledger.checkpoint();
        for changed in [
            Transfer {
                direction: Direction::Export,
                ..spec
            },
            Transfer {
                scope: [8; 32],
                ..spec
            },
            Transfer {
                total_bytes: 5,
                ..spec
            },
            Transfer {
                file_sha256: [1; 32],
                ..spec
            },
            Transfer {
                max_expanded_bytes: 20,
                ..spec
            },
            Transfer {
                max_bad_items: 1,
                ..spec
            },
            Transfer {
                max_bad_bytes: 4,
                ..spec
            },
        ] {
            assert!(matches!(
                PstChunkLedger::resume(changed, [first.clone()], checkpoint),
                Err(CheckpointMismatch)
            ));
        }
        let mut changed = first.clone();
        changed.bad_items[0].reason = QuarantineReason::Unsupported;
        for record in [
            changed,
            ChunkRecord {
                sha256: [0; 32],
                ..first.clone()
            },
            ChunkRecord {
                expanded_bytes: 5,
                ..first.clone()
            },
            with_bad(first.clone(), &[bad(2, 1)]),
            with_bad(first.clone(), &[bad(1, 2)]),
        ] {
            assert!(matches!(
                PstChunkLedger::resume(spec, [record], checkpoint),
                Err(CheckpointMismatch)
            ));
        }
        assert!(matches!(
            PstChunkLedger::resume(spec, [first.clone(), first.clone()], checkpoint),
            Err(OffsetMismatch)
        ));
        ledger.commit(chunk(3, b"d"), b"d")?;
        assert!(matches!(
            PstChunkLedger::resume(spec, [first], ledger.checkpoint()),
            Err(CheckpointMismatch)
        ));
        Ok(())
    }

    #[test]
    fn quarantine_is_atomic_and_both_budgets_survive_resume() -> Result<(), LedgerError> {
        let spec = transfer(b"abcdef");
        let mut ledger = PstChunkLedger::new(spec)?;
        let first = with_bad(chunk(0, b"abc"), &[bad(4, 3)]);
        ledger.commit(first.clone(), b"abc")?;
        let checkpoint = ledger.checkpoint();
        let mut resumed = PstChunkLedger::resume(spec, [first], checkpoint)?;
        for (items, error) in [
            (vec![bad(5, 1), bad(6, 1)], QuarantineLimit),
            (vec![bad(5, 3)], QuarantineLimit),
            (vec![bad(4, 1)], InvalidBadItem),
            (vec![bad(5, 0)], InvalidBadItem),
            (vec![bad(5, u64::MAX)], InvalidBadItem),
        ] {
            assert_eq!(
                resumed.commit(with_bad(chunk(3, b"def"), &items), b"def"),
                Err(error)
            );
            assert_eq!(resumed.checkpoint(), checkpoint);
        }
        resumed.commit(with_bad(chunk(3, b"def"), &[bad(5, 2)]), b"def")?;
        let receipt = resumed.complete(&b"abcdef"[..])?;
        assert_eq!(
            (receipt.quarantined_items, receipt.quarantined_bytes),
            (2, 5)
        );
        let mut strict = PstChunkLedger::new(Transfer {
            max_bad_items: 0,
            max_bad_bytes: 0,
            ..spec
        })?;
        assert_eq!(
            strict.commit(with_bad(chunk(0, b"abc"), &[bad(1, 1)]), b"abc"),
            Err(QuarantineLimit)
        );
        assert_eq!(strict.next_offset(), 0);
        Ok(())
    }

    #[test]
    fn bounds_encoded_expanded_and_cumulative_sizes() -> Result<(), LedgerError> {
        let spec = transfer(b"ab");
        for invalid in [
            Transfer {
                total_bytes: 0,
                ..spec
            },
            Transfer {
                total_bytes: MAX_VOLUME_BYTES + 1,
                ..spec
            },
            Transfer {
                max_expanded_bytes: u64::MAX,
                ..spec
            },
            Transfer {
                max_bad_items: MAX_BAD_ITEMS + 1,
                ..spec
            },
            Transfer {
                max_bad_bytes: u64::MAX,
                ..spec
            },
            Transfer {
                scope: [0; 32],
                ..spec
            },
        ] {
            assert!(matches!(PstChunkLedger::new(invalid), Err(InvalidTransfer)));
        }
        let large = PstChunkLedger::new(Transfer {
            total_bytes: MAX_VOLUME_BYTES,
            ..spec
        })?;
        assert_eq!(large.expansion_limit(MAX_CHUNK_BYTES)?, MAX_CHUNK_BYTES);
        for bytes in [0, MAX_CHUNK_BYTES + 1, u64::MAX] {
            assert_eq!(large.expansion_limit(bytes), Err(InvalidChunkSize));
        }
        let mut ledger = PstChunkLedger::new(Transfer {
            max_expanded_bytes: 101,
            ..spec
        })?;
        assert_eq!(ledger.expansion_limit(1)?, 100);
        for expanded_bytes in [0, 101, u64::MAX] {
            assert_eq!(
                ledger.commit(
                    ChunkRecord {
                        expanded_bytes,
                        ..chunk(0, b"a")
                    },
                    b"a"
                ),
                Err(ExpansionLimit)
            );
        }
        ledger.commit(
            ChunkRecord {
                expanded_bytes: 100,
                ..chunk(0, b"a")
            },
            b"a",
        )?;
        assert_eq!(ledger.expansion_limit(1)?, 1);
        assert_eq!(ledger.expansion_limit(2), Err(InvalidChunkSize));
        assert_eq!(
            ledger.commit(
                ChunkRecord {
                    expanded_bytes: 2,
                    ..chunk(1, b"b")
                },
                b"b"
            ),
            Err(ExpansionLimit)
        );
        assert_eq!(
            ledger.commit(
                ChunkRecord {
                    expanded_bytes: u64::MAX,
                    ..chunk(1, b"b")
                },
                b"b"
            ),
            Err(Overflow)
        );
        assert_eq!(ledger.next_offset(), 1);
        ledger.commit(chunk(1, b"b"), b"b")?;
        assert_eq!(ledger.complete(&b"ab"[..])?.expanded_bytes, 101);
        Ok(())
    }

    #[test]
    fn tiny_chunks_cannot_grow_history_past_the_cap() -> Result<(), LedgerError> {
        let mut ledger = PstChunkLedger::new(Transfer {
            total_bytes: MAX_VOLUME_BYTES,
            ..transfer(b"x")
        })?;
        let first = chunk(0, b"x");
        for offset in 0..MAX_CHUNKS {
            ledger.commit(
                ChunkRecord {
                    offset: offset as u64,
                    ..first.clone()
                },
                b"x",
            )?;
        }
        let full = ledger.checkpoint();
        assert_eq!(ledger.expansion_limit(1), Err(Capacity));
        assert_eq!(
            ledger.commit(chunk(MAX_CHUNKS as u64, b"x"), b"x"),
            Err(Capacity)
        );
        assert_eq!(ledger.commit(first, b"x")?, Replay);
        assert_eq!(ledger.checkpoint(), full);
        Ok(())
    }

    #[test]
    fn interrupted_eof_probe_still_checks_for_trailing_bytes() -> Result<(), LedgerError> {
        struct InterruptOnce(bool);
        impl Read for InterruptOnce {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.0) {
                    return Err(ErrorKind::Interrupted.into());
                }
                Ok(0)
            }
        }
        let file = b"abc".as_slice();
        let mut ledger = PstChunkLedger::new(transfer(file))?;
        ledger.commit(chunk(0, file), file)?;
        assert_eq!(ledger.complete(file.chain(InterruptOnce(true)))?.bytes, 3);
        let extra = file.chain(InterruptOnce(true)).chain(b"x".as_slice());
        assert_eq!(ledger.complete(extra), Err(FileSizeMismatch));
        Ok(())
    }

    #[test]
    fn completion_checks_staged_ranges_whole_file_and_eof() -> Result<(), LedgerError> {
        struct FailedRead;
        impl Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("private detail"))
            }
        }
        let file = vec![42; 32 * 1024 + 1];
        let mut ledger = PstChunkLedger::new(transfer(&file))?;
        ledger.commit(chunk(0, &file), &file)?;
        assert_eq!(ledger.complete(FailedRead), Err(ReadFailed));
        assert_eq!(
            ledger.complete(file.as_slice().chain(FailedRead)),
            Err(ReadFailed)
        );
        assert_eq!(ledger.complete(&file[1..]), Err(FileSizeMismatch));
        assert_eq!(
            ledger.complete(file.as_slice().chain(&b"x"[..])),
            Err(FileSizeMismatch)
        );
        let mut damaged = file.clone();
        damaged[16384] = 0;
        assert_eq!(ledger.complete(&damaged[..]), Err(ChunkDigestMismatch));
        assert_eq!(ledger.complete(&file[..])?.bytes, 32769);
        let mut wrong = PstChunkLedger::new(transfer(b"xyz"))?;
        wrong.commit(chunk(0, b"abc"), b"abc")?;
        assert_eq!(wrong.complete(&b"abc"[..]), Err(FileDigestMismatch));
        Ok(())
    }

    #[test]
    fn receipt_exposes_only_direction_and_counts() -> Result<(), LedgerError> {
        let bytes = b"private";
        let mut ledger = PstChunkLedger::new(transfer(bytes))?;
        ledger.commit(with_bad(chunk(0, bytes), &[bad(987654, 2)]), bytes)?;
        let receipt = ledger.complete(&bytes[..])?;
        assert_eq!(
            format!("{receipt:?}"),
            concat!(
                "CompletionReceipt { direction: Import, bytes: 7, expanded_bytes: 7, ",
                "chunks: 1, duplicate_chunks: 0, quarantined_items: 1, quarantined_bytes: 2 }"
            )
        );
        Ok(())
    }
}
