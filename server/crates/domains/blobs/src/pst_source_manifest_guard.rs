//! EX13-21 (#1569) integrity and accounting for a V029 PST import.
//! Supply server-resolved bindings independently of the archive. Pass a fresh
//! live binding on every call, or None for revocation, denial or uncertainty.
//! The caller serializes writers and rechecks authority and head at commit.

use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use sha2::{Digest as _, Sha256};

const MAX_ITEMS: usize = 100_000;

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: MailboxId,
    pub owner_id: ActorId,
    pub batch_id: [u8; 16],
    pub grant_generation: Generation,
}

impl Binding {
    fn authorize(self, live: Option<Self>) -> Result<(), Error> {
        if self.tenant_id <= 0
            || self.company_id <= 0
            || self.batch_id == [0; 16]
            || self.grant_generation.0 == 0
            || live != Some(self)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

/// Original job pin and latest committed ordinal, independent of the decoder.
#[derive(Clone, Copy)]
pub struct Head {
    pub binding: Binding,
    pub manifest_sha256: Digest,
    pub bad_item_limit: usize,
    pub checkpoint: usize,
}

/// Fresh decoder inventory. Include every record, even repeated or malformed ones.
#[derive(Clone, Copy)]
pub struct Manifest<'a> {
    pub binding: Binding,
    pub source_sha256: Digest,
    pub item_sha256: &'a [Digest],
}

impl Manifest<'_> {
    /// V029 hashes fixed-width binary digests in one-based ordinal order.
    pub fn sha256(&self) -> Result<Digest, Error> {
        if !(1..=MAX_ITEMS).contains(&self.item_sha256.len())
            || self.source_sha256.0 == [0; 32]
            || self.item_sha256.contains(&Digest([0; 32]))
        {
            return Err(Error::InvalidManifest);
        }
        let mut hash = Sha256::new();
        hash.update(self.source_sha256.0);
        for item in self.item_sha256 {
            hash.update(item.0);
        }
        Ok(Digest(hash.finalize().into()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Corruption {
    DigestMismatch,
    InvalidItem,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Outcome {
    Imported(MessageId),
    Quarantined(Corruption),
}

/// Trusted committed row. Only the reducer can attest to a parse failure.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Receipt {
    pub binding: Binding,
    pub ordinal: usize,
    pub actual_sha256: Digest,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Next(usize),
    Complete,
    BadItemLimitExceeded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub checkpoint: usize,
    pub imported: usize,
    pub quarantined: usize,
    pub pending: usize,
    pub status: Status,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    InvalidManifest,
    SourceMismatch,
    InvalidCheckpoint,
    InvalidReceipt,
    ConflictingReplay,
    BadItemLimitExceeded,
}

pub struct Import<'a> {
    manifest: Manifest<'a>,
    bad_item_limit: usize,
    committed: Vec<Receipt>,
    quarantined: usize,
}

impl<'a> Import<'a> {
    /// Stream the entire immutable archive from byte zero. Start with checkpoint
    /// zero and no receipts, or restore the complete ordered committed prefix.
    pub fn resume<'b>(
        head: Head,
        live: Option<Binding>,
        manifest: Manifest<'a>,
        archive: impl IntoIterator<Item = &'b [u8]>,
        receipts: &[Receipt],
    ) -> Result<Self, Error> {
        head.binding.authorize(live)?;
        if manifest.binding != head.binding {
            return Err(Error::Denied);
        }
        if receipts.len() != head.checkpoint || head.checkpoint > MAX_ITEMS {
            return Err(Error::InvalidCheckpoint);
        }
        if receipts.iter().any(|row| row.binding != head.binding) {
            return Err(Error::Denied);
        }
        if manifest.sha256()? != head.manifest_sha256 {
            return Err(Error::SourceMismatch);
        }
        if head.checkpoint > manifest.item_sha256.len() {
            return Err(Error::InvalidCheckpoint);
        }
        let mut hash = Sha256::new();
        let mut nonempty = false;
        for chunk in archive {
            nonempty |= !chunk.is_empty();
            hash.update(chunk);
        }
        if !nonempty || Digest(hash.finalize().into()) != manifest.source_sha256 {
            return Err(Error::SourceMismatch);
        }
        let mut import = Self {
            manifest,
            bad_item_limit: head.bad_item_limit,
            committed: Vec::with_capacity(head.checkpoint),
            quarantined: 0,
        };
        for &receipt in receipts {
            import.append(receipt)?;
        }
        Ok(import)
    }

    /// Account for one confirmed commit against the exact bytes submitted.
    /// On rollback or uncertain commit, reload the durable prefix instead.
    pub fn record(
        &mut self,
        live: Option<Binding>,
        receipt: Receipt,
        item: &[u8],
    ) -> Result<Progress, Error> {
        self.manifest.binding.authorize(live)?;
        if receipt.binding != self.manifest.binding {
            return Err(Error::Denied);
        }
        if digest(item) != receipt.actual_sha256 {
            return Err(Error::InvalidReceipt);
        }
        if let Some(previous) = receipt
            .ordinal
            .checked_sub(1)
            .and_then(|i| self.committed.get(i))
        {
            if *previous != receipt {
                return Err(Error::ConflictingReplay);
            }
        } else {
            self.append(receipt)?;
        }
        self.progress(live)
    }

    fn append(&mut self, receipt: Receipt) -> Result<(), Error> {
        if self.quarantined > self.bad_item_limit {
            return Err(Error::BadItemLimitExceeded);
        }
        let index = self.committed.len();
        let expected = self
            .manifest
            .item_sha256
            .get(index)
            .ok_or(Error::InvalidCheckpoint)?;
        if receipt.ordinal != index + 1 {
            return Err(Error::InvalidCheckpoint);
        }
        let reported_mismatch = receipt.outcome == Outcome::Quarantined(Corruption::DigestMismatch);
        let measured_mismatch = receipt.actual_sha256 != *expected;
        if receipt.actual_sha256.0 == [0; 32] || reported_mismatch != measured_mismatch {
            return Err(Error::InvalidReceipt);
        }
        if matches!(receipt.outcome, Outcome::Quarantined(_)) {
            self.quarantined += 1;
        }
        self.committed.push(receipt);
        Ok(())
    }

    pub fn progress(&self, live: Option<Binding>) -> Result<Progress, Error> {
        self.manifest.binding.authorize(live)?;
        // Only append advances these counters, bounded by the validated inventory.
        let checkpoint = self.committed.len();
        let pending = self.manifest.item_sha256.len() - checkpoint;
        let status = if self.quarantined > self.bad_item_limit {
            Status::BadItemLimitExceeded
        } else if pending == 0 {
            Status::Complete
        } else {
            Status::Next(checkpoint + 1)
        };
        Ok(Progress {
            checkpoint,
            imported: checkpoint - self.quarantined,
            quarantined: self.quarantined,
            pending,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCHIVE: &[u8] = b"source";
    const INVALID: Outcome = Outcome::Quarantined(Corruption::InvalidItem);
    const MISMATCH: Outcome = Outcome::Quarantined(Corruption::DigestMismatch);

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            company_id: 2,
            mailbox_id: MailboxId::new(3).unwrap(),
            owner_id: ActorId::new(4).unwrap(),
            batch_id: [5; 16],
            grant_generation: Generation(6),
        }
    }

    fn fixture(items: &[Digest]) -> (Head, Manifest<'_>) {
        let manifest = Manifest {
            binding: binding(),
            source_sha256: digest(ARCHIVE),
            item_sha256: items,
        };
        let head = Head {
            binding: binding(),
            manifest_sha256: manifest.sha256().unwrap(),
            bad_item_limit: 2,
            checkpoint: 0,
        };
        (head, manifest)
    }

    fn imported(id: i64) -> Outcome {
        Outcome::Imported(MessageId::new(id).unwrap())
    }

    fn receipt(ordinal: usize, item: &[u8], outcome: Outcome) -> Receipt {
        Receipt {
            binding: binding(),
            ordinal,
            actual_sha256: digest(item),
            outcome,
        }
    }

    fn restore<'a>(
        head: Head,
        manifest: Manifest<'a>,
        rows: &[Receipt],
    ) -> Result<Import<'a>, Error> {
        Import::resume(head, Some(binding()), manifest, [ARCHIVE], rows)
    }

    #[test]
    fn v029_binary_digest_preserves_order_and_repetitions() {
        let items = [digest(b"first"), digest(b"broken"), digest(b"first")];
        let (head, manifest) = fixture(&items);
        let expected =
            Digest::from_hex("099f564899d55ab10f5543edb0e608b6c959efab848fb95da7c9aa6346525776")
                .unwrap();
        assert_eq!(manifest.sha256(), Ok(expected));
        let reordered = [items[1], items[0], items[2]];
        for item_sha256 in [&reordered[..], &items[..2]] {
            let changed = Manifest {
                item_sha256,
                ..manifest
            };
            assert_eq!(
                restore(head, changed, &[]).err(),
                Some(Error::SourceMismatch)
            );
        }
        let changed = Manifest {
            source_sha256: digest(b"other"),
            ..manifest
        };
        assert_eq!(
            Import::resume(head, Some(binding()), changed, [b"other".as_slice()], &[]).err(),
            Some(Error::SourceMismatch)
        );
    }

    #[test]
    fn rejects_empty_overlong_and_unmeasured_inventories() {
        let mut items = vec![digest(b"record"); MAX_ITEMS];
        let (head, manifest) = fixture(&items);
        assert!(restore(head, manifest, &[]).is_ok());
        let missing = Manifest {
            source_sha256: Digest([0; 32]),
            ..manifest
        };
        assert_eq!(missing.sha256(), Err(Error::InvalidManifest));
        items.push(digest(b"extra"));
        for item_sha256 in [&[][..], &items[..], &[Digest([0; 32])][..]] {
            let invalid = Manifest {
                binding: binding(),
                source_sha256: digest(ARCHIVE),
                item_sha256,
            };
            assert_eq!(invalid.sha256(), Err(Error::InvalidManifest));
        }
    }

    #[test]
    fn verifies_whole_archive_independently_of_chunk_boundaries() {
        let items = [digest(b"a")];
        let (mut head, mut manifest) = fixture(&items);
        let live = Some(binding());
        let chunks = [&ARCHIVE[..2], &[][..], &ARCHIVE[2..]];
        assert!(Import::resume(head, live, manifest, chunks, &[]).is_ok());
        for bytes in [b"sourc".as_slice(), b"sourCe", b"source+"] {
            assert_eq!(
                Import::resume(head, live, manifest, [bytes], &[]).err(),
                Some(Error::SourceMismatch)
            );
        }
        manifest.source_sha256 = digest(b"");
        head.manifest_sha256 = manifest.sha256().unwrap();
        assert_eq!(
            Import::resume(head, live, manifest, [b"".as_slice()], &[]).err(),
            Some(Error::SourceMismatch)
        );
    }

    #[test]
    fn restarts_at_each_commit_and_reconciles_both_corruption_reasons() {
        let items = [
            digest(b"a"),
            digest(b"expected"),
            digest(b"bad"),
            digest(b"a"),
        ];
        let (mut head, manifest) = fixture(&items);
        let records = [
            receipt(1, b"a", imported(10)),
            receipt(2, b"changed", MISMATCH),
            receipt(3, b"bad", INVALID),
            receipt(4, b"a", imported(11)),
        ];
        let bytes: [&[u8]; 4] = [b"a", b"changed", b"bad", b"a"];
        let live = Some(binding());
        let mut import = restore(head, manifest, &[]).unwrap();
        for (index, &row) in records.iter().enumerate() {
            let before = import.progress(live).unwrap();
            assert_eq!(before.status, Status::Next(index + 1));
            assert_eq!(before.checkpoint, index);
            assert_eq!(
                before.imported + before.quarantined + before.pending,
                items.len()
            );
            let after = import.record(live, row, bytes[index]).unwrap();
            head.checkpoint = index + 1;
            import = restore(head, manifest, &records[..=index]).unwrap();
            assert_eq!(import.progress(live), Ok(after));
            assert_eq!(import.record(live, row, bytes[index]), Ok(after));
        }
        let complete = Progress {
            checkpoint: 4,
            imported: 2,
            quarantined: 2,
            pending: 0,
            status: Status::Complete,
        };
        assert_eq!(import.record(live, records[0], b"a"), Ok(complete));
        assert_eq!(
            import.record(live, receipt(5, b"a", imported(12)), b"a"),
            Err(Error::InvalidCheckpoint)
        );
        assert_eq!(import.progress(live), Ok(complete));
    }

    #[test]
    fn rejects_gaps_duplicates_truncation_and_out_of_range_ordinals() {
        let items = [digest(b"a"); 2];
        let (mut head, manifest) = fixture(&items);
        let first = receipt(1, b"a", imported(10));
        let mut import = restore(head, manifest, &[]).unwrap();
        let before = import.progress(Some(binding()));
        assert_eq!(import.record(None, first, b"a"), Err(Error::Denied));
        for ordinal in [0, 2, usize::MAX] {
            let row = Receipt { ordinal, ..first };
            assert_eq!(
                import.record(Some(binding()), row, b"a"),
                Err(Error::InvalidCheckpoint)
            );
        }
        assert_eq!(import.progress(Some(binding())), before);
        head.checkpoint = 2;
        for rows in [&[first][..], &[first, first][..]] {
            assert_eq!(
                restore(head, manifest, rows).err(),
                Some(Error::InvalidCheckpoint)
            );
        }
        head.checkpoint = 3;
        assert_eq!(
            restore(head, manifest, &[first; 3]).err(),
            Some(Error::InvalidCheckpoint)
        );
    }

    #[test]
    fn inconsistent_receipts_and_conflicting_replays_do_not_advance() {
        let items = [digest(b"a"), digest(b"b")];
        let (mut head, manifest) = fixture(&items);
        let live = Some(binding());
        let first = receipt(1, b"a", imported(10));
        let mut import = restore(head, manifest, &[]).unwrap();
        head.checkpoint = 1;
        for row in [
            receipt(1, b"a", MISMATCH),
            receipt(1, b"x", INVALID),
            receipt(1, b"x", imported(10)),
            Receipt {
                actual_sha256: Digest([0; 32]),
                outcome: MISMATCH,
                ..first
            },
        ] {
            assert_eq!(
                restore(head, manifest, &[row]).err(),
                Some(Error::InvalidReceipt)
            );
        }
        assert_eq!(import.record(live, first, b"x"), Err(Error::InvalidReceipt));
        assert_eq!(import.progress(live).unwrap().checkpoint, 0);
        let saved = import.record(live, first, b"a").unwrap();
        for (outcome, bytes) in [(imported(11), b"a"), (INVALID, b"a"), (MISMATCH, b"x")] {
            assert_eq!(
                import.record(live, receipt(1, bytes, outcome), bytes),
                Err(Error::ConflictingReplay)
            );
        }
        assert_eq!(import.progress(live), Ok(saved));
    }

    #[test]
    fn first_excess_is_counted_and_blocks_further_progress_across_restart() {
        let items = [digest(b"a"), digest(b"b")];
        let (mut head, manifest) = fixture(&items);
        head.bad_item_limit = 0;
        let live = Some(binding());
        let first = receipt(1, b"a", INVALID);
        let next = receipt(2, b"b", imported(10));
        let mut import = restore(head, manifest, &[]).unwrap();
        let blocked = import.record(live, first, b"a").unwrap();
        assert_eq!(blocked.status, Status::BadItemLimitExceeded);
        assert_eq!((blocked.quarantined, blocked.pending), (1, 1));
        head.checkpoint = 1;
        let mut resumed = restore(head, manifest, &[first]).unwrap();
        assert_eq!(resumed.record(live, first, b"a"), Ok(blocked));
        assert_eq!(
            resumed.record(live, next, b"b"),
            Err(Error::BadItemLimitExceeded)
        );
        assert_eq!(resumed.progress(live), Ok(blocked));
        head.checkpoint = 2;
        assert_eq!(
            restore(head, manifest, &[first, next]).err(),
            Some(Error::BadItemLimitExceeded)
        );
    }

    #[test]
    fn rechecks_every_binding_and_revocation_even_on_replay() {
        let items = [digest(b"a")];
        let (mut head, manifest) = fixture(&items);
        let first = receipt(1, b"a", imported(10));
        head.checkpoint = 1;
        let mut import = restore(head, manifest, &[first]).unwrap();
        let own = binding();
        let live = Some(own);
        let before = import.progress(live);
        assert_eq!(
            Import::resume(head, None, manifest, [ARCHIVE], &[first]).err(),
            Some(Error::Denied)
        );
        assert_eq!(import.progress(None), Err(Error::Denied));
        assert_eq!(import.record(None, first, b"a"), Err(Error::Denied));
        for other in [
            Binding {
                tenant_id: 9,
                ..own
            },
            Binding {
                company_id: 9,
                ..own
            },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..own
            },
            Binding {
                owner_id: ActorId::new(9).unwrap(),
                ..own
            },
            Binding {
                batch_id: [9; 16],
                ..own
            },
            Binding {
                grant_generation: Generation(7),
                ..own
            },
        ] {
            let source = Manifest {
                binding: other,
                ..manifest
            };
            let foreign = Receipt {
                binding: other,
                ..first
            };
            assert_eq!(restore(head, source, &[first]).err(), Some(Error::Denied));
            assert_eq!(
                restore(head, manifest, &[foreign]).err(),
                Some(Error::Denied)
            );
            assert_eq!(import.progress(Some(other)), Err(Error::Denied));
            assert_eq!(import.record(Some(other), first, b"a"), Err(Error::Denied));
            assert_eq!(import.record(live, foreign, b"x"), Err(Error::Denied));
        }
        assert_eq!(import.progress(live), before);
    }

    #[test]
    fn matching_invalid_bindings_never_authorize() {
        let items = [digest(b"a")];
        let (mut head, mut manifest) = fixture(&items);
        let own = binding();
        for invalid in [
            Binding {
                tenant_id: -1,
                ..own
            },
            Binding {
                company_id: 0,
                ..own
            },
            Binding {
                batch_id: [0; 16],
                ..own
            },
            Binding {
                grant_generation: Generation(0),
                ..own
            },
        ] {
            head.binding = invalid;
            manifest.binding = invalid;
            assert_eq!(
                Import::resume(head, Some(invalid), manifest, [ARCHIVE], &[]).err(),
                Some(Error::Denied)
            );
        }
    }
}
