//! Verify a PST source stream under a migration claim (#1569, #1564, #1528).
//! One run covers one immutable V029 inventory. The import reducer commits
//! individual receipts first. The fence tracks how far verification has caught
//! up, so a restart or a lost reply never requires another delivery.
//!
//! Supply trusted server observations under the mailbox lock. The fence store
//! must bind the run to the original job, recheck authority, lease and GC roots
//! at commit, and apply only staging effects. Production writes still go through
//! the mailbox fence. This module neither switches writers nor deletes blobs.
#![forbid(unsafe_code)]

use setjoin_blobs::pst_source_manifest_guard as pst;
use setjoin_contracts::ids::Digest;
use setjoin_workqueue::cutover_write_fence as fence;
use sha2::{Digest as _, Sha256};

// Match the admin import batch limits and V023 content chunking.
pub const MAX_BATCH_ITEMS: usize = 50;
pub const MAX_ITEM_BYTES: usize = 50 * 1024 * 1024;
const CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Fresh assignment for the run, independent of the claim and decoded data.
/// Withhold on revocation, missing owner reach or uncertain grant generation.
#[derive(Clone, Copy)]
pub struct Assignment {
    pub scope: fence::Scope,
    pub epoch: u64,
    pub binding: pst::Binding,
}

/// Complete protection and GC observations for one (binding, ordinal).
/// Resolve all applicable holds. An absent deadline means known absent WORM.
/// Supply the ordered, live chunk references, including repeated chunks.
#[derive(Clone, Copy)]
pub struct GcPins<'a> {
    pub delete_protected: bool,
    pub legal_hold: bool,
    pub worm_until_utc: Option<i64>,
    pub strong_reference: Option<Digest>,
    pub chunks: &'a [Digest],
}

/// One independently read version. Keep the receipt attached to its pins,
/// even when another ordinal has identical bytes. Missing or pending protection
/// evidence is represented by None, including for quarantined versions.
#[derive(Clone, Copy)]
pub struct Item<'a> {
    pub receipt: pst::Receipt,
    pub bytes: &'a [u8],
    pub pins: Option<GcPins<'a>>,
}

/// Load the protected head and entire committed receipt prefix independently
/// of the fresh decoder manifest. Only the claimed window needs item bytes.
#[derive(Clone, Copy)]
pub struct PstBatch<'a> {
    pub head: pst::Head,
    pub manifest: pst::Manifest<'a>,
    pub committed: &'a [pst::Receipt],
    pub items: &'a [Item<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    InvalidTime,
    InvalidBatch,
    InvalidItemSize,
    InvalidPins,
    Pst(pst::Error),
    Fence(fence::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Verified {
    /// Counts for the committed import, which may be ahead of verification.
    pub import: pst::Progress,
    pub verified_through: u64,
    /// Count versions independently, even when they share all their chunks.
    pub protected_versions: usize,
    pub outcome: fence::Outcome,
}

impl Item<'_> {
    // Called only after the receipt and its exact bytes have been verified.
    fn check_gc_pins(&self, now_utc: i64) -> Result<bool, Error> {
        let pins = self.pins.ok_or(Error::InvalidPins)?;
        if pins.worm_until_utc.is_some_and(|end| end <= 0) {
            return Err(Error::InvalidPins);
        }
        let protected = pins.delete_protected
            || pins.legal_hold
            || pins.worm_until_utc.is_some_and(|end| now_utc < end);
        if pins
            .strong_reference
            .map_or(protected, |digest| digest != self.receipt.actual_sha256)
        {
            return Err(Error::InvalidPins);
        }
        // An unprotected version may still have live references. Check any
        // supplied manifest without inferring permission to release it.
        if protected || !pins.chunks.is_empty() {
            let chunks = self.bytes.chunks(CHUNK_BYTES);
            if chunks.len() != pins.chunks.len()
                || chunks.zip(pins.chunks).any(|(bytes, &expected)| {
                    expected == Digest([0; 32]) || Digest(Sha256::digest(bytes).into()) != expected
                })
            {
                return Err(Error::InvalidPins);
            }
        }
        Ok(protected)
    }
}

/// Immutable source journal image for the fence store. Bind replay to the
/// exact receipt and job. Live protections can change and must be rechecked
/// even on replay, so they are deliberately outside this digest.
pub fn journal_entry(head: pst::Head, receipt: pst::Receipt) -> fence::Entry {
    let binding = receipt.binding;
    let sequence = receipt.ordinal as u64;
    let mut hash = Sha256::new();
    hash.update(b"setjoin.pst.receipt/v1\0");
    hash.update(binding.tenant_id.to_be_bytes());
    hash.update(binding.company_id.to_be_bytes());
    hash.update(binding.mailbox_id.get().to_be_bytes());
    hash.update(binding.owner_id.get().to_be_bytes());
    hash.update(binding.batch_id);
    hash.update(binding.grant_generation.0.to_be_bytes());
    hash.update(head.manifest_sha256.0);
    hash.update((head.bad_item_limit as u64).to_be_bytes());
    hash.update(sequence.to_be_bytes());
    hash.update(receipt.actual_sha256.0);
    match receipt.outcome {
        pst::Outcome::Imported(id) => {
            hash.update([1]);
            hash.update(id.get().to_be_bytes());
        }
        pst::Outcome::Quarantined(pst::Corruption::DigestMismatch) => hash.update([2]),
        pst::Outcome::Quarantined(pst::Corruption::InvalidItem) => hash.update([3]),
    }
    fence::Entry {
        sequence,
        sha256: hash.finalize().into(),
    }
}

/// Verify one already claimed source range, including a frozen final drain.
/// Stream the complete immutable archive from byte zero on every attempt.
/// Use trusted positive UTC Unix seconds. On ambiguous commit, reload and
/// retry the identical claim. Never advance on a partial claim or an import
/// that has exceeded its bad-item limit.
pub fn checkpoint_pst_batch<'a>(
    store: &mut impl fence::Store,
    live: Option<Assignment>,
    claim: fence::Claim,
    batch: PstBatch<'_>,
    archive: impl IntoIterator<Item = &'a [u8]>,
    now_utc: i64,
) -> Result<Verified, Error> {
    if now_utc <= 0 {
        return Err(Error::InvalidTime);
    }
    let live = live.ok_or(Error::Denied)?;
    let range = claim.batch;
    if live.scope != range.scope
        || live.scope.tenant_id != live.binding.tenant_id
        || live.scope.mailbox_id != live.binding.mailbox_id.get()
        || live.binding != batch.head.binding
        || range.side != fence::Side::Source
    {
        return Err(Error::Denied);
    }
    if !(1..=MAX_BATCH_ITEMS).contains(&batch.items.len())
        || range.through.checked_sub(range.after) != Some(batch.items.len() as u64)
        || range.through > batch.head.checkpoint as u64
    {
        return Err(Error::InvalidBatch);
    }
    let mut fence = fence::Fence::resume(store, live.scope).map_err(Error::Fence)?;
    if fence.version().epoch != live.epoch || matches!(fence.phase(), fence::Phase::Target { .. }) {
        return Err(Error::Fence(fence::Error::Fenced));
    }
    if fence.progress(fence::Side::Source).1 != batch.manifest.item_sha256.len() as u64 {
        return Err(Error::InvalidBatch);
    }

    let binding = Some(live.binding);
    let mut import = pst::Import::resume(
        batch.head,
        binding,
        batch.manifest,
        archive,
        batch.committed,
    )
    .map_err(Error::Pst)?;
    let progress = import.progress(binding).map_err(Error::Pst)?;
    if progress.status == pst::Status::BadItemLimitExceeded {
        return Err(Error::Pst(pst::Error::BadItemLimitExceeded));
    }
    let mut entries = Vec::with_capacity(batch.items.len());
    let mut protected_versions = 0;
    for (offset, item) in batch.items.iter().enumerate() {
        // The checked range above bounds this sum by the committed checkpoint.
        if item.receipt.ordinal as u64 != range.after + offset as u64 + 1 {
            return Err(Error::InvalidBatch);
        }
        if !(1..=MAX_ITEM_BYTES).contains(&item.bytes.len()) {
            return Err(Error::InvalidItemSize);
        }
        import
            .record(binding, item.receipt, item.bytes)
            .map_err(Error::Pst)?;
        if item.check_gc_pins(now_utc)? {
            protected_versions += 1;
        }
        entries.push(journal_entry(batch.head, item.receipt));
    }
    let outcome = fence
        .checkpoint(store, claim, &entries, now_utc)
        .map_err(Error::Fence)?;
    Ok(Verified {
        import: progress,
        verified_through: range.through,
        protected_versions,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fence::{Effect, Fence, Side, Store, Version};
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId};

    const NOW: i64 = 1_800_000_000;
    const ARCHIVE: &[u8] = b"archive";
    const CLEAR: GcPins<'static> = GcPins {
        delete_protected: false,
        legal_hold: false,
        worm_until_utc: None,
        strong_reference: None,
        chunks: &[],
    };

    fn digest(bytes: &[u8]) -> Digest {
        Digest(Sha256::digest(bytes).into())
    }

    #[derive(Default)]
    struct Journal {
        row: Option<(Version, Vec<u8>)>,
        applied: Vec<fence::Entry>,
        lose_reply: bool,
    }

    impl Store for Journal {
        fn load(&mut self, _: fence::Scope) -> Result<(Version, Vec<u8>), fence::Error> {
            self.row.clone().ok_or(fence::Error::Storage)
        }

        fn commit(
            &mut self,
            expected: Option<Version>,
            next: Version,
            bytes: &[u8],
            effect: Effect<'_>,
        ) -> Result<(), fence::Error> {
            if self.row.as_ref().map(|r| r.0) != expected {
                return Err(fence::Error::Conflict);
            }
            if let Effect::Apply(batch, entries) = effect {
                assert_eq!(batch.side, Side::Source);
                self.applied.extend_from_slice(entries);
            }
            self.row = Some((next, bytes.to_vec()));
            if std::mem::take(&mut self.lose_reply) {
                return Err(fence::Error::Storage);
            }
            Ok(())
        }
    }

    #[derive(Clone)]
    struct Fixture {
        live: Assignment,
        claim: fence::Claim,
        head: pst::Head,
        digests: [Digest; 2],
        committed: [pst::Receipt; 2],
        items: [Item<'static>; 2],
    }

    fn fixture(batch_size: u32) -> (Journal, Fixture) {
        let scope = fence::Scope {
            tenant_id: 1,
            mailbox_id: 2,
            run_id: 3,
            holder_id: 4,
        };
        let binding = pst::Binding {
            tenant_id: scope.tenant_id,
            company_id: 5,
            mailbox_id: MailboxId::new(scope.mailbox_id).unwrap(),
            owner_id: ActorId::new(6).unwrap(),
            batch_id: [7; 16],
            grant_generation: Generation(8),
        };
        let live = Assignment {
            scope,
            epoch: 9,
            binding,
        };
        let mut db = Journal::default();
        let policy = fence::Policy {
            batch_size,
            lease_secs: 10,
            retry_secs: 3,
            delta_delay_secs: 1,
        };
        let mut f = Fence::start(&mut db, scope, live.epoch, 2, policy, NOW).unwrap();
        let claim = f.claim(&mut db, NOW).unwrap();
        let payloads: [&[u8]; 2] = [b"first", b"second"];
        let digests = payloads.map(digest);
        let manifest = pst::Manifest {
            binding,
            source_sha256: digest(ARCHIVE),
            item_sha256: &digests,
        };
        let head = pst::Head {
            binding,
            manifest_sha256: manifest.sha256().unwrap(),
            bad_item_limit: 0,
            checkpoint: 2,
        };
        let items = [0, 1].map(|i| Item {
            receipt: pst::Receipt {
                binding,
                ordinal: i + 1,
                actual_sha256: digests[i],
                outcome: pst::Outcome::Imported(MessageId::new(10 + i as i64).unwrap()),
            },
            bytes: payloads[i],
            pins: Some(CLEAR),
        });
        let committed = items.map(|item| item.receipt);
        (
            db,
            Fixture {
                live,
                claim,
                head,
                digests,
                committed,
                items,
            },
        )
    }

    impl Fixture {
        fn batch(&self) -> PstBatch<'_> {
            PstBatch {
                head: self.head,
                manifest: pst::Manifest {
                    binding: self.live.binding,
                    source_sha256: digest(ARCHIVE),
                    item_sha256: &self.digests,
                },
                committed: &self.committed[..self.head.checkpoint],
                items: &self.items
                    [self.claim.batch.after as usize..self.claim.batch.through as usize],
            }
        }

        fn run(&self, db: &mut Journal, now: i64) -> Result<Verified, Error> {
            checkpoint_pst_batch(
                db,
                Some(self.live),
                self.claim,
                self.batch(),
                [ARCHIVE],
                now,
            )
        }

        fn run_items(&self, db: &mut Journal, items: &[Item<'_>]) -> Result<Verified, Error> {
            checkpoint_pst_batch(
                db,
                Some(self.live),
                self.claim,
                PstBatch {
                    items,
                    ..self.batch()
                },
                [ARCHIVE],
                NOW,
            )
        }
    }

    #[test]
    fn lost_reply_replays_once_and_restarts_at_the_next_ordinal() {
        let (mut db, mut job) = fixture(1);
        job.head.checkpoint = 1;
        db.lose_reply = true;
        assert_eq!(
            job.run(&mut db, NOW),
            Err(Error::Fence(fence::Error::Storage))
        );
        let replay = job.run(&mut db, NOW + 1).unwrap();
        assert_eq!(replay.outcome, fence::Outcome::AlreadyCommitted);
        assert_eq!(replay.import.status, pst::Status::Next(2));
        assert_eq!(replay.verified_through, 1);
        assert_eq!(db.applied, [journal_entry(job.head, job.committed[0])]);

        let mut f = Fence::resume(&mut db, job.live.scope).unwrap();
        job.claim = f.claim(&mut db, NOW + 2).unwrap();
        assert_eq!(job.run(&mut db, NOW + 2), Err(Error::InvalidBatch));
        job.head.checkpoint = 2;
        let done = job.run(&mut db, NOW + 2).unwrap();
        assert_eq!(done.outcome, fence::Outcome::Advanced);
        assert_eq!(done.verified_through, 2);
        assert_eq!(done.import.status, pst::Status::Complete);
        assert_eq!(
            db.applied,
            job.committed.map(|r| journal_entry(job.head, r))
        );
    }

    #[test]
    fn replay_rechecks_live_pins_and_detects_changed_delivery_identity() {
        let (mut db, mut job) = fixture(2);
        let verified = job.run(&mut db, NOW).unwrap();
        assert_eq!(verified.protected_versions, 0);
        job.items[1].pins = None;
        assert_eq!(job.run(&mut db, NOW), Err(Error::InvalidPins));
        job.items[1].pins = Some(CLEAR);
        job.committed[1].outcome = pst::Outcome::Imported(MessageId::new(12).unwrap());
        assert_eq!(
            job.run(&mut db, NOW),
            Err(Error::Pst(pst::Error::ConflictingReplay))
        );
        job.items[1].receipt = job.committed[1];
        assert_eq!(
            job.run(&mut db, NOW),
            Err(Error::Fence(fence::Error::ReplayMismatch))
        );
        assert_eq!(db.applied.len(), 2);
    }

    #[test]
    fn missing_or_cross_scope_authority_never_advances() {
        let (mut db, job) = fixture(2);
        let before = db.row.clone();
        for field in 0..7 {
            let mut live = job.live;
            match field {
                0 => live.scope.run_id += 1,
                1 => live.scope.holder_id += 1,
                2 => live.binding.tenant_id += 1,
                3 => live.binding.company_id += 1,
                4 => live.binding.mailbox_id = MailboxId::new(20).unwrap(),
                5 => live.binding.batch_id = [8; 16],
                _ => live.binding.grant_generation.0 += 1,
            }
            assert_eq!(
                checkpoint_pst_batch(&mut db, Some(live), job.claim, job.batch(), [ARCHIVE], NOW),
                Err(Error::Denied)
            );
        }
        assert_eq!(
            checkpoint_pst_batch(&mut db, None, job.claim, job.batch(), [ARCHIVE], NOW),
            Err(Error::Denied)
        );
        assert_eq!(db.row, before);
    }

    #[test]
    fn archive_prefix_and_window_are_all_required_before_checkpoint() {
        let (mut db, job) = fixture(2);
        let before = db.row.clone();
        let mut run = |batch, archive| {
            checkpoint_pst_batch(&mut db, Some(job.live), job.claim, batch, [archive], NOW)
        };
        assert_eq!(
            run(job.batch(), b"changed".as_slice()),
            Err(Error::Pst(pst::Error::SourceMismatch))
        );
        let mut batch = job.batch();
        batch.committed = &job.committed[..1];
        assert_eq!(
            run(batch, ARCHIVE),
            Err(Error::Pst(pst::Error::InvalidCheckpoint))
        );
        let mut batch = job.batch();
        batch.head.manifest_sha256 = Digest([0; 32]);
        assert_eq!(
            run(batch, ARCHIVE),
            Err(Error::Pst(pst::Error::SourceMismatch))
        );
        let oversized = [job.items[0]; MAX_BATCH_ITEMS + 1];
        for items in [&job.items[..0], &job.items[..1], &oversized[..]] {
            assert_eq!(job.run_items(&mut db, items), Err(Error::InvalidBatch));
        }
        assert_eq!(db.row, before);
    }

    #[test]
    fn rejecting_a_late_item_leaves_the_whole_claim_retryable() {
        let (mut db, job) = fixture(2);
        let before = db.row.clone();
        let mut bad = job.clone();
        bad.items.swap(0, 1);
        assert_eq!(bad.run(&mut db, NOW), Err(Error::InvalidBatch));
        bad = job.clone();
        bad.items[1].bytes = b"";
        assert_eq!(bad.run(&mut db, NOW), Err(Error::InvalidItemSize));
        bad.items[1].bytes = b"wrong";
        assert_eq!(
            bad.run(&mut db, NOW),
            Err(Error::Pst(pst::Error::InvalidReceipt))
        );
        assert_eq!(db.row, before);
        assert!(db.applied.is_empty());
        let result = checkpoint_pst_batch(
            &mut db,
            Some(job.live),
            job.claim,
            job.batch(),
            ARCHIVE.chunks(2),
            NOW,
        )
        .unwrap();
        assert_eq!(result.import.imported, 2);
    }

    #[test]
    fn first_excess_quarantine_stays_blocked_after_restart() {
        let (mut db, mut job) = fixture(2);
        job.committed[1].outcome = pst::Outcome::Quarantined(pst::Corruption::InvalidItem);
        job.items[1].receipt = job.committed[1];
        for now in [NOW, NOW + 1] {
            assert_eq!(
                job.run(&mut db, now),
                Err(Error::Pst(pst::Error::BadItemLimitExceeded))
            );
        }
        assert!(db.applied.is_empty());

        let (mut db, mut allowed) = fixture(2);
        allowed.head.bad_item_limit = 1;
        allowed.items[1].bytes = b"damaged";
        allowed.committed[1].actual_sha256 = digest(b"damaged");
        allowed.committed[1].outcome = pst::Outcome::Quarantined(pst::Corruption::DigestMismatch);
        allowed.items[1].receipt = allowed.committed[1];
        let result = allowed.run(&mut db, NOW).unwrap();
        assert_eq!(
            (
                result.import.imported,
                result.import.quarantined,
                result.import.pending
            ),
            (1, 1, 0)
        );
    }

    #[test]
    fn freeze_invalidates_the_old_lease_and_cutover_closes_the_source() {
        let (mut db, mut job) = fixture(2);
        let mut f = Fence::resume(&mut db, job.live.scope).unwrap();
        f.freeze(&mut db, 2, NOW + 1).unwrap();
        assert_eq!(
            job.run(&mut db, NOW + 1),
            Err(Error::Fence(fence::Error::Fenced))
        );
        job.live.epoch = f.version().epoch;
        assert_eq!(
            job.run(&mut db, NOW + 1),
            Err(Error::Fence(fence::Error::LeaseLost))
        );
        job.claim = f.claim(&mut db, NOW + 1).unwrap();
        let result = job.run(&mut db, NOW + 2).unwrap();
        assert_eq!(result.outcome, fence::Outcome::Advanced);
        let mut f = Fence::resume(&mut db, job.live.scope).unwrap();
        f.cutover(&mut db, f.version(), [1; 32], NOW + 3).unwrap();
        job.live.epoch = f.version().epoch;
        assert_eq!(
            job.run(&mut db, NOW + 3),
            Err(Error::Fence(fence::Error::Fenced))
        );
        job.claim.batch.side = Side::Target;
        assert_eq!(job.run(&mut db, NOW + 3), Err(Error::Denied));
        assert_eq!(db.applied.len(), 2);
    }

    #[test]
    fn clock_regression_expiry_and_unreadable_state_fail_closed() {
        let (mut db, job) = fixture(2);
        assert_eq!(job.run(&mut db, 0), Err(Error::InvalidTime));
        assert_eq!(
            job.run(&mut db, NOW - 1),
            Err(Error::Fence(fence::Error::ClockRegression))
        );
        assert_eq!(
            job.run(&mut db, job.claim.expires_utc),
            Err(Error::Fence(fence::Error::LeaseLost))
        );
        db.row.as_mut().unwrap().1.push(0);
        assert_eq!(
            job.run(&mut db, NOW),
            Err(Error::Fence(fence::Error::InvalidCheckpoint))
        );
        assert!(db.applied.is_empty());
    }

    #[test]
    fn each_of_the_eight_protection_combinations_requires_its_own_roots() {
        for mask in 0..8 {
            let (mut db, job) = fixture(2);
            let mut items = job.items;
            let mut pins = GcPins {
                delete_protected: mask & 1 != 0,
                legal_hold: mask & 2 != 0,
                worm_until_utc: (mask & 4 != 0).then_some(NOW + 1),
                ..CLEAR
            };
            if mask != 0 {
                items[1].pins = Some(pins);
                assert_eq!(job.run_items(&mut db, &items), Err(Error::InvalidPins));
                pins.strong_reference = Some(job.digests[1]);
                items[1].pins = Some(pins);
                assert_eq!(job.run_items(&mut db, &items), Err(Error::InvalidPins));
                pins.chunks = &job.digests[1..];
            }
            items[1].pins = Some(pins);
            let result = job.run_items(&mut db, &items).unwrap();
            assert_eq!(result.protected_versions, usize::from(mask != 0));
        }
    }

    #[test]
    fn shared_bytes_cannot_substitute_for_another_versions_pin() {
        let (mut db, mut job) = fixture(2);
        job.digests[1] = job.digests[0];
        job.head.manifest_sha256 = job.batch().manifest.sha256().unwrap();
        job.committed[1].actual_sha256 = job.digests[0];
        job.items[1].receipt = job.committed[1];
        job.items[1].bytes = job.items[0].bytes;
        let pinned = GcPins {
            delete_protected: true,
            strong_reference: Some(job.digests[0]),
            chunks: &job.digests[..1],
            ..CLEAR
        };
        let mut items = job.items;
        items[0].pins = Some(pinned);
        items[1].pins = Some(GcPins {
            strong_reference: None,
            ..pinned
        });
        assert_eq!(job.run_items(&mut db, &items), Err(Error::InvalidPins));
        assert!(db.applied.is_empty());

        items[1].pins = Some(pinned);
        assert_eq!(
            job.run_items(&mut db, &items).unwrap().protected_versions,
            2
        );
        items[0].pins = Some(CLEAR);
        let replay = job.run_items(&mut db, &items).unwrap();
        assert_eq!(replay.protected_versions, 1);
        assert_eq!(replay.outcome, fence::Outcome::AlreadyCommitted);
    }

    #[test]
    fn worm_expiry_never_overrides_a_tag_or_hold() {
        let (mut db, mut job) = fixture(2);
        for (delete_protected, legal_hold, end) in [
            (false, false, 0),
            (true, false, NOW),
            (false, true, NOW - 1),
        ] {
            job.items[0].pins = Some(GcPins {
                delete_protected,
                legal_hold,
                worm_until_utc: Some(end),
                ..CLEAR
            });
            assert_eq!(job.run(&mut db, NOW), Err(Error::InvalidPins));
        }
        job.items[0].pins = Some(GcPins {
            worm_until_utc: Some(NOW),
            ..CLEAR
        });
        assert_eq!(job.run(&mut db, NOW).unwrap().protected_versions, 0);
    }

    #[test]
    fn multi_chunk_pins_require_exact_content_order_and_strong_reference() {
        let (_, job) = fixture(2);
        let mut bytes = vec![1; CHUNK_BYTES];
        bytes.push(2);
        let sha = digest(&bytes);
        let mut item = Item {
            bytes: &bytes,
            receipt: pst::Receipt {
                actual_sha256: sha,
                ..job.committed[0]
            },
            pins: None,
        };
        let chunks = [digest(&bytes[..CHUNK_BYTES]), digest(&[2])];
        let mut pins = GcPins {
            legal_hold: true,
            strong_reference: Some(job.digests[1]),
            chunks: &chunks,
            ..CLEAR
        };
        item.pins = Some(pins);
        assert_eq!(item.check_gc_pins(NOW), Err(Error::InvalidPins));
        pins.strong_reference = Some(sha);
        let reversed = [chunks[1], chunks[0]];
        item.pins = Some(GcPins {
            chunks: &reversed,
            ..pins
        });
        assert_eq!(item.check_gc_pins(NOW), Err(Error::InvalidPins));
        item.pins = Some(pins);
        assert_eq!(item.check_gc_pins(NOW), Ok(true));
    }
}
