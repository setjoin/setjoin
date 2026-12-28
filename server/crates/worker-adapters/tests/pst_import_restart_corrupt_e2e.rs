//! #1569. The import commits one receipt at a time. Verification can lag behind.

use setjoin_blobs::pst_source_manifest_guard as pst;
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use setjoin_worker_adapters::exchange_dpv_worker::{
    checkpoint_pst_batch, journal_entry, Assignment, Error, GcPins, Item, PstBatch, Verified,
};
use setjoin_workqueue::cutover_write_fence as fence;
use sha2::{Digest as _, Sha256};

const NOW: i64 = 1_800_000_000;
const SCOPE: fence::Scope = fence::Scope {
    tenant_id: 11,
    mailbox_id: 12,
    run_id: 13,
    holder_id: 14,
};
const ARCHIVE: &[u8] = b"!BDN\0memo\0malformed\0invoice\0memo";
const INVALID: pst::Outcome = pst::Outcome::Quarantined(pst::Corruption::InvalidItem);
const MISMATCH: pst::Outcome = pst::Outcome::Quarantined(pst::Corruption::DigestMismatch);

fn live() -> Assignment {
    Assignment {
        scope: SCOPE,
        epoch: 7,
        binding: pst::Binding {
            tenant_id: SCOPE.tenant_id,
            company_id: 15,
            mailbox_id: MailboxId::new(SCOPE.mailbox_id).unwrap(),
            owner_id: ActorId::new(16).unwrap(),
            batch_id: [17; 16],
            grant_generation: Generation(18),
        },
    }
}

// Retain only the serialized fence and its staging effects between calls.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Journal {
    row: Option<(fence::Version, Vec<u8>)>,
    applied: Vec<fence::Entry>,
}

impl fence::Store for Journal {
    fn load(&mut self, scope: fence::Scope) -> Result<(fence::Version, Vec<u8>), fence::Error> {
        assert_eq!(scope, SCOPE);
        self.row.clone().ok_or(fence::Error::Storage)
    }

    fn commit(
        &mut self,
        expected: Option<fence::Version>,
        next: fence::Version,
        bytes: &[u8],
        effect: fence::Effect<'_>,
    ) -> Result<(), fence::Error> {
        if self.row.as_ref().map(|row| row.0) != expected {
            return Err(fence::Error::Conflict);
        }
        match effect {
            fence::Effect::Start | fence::Effect::Schedule => {}
            fence::Effect::Apply(batch, entries) => {
                assert_eq!(batch.side, fence::Side::Source);
                assert_eq!(batch.after, self.applied.len() as u64);
                self.applied.extend_from_slice(entries);
            }
            _ => return Err(fence::Error::Fenced),
        }
        self.row = Some((next, bytes.to_vec()));
        Ok(())
    }
}

impl Journal {
    fn start(batch_size: u32) -> Self {
        let mut store = Self::default();
        let policy = fence::Policy {
            batch_size,
            lease_secs: 30,
            retry_secs: 2,
            delta_delay_secs: 1,
        };
        fence::Fence::start(&mut store, SCOPE, live().epoch, 4, policy, NOW).unwrap();
        store
    }

    fn claim(&mut self) -> fence::Claim {
        fence::Fence::resume(self, SCOPE)
            .unwrap()
            .claim(self, NOW)
            .unwrap()
    }

    fn verify(
        &mut self,
        claim: fence::Claim,
        batch: PstBatch<'_>,
        archive: &[u8],
    ) -> Result<Verified, Error> {
        checkpoint_pst_batch(self, Some(live()), claim, batch, archive.chunks(5), NOW)
    }
}

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn imported(id: i64) -> pst::Outcome {
    pst::Outcome::Imported(MessageId::new(id).unwrap())
}

struct Job {
    head: pst::Head,
    inventory: [Digest; 4],
    receipts: [pst::Receipt; 4],
    items: [Item<'static>; 4],
}

impl Job {
    fn new(bad_item_limit: usize) -> Self {
        let binding = live().binding;
        let inventory = [
            digest(b"memo"),
            digest(b"malformed"),
            digest(b"invoice"),
            digest(b"memo"),
        ];
        // Pin V029 independently of the decoder manifest supplied on each restart.
        let mut pin = Sha256::new();
        pin.update(digest(ARCHIVE).0);
        for item in inventory {
            pin.update(item.0);
        }
        let head = pst::Head {
            binding,
            manifest_sha256: Digest(pin.finalize().into()),
            bad_item_limit,
            checkpoint: 0,
        };
        // The malformed record matches its digest. The invoice arrived damaged.
        let bytes: [&[u8]; 4] = [b"memo", b"malformed", b"damaged", b"memo"];
        let outcomes = [imported(101), INVALID, MISMATCH, imported(102)];
        let items = [0, 1, 2, 3].map(|i| Item {
            receipt: pst::Receipt {
                binding,
                ordinal: i + 1,
                actual_sha256: digest(bytes[i]),
                outcome: outcomes[i],
            },
            bytes: bytes[i],
            pins: Some(GcPins {
                delete_protected: false,
                legal_hold: false,
                worm_until_utc: None,
                strong_reference: None,
                chunks: &[],
            }),
        });
        Self {
            head,
            inventory,
            receipts: items.map(|item| item.receipt),
            items,
        }
    }

    fn batch(&self, claim: fence::Claim, checkpoint: usize) -> PstBatch<'_> {
        let range = claim.batch;
        PstBatch {
            head: pst::Head {
                checkpoint,
                ..self.head
            },
            manifest: pst::Manifest {
                binding: self.head.binding,
                source_sha256: digest(ARCHIVE),
                item_sha256: &self.inventory,
            },
            committed: &self.receipts[..checkpoint],
            items: &self.items[range.after as usize..range.through as usize],
        }
    }
}

#[test]
fn replay_counts_new_receipts_without_reapplying_the_verified_window() {
    let job = Job::new(2);
    let mut store = Journal::start(2);
    let first = store.claim();
    let initial = store.verify(first, job.batch(first, 2), ARCHIVE).unwrap();
    assert_eq!(initial.outcome, fence::Outcome::Advanced);
    assert_eq!(
        initial.import,
        pst::Progress {
            checkpoint: 2,
            imported: 1,
            quarantined: 1,
            pending: 2,
            status: pst::Status::Next(3),
        }
    );

    // Another receipt committed before the worker retried the first claim.
    let saved = store.clone();
    let replay = store.verify(first, job.batch(first, 3), ARCHIVE).unwrap();
    assert_eq!(replay.outcome, fence::Outcome::AlreadyCommitted);
    assert_eq!(replay.verified_through, 2);
    assert_eq!(
        replay.import,
        pst::Progress {
            checkpoint: 3,
            imported: 1,
            quarantined: 2,
            pending: 1,
            status: pst::Status::Next(4),
        }
    );
    assert_eq!(store, saved);

    let last = store.claim();
    assert_eq!((last.batch.after, last.batch.through), (2, 4));
    let leased = store.clone();
    assert_eq!(
        store.verify(last, job.batch(last, 3), ARCHIVE),
        Err(Error::InvalidBatch)
    );
    assert_eq!(store, leased);
    let done = store.verify(last, job.batch(last, 4), ARCHIVE).unwrap();
    assert_eq!(done.outcome, fence::Outcome::Advanced);
    assert_eq!(done.verified_through, 4);
    assert_eq!(
        done.import,
        pst::Progress {
            checkpoint: 4,
            imported: 2,
            quarantined: 2,
            pending: 0,
            status: pst::Status::Complete,
        }
    );
    assert_eq!(
        store.applied,
        job.receipts.map(|r| journal_entry(job.head, r))
    );
    let resumed = fence::Fence::resume(&mut store, SCOPE).unwrap();
    assert_eq!(resumed.progress(fence::Side::Source), (4, 4));
    assert_eq!(resumed.schedule(NOW), Ok(fence::Schedule::CaughtUp));
}

#[test]
fn first_excess_is_counted_once_and_stops_the_next_claim_across_restarts() {
    let job = Job::new(1);
    let mut store = Journal::start(1);
    for checkpoint in 1..=2 {
        let claim = store.claim();
        let result = store
            .verify(claim, job.batch(claim, checkpoint), ARCHIVE)
            .unwrap();
        assert_eq!(result.outcome, fence::Outcome::Advanced);
    }
    let third = store.claim();
    let batch = job.batch(third, 3);
    let binding = Some(live().binding);
    let mut restored = pst::Import::resume(
        batch.head,
        binding,
        batch.manifest,
        ARCHIVE.chunks(3),
        batch.committed,
    )
    .unwrap();
    let blocked = pst::Progress {
        checkpoint: 3,
        imported: 1,
        quarantined: 2,
        pending: 1,
        status: pst::Status::BadItemLimitExceeded,
    };
    assert_eq!(restored.progress(binding), Ok(blocked));
    let [.., excess, next] = job.items;
    assert_eq!(
        restored.record(binding, excess.receipt, excess.bytes),
        Ok(blocked)
    );
    assert_eq!(
        restored.record(binding, next.receipt, next.bytes),
        Err(pst::Error::BadItemLimitExceeded)
    );
    assert_eq!(restored.progress(binding), Ok(blocked));

    let saved = store.clone();
    for checkpoint in [3, 4] {
        assert_eq!(
            store.verify(third, job.batch(third, checkpoint), ARCHIVE),
            Err(Error::Pst(pst::Error::BadItemLimitExceeded))
        );
        assert_eq!(store, saved);
    }
    let resumed = fence::Fence::resume(&mut store, SCOPE).unwrap();
    assert_eq!(resumed.progress(fence::Side::Source), (2, 4));
}

#[test]
fn replay_rechecks_the_entire_archive_and_even_the_pending_inventory() {
    let job = Job::new(2);
    let mut store = Journal::start(2);
    let claim = store.claim();
    let batch = job.batch(claim, 2);
    let first = store.verify(claim, batch, ARCHIVE).unwrap();
    let saved = store.clone();
    let mismatch = Err(Error::Pst(pst::Error::SourceMismatch));
    assert_eq!(store.verify(claim, batch, &ARCHIVE[1..]), mismatch);

    let replacement = b"!BDN\0memo\0malformed\0invoice\0note";
    let mut changed = batch;
    changed.manifest.source_sha256 = digest(replacement);
    assert_eq!(store.verify(claim, changed, replacement), mismatch);

    let mut reordered = job.inventory;
    reordered.swap(2, 3);
    changed = batch;
    changed.manifest.item_sha256 = &reordered;
    assert_eq!(store.verify(claim, changed, ARCHIVE), mismatch);
    let replay = store.verify(claim, batch, ARCHIVE).unwrap();
    assert_eq!(replay.outcome, fence::Outcome::AlreadyCommitted);
    assert_eq!(replay.import, first.import);
    assert_eq!(store, saved);
}

#[test]
fn a_new_window_requires_the_prior_quarantine_and_the_actual_damaged_bytes() {
    let job = Job::new(2);
    let mut store = Journal::start(2);
    let first = store.claim();
    let verified = store.verify(first, job.batch(first, 2), ARCHIVE).unwrap();
    assert_eq!(verified.verified_through, 2);
    let last = store.claim();
    let saved = store.clone();
    let batch = job.batch(last, 4);

    // Keep the prefix length and the current window intact, but duplicate ordinal one.
    let mut prefix = job.receipts;
    prefix[1] = prefix[0];
    let gap = PstBatch {
        committed: &prefix,
        ..batch
    };
    assert_eq!(
        store.verify(last, gap, ARCHIVE),
        Err(Error::Pst(pst::Error::InvalidCheckpoint))
    );

    // Supplying the expected bytes cannot repair an already committed mismatch.
    let mut items = [job.items[2], job.items[3]];
    items[0].bytes = b"invoice";
    let repaired = PstBatch {
        items: &items,
        ..batch
    };
    assert_eq!(
        store.verify(last, repaired, ARCHIVE),
        Err(Error::Pst(pst::Error::InvalidReceipt))
    );
    assert_eq!(store, saved);
    let done = store.verify(last, batch, ARCHIVE).unwrap();
    assert_eq!(done.outcome, fence::Outcome::Advanced);
    assert_eq!(done.import.quarantined, 2);
}

#[test]
fn a_restart_cannot_reclassify_quarantine_as_delivery() {
    let mut job = Job::new(2);
    let mut store = Journal::start(2);
    let claim = store.claim();
    let first = store.verify(claim, job.batch(claim, 2), ARCHIVE).unwrap();
    assert_eq!(first.import.quarantined, 1);
    let saved = store.clone();

    job.receipts[1].outcome = MISMATCH;
    assert_eq!(
        store.verify(claim, job.batch(claim, 2), ARCHIVE),
        Err(Error::Pst(pst::Error::InvalidReceipt))
    );
    job.receipts[1].outcome = imported(103);
    assert_eq!(
        store.verify(claim, job.batch(claim, 2), ARCHIVE),
        Err(Error::Pst(pst::Error::ConflictingReplay))
    );
    // Even consistent replacements for both receipt copies disagree with the fence.
    job.items[1].receipt = job.receipts[1];
    assert_eq!(
        store.verify(claim, job.batch(claim, 2), ARCHIVE),
        Err(Error::Fence(fence::Error::ReplayMismatch))
    );
    assert_eq!(store, saved);
}
