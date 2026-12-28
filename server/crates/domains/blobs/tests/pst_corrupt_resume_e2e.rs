//! PST receipt replay and content-addressed blob recovery across a restart (#1569).

use setjoin_blobs::{
    gc::is_bare_sha256,
    promotion::{recover, PromotionFailure, PromotionStore},
    pst_source_manifest_guard::{
        Binding, Corruption, Error, Head, Import, Manifest, Outcome, Progress, Receipt, Status,
    },
    retention::{BLOB_STAGING_PREFIX, WORK_KIND_PROMOTE_RECOVER},
    store::{BoxFuture, ObjectStore},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use sha2::{Digest as _, Sha256};
use std::{sync::Mutex, time::Duration};

const A: &[u8] = b"Subject: Ledger\r\n\r\nA";
const B: &[u8] = b"Subject: Ledger\r\n\r\nB";
const BAD: &[u8] = b"bad-header";
const INVENTORY: [&[u8]; 5] = [A, BAD, B, A, B];
// The decoder submits a copy of the first item in place of the third.
const SUBMITTED: [&[u8]; 5] = [A, BAD, A, A, B];

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn archive() -> Vec<u8> {
    let mut bytes = b"!BDN".to_vec();
    for item in INVENTORY {
        bytes.push(0);
        bytes.extend_from_slice(item);
    }
    bytes
}

fn imported(id: i64) -> Outcome {
    Outcome::Imported(MessageId::new(id).unwrap())
}

fn job(items: &[Digest], bad_item_limit: usize) -> (Head, Manifest<'_>, [Receipt; 5]) {
    let binding = Binding {
        tenant_id: 11,
        company_id: 12,
        mailbox_id: MailboxId::new(13).unwrap(),
        owner_id: ActorId::new(14).unwrap(),
        batch_id: [15; 16],
        grant_generation: Generation(16),
    };
    let manifest = Manifest {
        binding,
        source_sha256: digest(&archive()),
        item_sha256: items,
    };
    // Independently pinned V029 digest over the source and all five binary item digests.
    let pin = Digest::from_hex("d57c9879edf7e22f44a0d0d6ff2bd79c37fc2e0bb64d179baecd5bcb2fb3086c")
        .unwrap();
    assert_eq!(manifest.sha256(), Ok(pin));
    let head = Head {
        binding,
        manifest_sha256: pin,
        bad_item_limit,
        checkpoint: 0,
    };
    let outcomes = [
        imported(101),
        Outcome::Quarantined(Corruption::InvalidItem),
        Outcome::Quarantined(Corruption::DigestMismatch),
        imported(104),
        imported(105),
    ];
    let rows = std::array::from_fn(|i| Receipt {
        binding,
        ordinal: i + 1,
        actual_sha256: digest(SUBMITTED[i]),
        outcome: outcomes[i],
    });
    (head, manifest, rows)
}

#[test]
fn restart_cannot_repin_the_source_or_rewrite_corrupt_or_pending_ordinals() {
    let items = INVENTORY.map(digest);
    let (mut head, manifest, rows) = job(&items, 2);
    head.checkpoint = 3;
    let prefix = &rows[..3];
    let live = Some(head.binding);
    let mut bytes = archive();
    assert!(Import::resume(head, live, manifest, bytes.chunks(3), prefix).is_ok());

    let mut reordered = items;
    reordered.swap(3, 4);
    for changed in [SUBMITTED.map(digest), reordered] {
        let rewritten = Manifest {
            item_sha256: &changed,
            ..manifest
        };
        assert_eq!(
            Import::resume(head, live, rewritten, bytes.chunks(3), prefix).err(),
            Some(Error::SourceMismatch)
        );
    }

    // Change only the archive header. Recomputing the source digest cannot replace the pin.
    bytes[0] ^= 1;
    for source_sha256 in [manifest.source_sha256, digest(&bytes)] {
        let changed = Manifest {
            source_sha256,
            ..manifest
        };
        assert_eq!(
            Import::resume(head, live, changed, bytes.chunks(7), prefix).err(),
            Some(Error::SourceMismatch)
        );
    }
}

#[test]
fn a_known_blob_at_the_wrong_ordinal_still_consumes_the_quarantine_limit() {
    let items = INVENTORY.map(digest);
    let (mut head, manifest, rows) = job(&items, 1);
    let live = Some(head.binding);
    let bytes = archive();
    head.checkpoint = 2;
    let mut import = Import::resume(head, live, manifest, [&bytes[..]], &rows[..2]).unwrap();
    let before = Progress {
        checkpoint: 2,
        imported: 1,
        quarantined: 1,
        pending: 3,
        status: Status::Next(3),
    };
    assert_eq!(import.progress(live), Ok(before));
    assert_eq!(rows[2].actual_sha256, rows[0].actual_sha256);
    for outcome in [imported(101), Outcome::Quarantined(Corruption::InvalidItem)] {
        let wrong = Receipt { outcome, ..rows[2] };
        assert_eq!(import.record(live, wrong, A), Err(Error::InvalidReceipt));
    }
    assert_eq!(import.record(live, rows[2], B), Err(Error::InvalidReceipt));
    assert_eq!(import.progress(live), Ok(before));

    let blocked = Progress {
        checkpoint: 3,
        imported: 1,
        quarantined: 2,
        pending: 2,
        status: Status::BadItemLimitExceeded,
    };
    assert_eq!(import.record(live, rows[2], A), Ok(blocked));
    head.checkpoint = 3;
    let mut forged = rows;
    forged[2].actual_sha256 = items[2];
    assert_eq!(
        Import::resume(head, live, manifest, bytes.chunks(5), &forged[..3]).err(),
        Some(Error::InvalidReceipt)
    );
    let mut resumed = Import::resume(head, live, manifest, bytes.chunks(5), &rows[..3]).unwrap();
    assert_eq!(resumed.record(live, rows[1], BAD), Ok(blocked));
    assert_eq!(resumed.record(live, rows[2], A), Ok(blocked));
    assert_eq!(
        resumed.record(live, rows[3], A),
        Err(Error::BadItemLimitExceeded)
    );
    assert_eq!(resumed.progress(live), Ok(blocked));
}

// Keep every copy attempt observable, even if it would overwrite an existing key.
#[derive(Default)]
struct Objects {
    copies: Mutex<Vec<String>>,
}

impl ObjectStore for Objects {
    fn object_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move { Ok(self.copies.lock().unwrap().iter().any(|k| k == key)) })
    }

    fn promote_object<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            assert!(from.starts_with(BLOB_STAGING_PREFIX));
            self.copies.lock().unwrap().push(to.to_owned());
            Ok(())
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            assert!(key.starts_with(BLOB_STAGING_PREFIX));
            Ok(())
        })
    }
}

struct Claim {
    digest: Digest,
    completed: bool,
}

impl PromotionStore for Claim {
    type Error = PromotionFailure;

    fn stopped(&self) -> bool {
        false
    }

    async fn cancelled(&self) {
        std::future::pending().await
    }

    async fn active_blob(&self, key: &str) -> Result<bool, Self::Error> {
        assert!(is_bare_sha256(key));
        assert_eq!(Digest::from_hex(key), Ok(self.digest));
        Ok(true)
    }

    async fn fail(&mut self, failure: PromotionFailure) -> Result<(), Self::Error> {
        Err(failure)
    }

    async fn complete(&mut self) -> Result<bool, Self::Error> {
        assert!(!self.completed);
        self.completed = true;
        Ok(true)
    }

    async fn staging_needed(&self, _: &str) -> Result<bool, Self::Error> {
        Ok(false)
    }
}

async fn recover_blob(objects: &Objects, row: Receipt, bytes: &[u8]) {
    assert!(matches!(row.outcome, Outcome::Imported(_)));
    let mut claim = Claim {
        digest: row.actual_sha256,
        completed: false,
    };
    let payload = serde_json::json!({
        "sha256": format!("{:x}", Sha256::digest(bytes)),
        "staging_key": format!("{BLOB_STAGING_PREFIX}{:032x}", row.ordinal),
    });
    recover(
        &mut claim,
        objects,
        WORK_KIND_PROMOTE_RECOVER,
        &payload,
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    assert!(claim.completed);
}

#[tokio::test]
async fn replay_counts_each_ordinal_once_and_recovers_each_distinct_sha256_once() {
    let items = INVENTORY.map(digest);
    let (mut head, manifest, rows) = job(&items, 2);
    let live = Some(head.binding);
    let bytes = archive();
    let objects = Objects::default();
    let mut import = Import::resume(head, live, manifest, bytes.chunks(11), &[]).unwrap();
    for (&row, item) in rows.iter().zip(SUBMITTED) {
        assert_eq!(
            import.progress(live).unwrap().status,
            Status::Next(row.ordinal)
        );
        let saved = import.record(live, row, item).unwrap();
        assert_eq!(saved.checkpoint, row.ordinal);
        assert_eq!(saved.imported + saved.quarantined, row.ordinal);
        assert_eq!(saved.pending, rows.len() - row.ordinal);
        if matches!(row.outcome, Outcome::Imported(_)) {
            recover_blob(&objects, row, item).await;
        }
        head.checkpoint = row.ordinal;
        let prefix = &rows[..head.checkpoint];
        import = Import::resume(head, live, manifest, bytes.chunks(7), prefix).unwrap();
        assert_eq!(import.progress(live), Ok(saved));
        for (&prior, submitted) in prefix.iter().zip(SUBMITTED).rev() {
            assert_eq!(import.record(live, prior, submitted), Ok(saved));
        }
        let conflict = Receipt {
            outcome: imported(999),
            ..rows[0]
        };
        assert_eq!(
            import.record(live, conflict, A),
            Err(Error::ConflictingReplay)
        );
        assert_eq!(import.progress(live), Ok(saved));
    }
    assert_eq!(
        import.progress(live),
        Ok(Progress {
            checkpoint: 5,
            imported: 3,
            quarantined: 2,
            pending: 0,
            status: Status::Complete,
        })
    );
    // A delayed job for the first message can also arrive after the final checkpoint.
    recover_blob(&objects, rows[0], A).await;
    assert_eq!(
        *objects.copies.lock().unwrap(),
        [
            "f3a9049713923fdd8e4b2c5315c21a6571553a0e8c6d0b4a59910b357a79aa47",
            "93998f6a49284982bd9697c5b9ce2e27df4614ce75abaaf63a9b23d40669bf9c",
        ]
    );
}
