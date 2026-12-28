//! Offline PST decoder receipts and deferred attachment promotion (#1569).
//! The guard accounts for committed outcomes. It does not decide MIME limits.

use setjoin_blobs::{
    promotion::{recover, PromotionFailure, PromotionStore},
    pst_source_manifest_guard::{
        Binding, Corruption, Error, Head, Import, Manifest, Outcome, Progress, Receipt, Status,
    },
    retention::{BLOB_STAGING_PREFIX, WORK_KIND_PROMOTE_RECOVER},
    store::{BoxFuture, ObjectStore},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use setjoin_mime::{decode_transfer_encoding, header_value, mime_rtf_winmail_cap_guard as tnef};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, sync::Mutex, time::Duration};

// Small inclusive test policy. Each winmail.dat contains one attAttachData
// value ("memo-A", "memo-A!" or "memo-B") with a valid frame checksum.
const LIMIT: usize = 48;
const A: &str = "eJ8+IgEAAgKQBgAOAAAAAAAAAAAAAAAAAAAAAAAAAAIPgAYABgAAAG1lbW8tQRwC";
const OVER: &str = "eJ8+IgEAAgKQBgAOAAAAAAAAAAAAAAAAAAAAAAAAAAIPgAYABwAAAG1lbW8tQSE9Ag==";
const B: &str = "eJ8+IgEAAgKQBgAOAAAAAAAAAAAAAAAAAAAAAAAAAAIPgAYABgAAAG1lbW8tQh0C";

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn attachment(message: &str) -> Vec<u8> {
    let (headers, body) = message.split_once("\r\n\r\n").unwrap();
    let encoding = header_value(headers.as_bytes(), "Content-Transfer-Encoding");
    decode_transfer_encoding(body.as_bytes(), &encoding).unwrap()
}

struct Batch {
    archive: Vec<u8>,
    messages: [String; 5],
    items: [Digest; 5],
    rows: [Receipt; 5],
    head: Head,
}

impl Batch {
    fn new() -> Self {
        let binding = Binding {
            tenant_id: 11,
            company_id: 12,
            mailbox_id: MailboxId::new(13).unwrap(),
            owner_id: ActorId::new(14).unwrap(),
            batch_id: [15; 16],
            grant_generation: Generation(16),
        };
        let mut archive = b"!BDN".to_vec();
        let messages = [
            ("First", A),
            ("Large", OVER),
            ("Forward", A),
            ("Large", OVER),
            ("Final", B),
        ]
        .map(|(subject, body)| {
            let message = format!(
                "Subject: {subject}\r\nContent-Type: application/ms-tnef\r\n\
                 Content-Disposition: attachment; filename=winmail.dat\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{body}"
            );
            archive.push(0);
            archive.extend_from_slice(message.as_bytes());
            message
        });
        let items = messages
            .each_ref()
            .map(|message| digest(message.as_bytes()));
        // Model confirmed decoder failures as invalid items, never as quota failures.
        let invalid = Outcome::Quarantined(Corruption::InvalidItem);
        let imported = |id| Outcome::Imported(MessageId::new(id).unwrap());
        let outcomes = [
            imported(101),
            invalid,
            imported(103),
            invalid,
            imported(105),
        ];
        let rows = std::array::from_fn(|i| Receipt {
            binding,
            ordinal: i + 1,
            actual_sha256: items[i],
            outcome: outcomes[i],
        });
        // Independently computed over the binary source hash and all five item hashes.
        let pin =
            Digest::from_hex("666e4709c78bab2489e17f27a9d53f7713aff9f0d94bb43a2ec2e967c0a1cb4a")
                .unwrap();
        let head = Head {
            binding,
            manifest_sha256: pin,
            bad_item_limit: 2,
            checkpoint: 0,
        };
        Self {
            archive,
            messages,
            items,
            rows,
            head,
        }
    }

    fn manifest(&self) -> Manifest<'_> {
        Manifest {
            binding: self.head.binding,
            source_sha256: digest(&self.archive),
            item_sha256: &self.items,
        }
    }
}

// Store the staged bytes and reject every redundant copy, including overwrites
// that would be invisible in the final object count.
#[derive(Default)]
struct Objects(Mutex<BTreeMap<String, Vec<u8>>>);

impl Objects {
    async fn recover_attachment(&self, ordinal: usize, bytes: &[u8]) {
        let key = format!("{:x}", Sha256::digest(bytes));
        let stage = format!("{BLOB_STAGING_PREFIX}{ordinal:032x}");
        let payload = serde_json::json!({"sha256": key, "staging_key": stage});
        let previous = self.0.lock().unwrap().insert(stage.clone(), bytes.to_vec());
        assert!(previous.is_none());
        let mut claim = Claim { completed: false };
        recover(
            &mut claim,
            self,
            WORK_KIND_PROMOTE_RECOVER,
            &payload,
            Duration::from_secs(4),
        )
        .await
        .unwrap();
        assert!(claim.completed);
        let stored = self.0.lock().unwrap();
        assert!(!stored.contains_key(&stage));
        assert_eq!(stored[&key], bytes);
    }
}

impl ObjectStore for Objects {
    fn object_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move { Ok(self.0.lock().unwrap().contains_key(key)) })
    }

    fn promote_object<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut objects = self.0.lock().unwrap();
            let bytes = objects[from].clone();
            assert_eq!(Digest::from_hex(to), Ok(digest(&bytes)));
            assert!(objects.insert(to.to_owned(), bytes).is_none());
            Ok(())
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            assert!(key.starts_with(BLOB_STAGING_PREFIX));
            assert!(self.0.lock().unwrap().remove(key).is_some());
            Ok(())
        })
    }
}

struct Claim {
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

    async fn active_blob(&self, _: &str) -> Result<bool, Self::Error> {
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
        assert!(self.completed);
        Ok(false)
    }
}

#[tokio::test]
async fn imported_messages_share_only_identical_decoded_attachments_across_restart() {
    let batch = Batch::new();
    let mut head = batch.head;
    let live = Some(head.binding);
    let manifest = batch.manifest();
    assert_eq!(manifest.sha256(), Ok(head.manifest_sha256));
    assert_ne!(batch.items[0], batch.items[2]);
    let policy = tnef::Policy {
        max_wire_bytes: LIMIT,
        ..Default::default()
    };
    let objects = Objects::default();
    let mut import = Import::resume(head, live, manifest, [&batch.archive[..]], &[]).unwrap();
    for (&row, message) in batch.rows.iter().zip(&batch.messages) {
        let bytes = attachment(message);
        let check = tnef::inspect(&bytes, policy);
        let saved = import.record(live, row, message.as_bytes()).unwrap();
        match row.outcome {
            Outcome::Quarantined(Corruption::InvalidItem) => {
                assert_eq!(bytes.len(), LIMIT + 1);
                assert_eq!(check, Err(tnef::Error::WireLimit));
                assert!(tnef::inspect(&bytes, tnef::Policy::default()).is_ok());
            }
            Outcome::Imported(_) => {
                assert_eq!(bytes.len(), LIMIT);
                check.unwrap();
                objects.recover_attachment(row.ordinal, &bytes).await;
            }
            Outcome::Quarantined(Corruption::DigestMismatch) => {
                panic!("unexpected digest mismatch at ordinal {}", row.ordinal)
            }
        }
        head.checkpoint = row.ordinal;
        let prefix = &batch.rows[..head.checkpoint];
        import = Import::resume(head, live, manifest, batch.archive.chunks(17), prefix).unwrap();
        assert_eq!(import.record(live, row, message.as_bytes()), Ok(saved));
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
    let stored = objects.0.into_inner().unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored.values().map(Vec::len).sum::<usize>(), 2 * LIMIT);
}

#[test]
fn repeated_oversized_item_spends_budget_per_ordinal_but_not_per_retry() {
    let batch = Batch::new();
    let mut head = Head {
        checkpoint: 3,
        bad_item_limit: 1,
        ..batch.head
    };
    let live = Some(head.binding);
    let resume = |head: Head| {
        Import::resume(
            head,
            live,
            batch.manifest(),
            batch.archive.chunks(13),
            &batch.rows[..head.checkpoint],
        )
        .unwrap()
    };
    let mut import = resume(head);
    let bytes = batch.messages[3].as_bytes();
    let before = Progress {
        checkpoint: 3,
        imported: 2,
        quarantined: 1,
        pending: 2,
        status: Status::Next(4),
    };
    assert_eq!(import.record(live, batch.rows[1], bytes), Ok(before));
    assert_eq!(
        import.record(live, batch.rows[3], &bytes[..bytes.len() - 1]),
        Err(Error::InvalidReceipt)
    );
    assert_eq!(import.progress(live), Ok(before));

    let blocked = Progress {
        checkpoint: 4,
        imported: 2,
        quarantined: 2,
        pending: 1,
        status: Status::BadItemLimitExceeded,
    };
    assert_eq!(import.record(live, batch.rows[3], bytes), Ok(blocked));
    head.checkpoint = 4;
    let mut restored = resume(head);
    assert_eq!(restored.record(live, batch.rows[3], bytes), Ok(blocked));
    let changed = Receipt {
        outcome: batch.rows[0].outcome,
        ..batch.rows[3]
    };
    assert_eq!(
        restored.record(live, changed, bytes),
        Err(Error::ConflictingReplay)
    );
    assert_eq!(
        restored.record(live, batch.rows[4], batch.messages[4].as_bytes()),
        Err(Error::BadItemLimitExceeded)
    );
    assert_eq!(restored.progress(live), Ok(blocked));
}

#[test]
fn restart_rejects_compacted_inventory_and_replacement_archive() {
    let batch = Batch::new();
    let head = Head {
        checkpoint: 2,
        ..batch.head
    };
    let manifest = batch.manifest();
    let resume = |inventory: Manifest<'_>, archive: &[u8]| {
        Import::resume(
            head,
            Some(head.binding),
            inventory,
            archive.chunks(11),
            &batch.rows[..2],
        )
        .err()
    };
    assert_eq!(resume(manifest, &batch.archive), None);
    let [first, large, forward, repeat, last] = batch.items;
    let attachment_hash = digest(&attachment(&batch.messages[2]));
    for item_sha256 in [
        &[first, large, forward, last][..],
        &[first, large, repeat, forward, last],
        &[first, large, first, repeat, last],
        &[first, large, attachment_hash, repeat, last],
    ] {
        let changed = Manifest {
            item_sha256,
            ..manifest
        };
        assert_eq!(resume(changed, &batch.archive), Some(Error::SourceMismatch));
    }
    let mut changed = batch.archive.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(resume(manifest, &changed), Some(Error::SourceMismatch));
    let repinned = Manifest {
        source_sha256: digest(&changed),
        ..manifest
    };
    assert_eq!(resume(repinned, &changed), Some(Error::SourceMismatch));
}
