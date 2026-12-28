//! Exercise the PST guard at the decoder and committed-receipt boundaries (#1569).

use setjoin_blobs::pst_source_manifest_guard::{
    Binding, Corruption, Error, Head, Import, Manifest, Outcome, Progress, Receipt, Status,
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId};
use sha2::{Digest as _, Sha256};

// Synthetic archive and independent decoder output. The last message repeats the first.
const ARCHIVE: &[u8] = b"!BDN\0Subject: Agenda\r\n\r\nMonday\0\
                               Subject: Minutes\r\n\r\nApproved\0\
                               Subject: Agenda\r\n\r\nMonday";
const AGENDA: &[u8] = b"Subject: Agenda\r\n\r\nMonday";
const MINUTES: &[u8] = b"Subject: Minutes\r\n\r\nApproved";
const INVALID: Outcome = Outcome::Quarantined(Corruption::InvalidItem);
const MISMATCH: Outcome = Outcome::Quarantined(Corruption::DigestMismatch);

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn binding() -> Binding {
    Binding {
        tenant_id: 11,
        company_id: 23,
        mailbox_id: MailboxId::new(37).unwrap(),
        owner_id: ActorId::new(41).unwrap(),
        batch_id: [53; 16],
        grant_generation: Generation(7),
    }
}

fn job(items: &[Digest], bad_item_limit: usize) -> (Head, Manifest<'_>) {
    let manifest = Manifest {
        binding: binding(),
        source_sha256: digest(ARCHIVE),
        item_sha256: items,
    };
    let head = Head {
        binding: binding(),
        manifest_sha256: manifest.sha256().unwrap(),
        bad_item_limit,
        checkpoint: 0,
    };
    (head, manifest)
}

fn imported(id: i64) -> Outcome {
    Outcome::Imported(MessageId::new(id).unwrap())
}

fn receipt(ordinal: usize, bytes: &[u8], outcome: Outcome) -> Receipt {
    Receipt {
        binding: binding(),
        ordinal,
        actual_sha256: digest(bytes),
        outcome,
    }
}

fn restore<'a>(head: Head, manifest: Manifest<'a>, rows: &[Receipt]) -> Result<Import<'a>, Error> {
    Import::resume(head, Some(binding()), manifest, ARCHIVE.chunks(7), rows)
}

#[test]
fn every_restart_reproduces_the_same_import_including_duplicate_messages() {
    let messages = [AGENDA, MINUTES, AGENDA];
    let items = messages.map(digest);
    let (mut head, manifest) = job(&items, 0);
    // Independently computed V029 SHA-256 of the four concatenated binary digests.
    let pin = Digest::from_hex("fdf14fd5625c9b6d8fe17ac48f001cc8cff2656e24f24669d2f42ebea44908d5")
        .unwrap();
    assert_eq!(head.manifest_sha256, pin);
    let live = Some(binding());
    let rows = [
        receipt(1, AGENDA, imported(101)),
        receipt(2, MINUTES, imported(102)),
        receipt(3, AGENDA, imported(103)),
    ];
    let mut uninterrupted = Import::resume(head, live, manifest, [ARCHIVE], &[]).unwrap();
    for checkpoint in 0..=rows.len() {
        head.checkpoint = checkpoint;
        let mut resumed = restore(head, manifest, &rows[..checkpoint]).unwrap();
        let expected = Progress {
            checkpoint,
            imported: checkpoint,
            quarantined: 0,
            pending: rows.len() - checkpoint,
            status: if checkpoint == rows.len() {
                Status::Complete
            } else {
                Status::Next(checkpoint + 1)
            },
        };
        assert_eq!(resumed.progress(live), Ok(expected));
        assert_eq!(uninterrupted.progress(live), Ok(expected));
        for (&row, bytes) in rows[..checkpoint].iter().zip(messages).rev() {
            assert_eq!(resumed.record(live, row, bytes), Ok(expected));
        }
        if let Some(&row) = rows.get(checkpoint) {
            let bytes = messages[checkpoint];
            let next = uninterrupted.record(live, row, bytes).unwrap();
            assert_eq!(resumed.record(live, row, bytes), Ok(next));
        }
    }
}

#[test]
fn resume_checks_the_entire_archive_inventory_and_committed_prefix() {
    let items = [AGENDA, MINUTES, AGENDA].map(digest);
    let (mut head, manifest) = job(&items, 0);
    let first = receipt(1, AGENDA, imported(101));
    let second = receipt(2, MINUTES, imported(102));
    let rows = [first, second];
    head.checkpoint = 2;
    let live = Some(binding());
    for chunks in [
        [&ARCHIVE[..ARCHIVE.len() - 1], &[][..]],
        [ARCHIVE, b"extra"],
        [&[][..], &[][..]],
    ] {
        assert_eq!(
            Import::resume(head, live, manifest, chunks, &rows).err(),
            Some(Error::SourceMismatch)
        );
    }
    let reordered = [items[0], items[2], items[1]];
    for item_sha256 in [&items[..2], &reordered[..]] {
        let changed = Manifest {
            item_sha256,
            ..manifest
        };
        assert_eq!(
            restore(head, changed, &rows).err(),
            Some(Error::SourceMismatch)
        );
    }
    for prefix in [&rows[..1], &[first, first], &[second, first]] {
        assert_eq!(
            restore(head, manifest, prefix).err(),
            Some(Error::InvalidCheckpoint)
        );
    }
    let forged = receipt(2, b"partial", imported(102));
    assert_eq!(
        restore(head, manifest, &[first, forged]).err(),
        Some(Error::InvalidReceipt)
    );
    let mut resumed = restore(head, manifest, &rows).unwrap();
    let last = receipt(3, AGENDA, imported(103));
    assert_eq!(
        resumed.record(live, last, &AGENDA[..AGENDA.len() - 1]),
        Err(Error::InvalidReceipt)
    );
    assert_eq!(resumed.progress(live).unwrap().status, Status::Next(3));
    assert_eq!(
        resumed.record(live, last, AGENDA).unwrap().status,
        Status::Complete
    );
}

#[test]
fn missing_digests_cannot_turn_an_incomplete_inventory_into_a_shorter_job() {
    let items = [AGENDA, MINUTES].map(digest);
    let (head, manifest) = job(&items, 0);
    let missing = Digest([0; 32]);
    let incomplete = [items[0], missing];
    for invalid in [
        Manifest {
            item_sha256: &[],
            ..manifest
        },
        Manifest {
            item_sha256: &incomplete,
            ..manifest
        },
        Manifest {
            source_sha256: missing,
            ..manifest
        },
    ] {
        assert_eq!(invalid.sha256(), Err(Error::InvalidManifest));
        assert_eq!(
            restore(head, invalid, &[]).err(),
            Some(Error::InvalidManifest)
        );
    }
}

#[test]
fn foreign_scope_cannot_supply_a_manifest_receipt_or_live_grant() {
    let items = [AGENDA, MINUTES].map(digest);
    let (mut head, manifest) = job(&items, 0);
    let own = binding();
    let first = receipt(1, AGENDA, imported(101));
    let next = receipt(2, MINUTES, imported(102));
    head.checkpoint = 1;
    let mut resumed = restore(head, manifest, &[first]).unwrap();
    let before = resumed.progress(Some(own)).unwrap();
    for other in [
        Binding {
            tenant_id: 12,
            ..own
        },
        Binding {
            company_id: 24,
            ..own
        },
        Binding {
            mailbox_id: MailboxId::new(38).unwrap(),
            ..own
        },
        Binding {
            owner_id: ActorId::new(42).unwrap(),
            ..own
        },
        Binding {
            batch_id: [54; 16],
            ..own
        },
        Binding {
            grant_generation: Generation(8),
            ..own
        },
    ] {
        let foreign = Manifest {
            binding: other,
            ..manifest
        };
        let row = Receipt {
            binding: other,
            ..first
        };
        assert_eq!(
            Import::resume(head, Some(other), manifest, [ARCHIVE], &[first]).err(),
            Some(Error::Denied)
        );
        assert_eq!(restore(head, foreign, &[first]).err(), Some(Error::Denied));
        assert_eq!(restore(head, manifest, &[row]).err(), Some(Error::Denied));
        assert_eq!(resumed.progress(Some(other)), Err(Error::Denied));
        assert_eq!(
            resumed.record(Some(other), next, MINUTES),
            Err(Error::Denied)
        );
        let injected = Receipt {
            binding: other,
            ..next
        };
        assert_eq!(
            resumed.record(Some(own), injected, MINUTES),
            Err(Error::Denied)
        );
        assert_eq!(resumed.progress(Some(own)), Ok(before));
    }
    assert_eq!(
        resumed.record(Some(own), next, MINUTES).unwrap().status,
        Status::Complete
    );
}

#[test]
fn revocation_or_expiry_precedes_validation_replay_and_limit_errors() {
    let items = [AGENDA, MINUTES].map(digest);
    let (mut head, manifest) = job(&items, 0);
    let live = Some(binding());
    let mut import = restore(head, manifest, &[]).unwrap();
    let bad = receipt(1, AGENDA, INVALID);
    let blocked = import.record(live, bad, AGENDA).unwrap();
    assert_eq!(
        blocked,
        Progress {
            checkpoint: 1,
            imported: 0,
            quarantined: 1,
            pending: 1,
            status: Status::BadItemLimitExceeded,
        }
    );
    head.checkpoint = 1;
    let conflict = receipt(1, AGENDA, imported(101));
    let next = receipt(2, MINUTES, imported(102));
    // The caller supplies None for an expired or revoked grant, or a new generation on rotation.
    let rotated = Binding {
        grant_generation: Generation(8),
        ..binding()
    };
    for denied in [None, Some(rotated)] {
        let mut unread = std::iter::once(ARCHIVE);
        assert_eq!(
            Import::resume(head, denied, manifest, &mut unread, &[bad]).err(),
            Some(Error::Denied)
        );
        assert_eq!(unread.next(), Some(ARCHIVE));
        assert_eq!(
            Import::resume(head, denied, manifest, [ARCHIVE], &[]).err(),
            Some(Error::Denied)
        );
        assert_eq!(import.progress(denied), Err(Error::Denied));
        assert_eq!(import.record(denied, bad, AGENDA), Err(Error::Denied));
        assert_eq!(import.record(denied, conflict, AGENDA), Err(Error::Denied));
        assert_eq!(import.record(denied, next, AGENDA), Err(Error::Denied));
        assert_eq!(import.record(denied, next, MINUTES), Err(Error::Denied));
    }
    assert_eq!(
        import.record(live, conflict, AGENDA),
        Err(Error::ConflictingReplay)
    );
    assert_eq!(
        import.record(live, next, AGENDA),
        Err(Error::InvalidReceipt)
    );
    assert_eq!(
        import.record(live, next, MINUTES),
        Err(Error::BadItemLimitExceeded)
    );
    assert_eq!(import.progress(live), Ok(blocked));
}

#[test]
fn first_excess_quarantine_survives_restart_even_at_the_final_ordinal() {
    let items = [AGENDA, MINUTES, AGENDA].map(digest);
    let live = Some(binding());
    let first = receipt(1, AGENDA, imported(101));
    let invalid = receipt(2, MINUTES, INVALID);
    let changed = b"Subject: Agenda\r\n\r\nTuesday";
    let mismatch = receipt(3, changed, MISMATCH);
    for (limit, status) in [(1, Status::BadItemLimitExceeded), (2, Status::Complete)] {
        let (mut head, manifest) = job(&items, limit);
        head.checkpoint = 2;
        let mut import = restore(head, manifest, &[first, invalid]).unwrap();
        let before = import.progress(live).unwrap();
        assert_eq!(before.status, Status::Next(3));
        for outcome in [INVALID, imported(103)] {
            let wrong = Receipt {
                outcome,
                ..mismatch
            };
            assert_eq!(
                import.record(live, wrong, changed),
                Err(Error::InvalidReceipt)
            );
        }
        assert_eq!(import.progress(live), Ok(before));
        let expected = Progress {
            checkpoint: 3,
            imported: 1,
            quarantined: 2,
            pending: 0,
            status,
        };
        assert_eq!(import.record(live, mismatch, changed), Ok(expected));
        head.checkpoint = 3;
        let mut restored = restore(head, manifest, &[first, invalid, mismatch]).unwrap();
        assert_eq!(restored.progress(live), Ok(expected));
        assert_eq!(restored.record(live, mismatch, changed), Ok(expected));
    }
}

#[test]
fn extreme_ordinals_and_checkpoints_never_wrap_or_skip_work() {
    let items = [digest(AGENDA)];
    let (head, manifest) = job(&items, usize::MAX);
    let live = Some(binding());
    let mut import = restore(head, manifest, &[]).unwrap();
    let row = receipt(1, AGENDA, INVALID);
    let before = import.progress(live).unwrap();
    for ordinal in [0, 2, usize::MAX] {
        let out_of_order = Receipt { ordinal, ..row };
        assert_eq!(
            import.record(live, out_of_order, AGENDA),
            Err(Error::InvalidCheckpoint)
        );
        assert_eq!(import.progress(live), Ok(before));
    }
    let overflow = Head {
        checkpoint: usize::MAX,
        ..head
    };
    assert_eq!(
        restore(overflow, manifest, &[row]).err(),
        Some(Error::InvalidCheckpoint)
    );
    let complete = import.record(live, row, AGENDA).unwrap();
    assert_eq!(complete.status, Status::Complete);
    assert_eq!(complete.quarantined, 1);
    let extra = receipt(2, AGENDA, imported(102));
    assert_eq!(
        import.record(live, extra, AGENDA),
        Err(Error::InvalidCheckpoint)
    );
    assert_eq!(import.progress(live), Ok(complete));
}

#[test]
fn full_inventory_keeps_its_last_item_and_rejects_any_overflow() {
    const LIMIT: usize = 100_000;
    let mut items = vec![digest(AGENDA); LIMIT];
    items[LIMIT - 1] = digest(MINUTES);
    let (mut head, manifest) = job(&items, LIMIT - 1);
    let invalid = receipt(1, AGENDA, INVALID);
    let rows: Vec<_> = (1..LIMIT)
        .map(|ordinal| Receipt { ordinal, ..invalid })
        .collect();
    head.checkpoint = rows.len();
    let mut import = restore(head, manifest, &rows).unwrap();
    let live = Some(binding());
    assert_eq!(import.progress(live).unwrap().status, Status::Next(LIMIT));
    let last = receipt(LIMIT, MINUTES, imported(101));
    assert_eq!(
        import.record(live, last, MINUTES),
        Ok(Progress {
            checkpoint: LIMIT,
            imported: 1,
            quarantined: LIMIT - 1,
            pending: 0,
            status: Status::Complete,
        })
    );
    items.push(digest(AGENDA));
    let oversized = Manifest {
        binding: binding(),
        source_sha256: digest(ARCHIVE),
        item_sha256: &items,
    };
    assert_eq!(oversized.sha256(), Err(Error::InvalidManifest));
    assert_eq!(
        restore(head, oversized, &rows).err(),
        Some(Error::InvalidManifest)
    );
}
