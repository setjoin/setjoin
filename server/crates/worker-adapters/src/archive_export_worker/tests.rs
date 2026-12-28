use super::*;
use setjoin_compliance::{
    archive_retention_export_guard::{policy::Request, ExportScope, Holds, Mailbox},
    retention_label_cascade::{RetentionAction, RetentionPolicyTag},
};

const MAILBOX: Mailbox = Mailbox {
    tenant_id: 7,
    mailbox_id: 31,
};
const CLEAR: Holds = Holds {
    litigation: false,
    in_place: false,
    retention_lock: false,
};
const TAG: RetentionPolicyTag = RetentionPolicyTag {
    id: 4,
    action: RetentionAction::MoveToArchive,
    retention_days: Some(1),
};
const NOW_US: i64 = 86_401_000_000;

fn rows() -> [Entry; 3] {
    std::array::from_fn(|i| Entry {
        record: Record {
            mailbox: MAILBOX,
            timestamp_us: 100 + i as i64,
            content: ItemDigest::from_bytes(41 + i as i64, body(i)),
            holds: Some(CLEAR),
        },
        version: Generation(6 + i as u64),
    })
}

fn body(index: usize) -> &'static [u8] {
    if index == 1 {
        b"xyz"
    } else {
        b"abc"
    }
}

fn snapshot(inventory: &[Entry]) -> Snapshot<'_> {
    Snapshot {
        job: Job {
            job_id: 77,
            generation: Generation(2),
            owner: ActorId::new(19).unwrap(),
            grant: Grant {
                actor: ActorId::new(11).unwrap(),
                generation: Generation(3),
                approved: Request {
                    scope: ExportScope {
                        mailbox: MAILBOX,
                        start_us: 100,
                        end_us: 200,
                        purge_on_export: false,
                    },
                    operation: Operation::Archive(TAG),
                },
            },
            budget: Budget { items: 2, bytes: 6 },
        },
        inventory,
        capacity: Capacity {
            mailbox: MAILBOX,
            used_bytes: 5,
            limit_bytes: 14,
        },
        export: None,
    }
}

// The compliance crate tests principal admission and preview. Exercise the
// worker boundary with the exact ordered records returned by that preview.
fn all(live: Snapshot<'_>) -> Result<Manifest, Denial> {
    bind(
        live,
        live.inventory.iter().map(|entry| entry.record),
        NOW_US,
    )
}

fn claim(live: Snapshot<'_>) -> Claim {
    Claim {
        job: live.job,
        manifest_sha256: all(live).unwrap().sha256(),
        committed: None,
    }
}

fn staged(entries: &[Entry], manifest_sha256: Digest) -> Vec<Staged<'static>> {
    entries
        .iter()
        .map(|&entry| Staged {
            manifest_sha256,
            entry,
            bytes: body((entry.record.content.item_id - 41) as usize),
        })
        .collect()
}

#[test]
fn independent_manifest_vector_and_detached_pin() {
    let inventory = rows();
    let live = snapshot(&inventory);
    // Independently encoded big-endian fixture hashed with .NET SHA256.
    let pin = Digest::from_hex("fcffa8c770fe0d5e705b2d320d4703b9eb0973536ed26656c4ab82f4ba5fa806")
        .unwrap();
    let mut stored = claim(live);
    assert_eq!(stored.manifest_sha256, pin);
    for bad in [Digest([0; 32]), Digest([1; 32])] {
        stored.manifest_sha256 = bad;
        assert_eq!(
            all(live).unwrap().next_chunk(stored, None).err(),
            Some(Denial::IntegrityMismatch)
        );
    }
    for i in 0..32 {
        let mut changed = inventory;
        changed[2].record.content.sha256.0[i] ^= 1;
        assert_ne!(all(snapshot(&changed)).unwrap().sha256(), pin);
    }
    let mut changed = inventory;
    changed[2].version.0 += 1;
    assert_ne!(all(snapshot(&changed)).unwrap().sha256(), pin);
    assert_ne!(all(snapshot(&inventory[..2])).unwrap().sha256(), pin);
    let mut changed = live;
    changed.job.grant.approved.operation = Operation::Archive(RetentionPolicyTag { id: 5, ..TAG });
    assert_ne!(all(changed).unwrap().sha256(), pin);
}

#[test]
fn claim_cannot_change_tenant_owner_actor_generation_or_limits() {
    let inventory = rows();
    let live = snapshot(&inventory);
    let original = claim(live);
    for change in 0..9 {
        let mut stored = original;
        let job = &mut stored.job;
        match change {
            0 => job.job_id += 1,
            1 => job.generation.0 += 1,
            2 => job.owner = ActorId::new(20).unwrap(),
            3 => job.grant.actor = ActorId::new(12).unwrap(),
            4 => job.grant.generation.0 += 1,
            5 => job.grant.approved.scope.mailbox.tenant_id += 1,
            6 => job.grant.approved.scope.mailbox.mailbox_id += 1,
            7 => job.grant.approved.operation = Operation::Export,
            _ => job.budget.items += 1,
        }
        assert_eq!(
            all(live).unwrap().next_chunk(stored, None).err(),
            Some(Denial::Forbidden)
        );
    }
}

#[test]
fn malformed_scope_unknown_holds_and_invalid_versions_stop_the_entire_batch() {
    let inventory = rows();
    for change in 0..6 {
        let mut live = snapshot(&inventory);
        let job = &mut live.job;
        match change {
            0 => job.job_id = -1,
            1 => job.generation = Generation(0),
            2 => job.grant.generation = Generation(0),
            3 => job.grant.approved.scope.mailbox.tenant_id = 0,
            4 => job.grant.approved.scope.mailbox.mailbox_id = -1,
            _ => job.grant.approved.scope.purge_on_export = true,
        }
        assert_eq!(all(live).err(), Some(Denial::Forbidden));
    }
    for change in 0..7 {
        let mut bad = inventory;
        let last = &mut bad[2];
        match change {
            0 => last.version = Generation(0),
            1 => last.record.mailbox.tenant_id += 1,
            2 => last.record.mailbox.mailbox_id += 1,
            3 => last.record.holds = None,
            4 => last.record.content.item_id = 0,
            5 => last.record.content.byte_count = 0,
            _ => last.record.content.sha256 = Digest([0; 32]),
        }
        assert_eq!(all(snapshot(&bad)).err(), Some(Denial::InvalidInventory));
    }
}

#[test]
fn archive_skips_protected_and_deferred_rows_but_binds_them() {
    let mut pins = Vec::new();
    for holds in [
        Holds {
            litigation: true,
            ..CLEAR
        },
        Holds {
            in_place: true,
            ..CLEAR
        },
        Holds {
            retention_lock: true,
            ..CLEAR
        },
    ] {
        let mut inventory = rows();
        inventory[0].record.holds = Some(holds);
        let live = snapshot(&inventory);
        assert_eq!(all(live).err(), Some(Denial::Forbidden));
        let plan = bind(live, [inventory[1].record].into_iter(), NOW_US).unwrap();
        assert!(plan.selected == [inventory[1]]);
        assert!(!pins.contains(&plan.sha256()));
        pins.push(plan.sha256());
        assert_eq!(
            bind(live, std::iter::empty(), NOW_US).err(),
            Some(Denial::InvalidInventory)
        );
    }
}

#[test]
fn inclusive_budgets_charge_identical_bodies_and_reject_oversized_tail() {
    let mut inventory = rows();
    let mut live = snapshot(&inventory);
    for (items, bytes) in [
        (0, 6),
        (MAX_CHUNK_ITEMS + 1, 6),
        (2, 0),
        (2, MAX_CHUNK_BYTES + 1),
        (usize::MAX, u64::MAX),
        (1, 2),
    ] {
        live.job.budget = Budget { items, bytes };
        assert_eq!(all(live).err(), Some(Denial::InvalidBudget));
    }
    for (items, bytes, count) in [
        (1, 9, 1),
        (3, 5, 1),
        (3, 6, 2),
        (2, 9, 2),
        (3, 9, 3),
        (MAX_CHUNK_ITEMS, MAX_CHUNK_BYTES, 3),
    ] {
        live.job.budget = Budget { items, bytes };
        let chunk = all(live).unwrap().next_chunk(claim(live), None).unwrap();
        assert_eq!(chunk.entries().len(), count);
    }
    inventory[2].record.content.byte_count = 7;
    assert_eq!(all(snapshot(&inventory)).err(), Some(Denial::InvalidBudget));
}

#[test]
fn exact_chunk_limits_leave_the_next_whole_item_pending() {
    let first = rows()[0];
    let mut inventory = vec![first; MAX_CHUNK_ITEMS + 1];
    for (index, entry) in inventory.iter_mut().enumerate() {
        entry.record.content.item_id += index as i64;
    }
    let at_limit = |entries: &[Entry]| {
        let mut live = snapshot(entries);
        live.job.budget = Budget {
            items: MAX_CHUNK_ITEMS,
            bytes: MAX_CHUNK_BYTES,
        };
        live.capacity.limit_bytes = MAX_CHUNK_BYTES + 1024;
        all(live).unwrap().next_chunk(claim(live), None).unwrap()
    };
    let chunk = at_limit(&inventory);
    assert_eq!(chunk.entries().len(), MAX_CHUNK_ITEMS);
    assert!(!chunk.complete);
    inventory[0].record.content.byte_count = MAX_CHUNK_BYTES;
    let chunk = at_limit(&inventory);
    assert_eq!(chunk.entries().len(), 1);
    assert_eq!(chunk.after.copied_bytes, MAX_CHUNK_BYTES);
    assert!(!chunk.complete);
}

#[test]
fn resume_matches_only_the_committed_canonical_boundary() {
    let inventory = rows();
    let live = snapshot(&inventory);
    let mut stored = claim(live);
    let next = |claim: Claim, resume| all(live).unwrap().next_chunk(claim, resume);
    let stage_first = || {
        next(stored, None)
            .unwrap()
            .verify(
                all(live).unwrap(),
                &staged(&inventory[..2], stored.manifest_sha256),
            )
            .unwrap()
    };
    let first = stage_first();
    assert_eq!(first, stage_first());
    assert!(!first.complete);
    let cursor = first.cursor;
    assert_eq!((cursor.next_item, cursor.copied_bytes), (2, 6));
    assert_eq!(
        next(stored, Some(cursor)).err(),
        Some(Denial::InvalidCursor)
    );
    for bad in [
        Cursor {
            next_item: 0,
            copied_bytes: 0,
            ..cursor
        },
        Cursor {
            next_item: 1,
            copied_bytes: 3,
            ..cursor
        },
        Cursor {
            copied_bytes: 5,
            ..cursor
        },
        Cursor {
            next_item: usize::MAX,
            copied_bytes: u64::MAX,
            ..cursor
        },
        Cursor {
            manifest_sha256: Digest([1; 32]),
            ..cursor
        },
    ] {
        stored.committed = Some(bad);
        assert_eq!(next(stored, Some(bad)).err(), Some(Denial::InvalidCursor));
    }
    stored.committed = Some(cursor);
    assert_eq!(next(stored, None).err(), Some(Denial::InvalidCursor));
    let last = next(stored, Some(cursor))
        .unwrap()
        .verify(
            all(live).unwrap(),
            &staged(&inventory[2..], stored.manifest_sha256),
        )
        .unwrap();
    assert!(last.complete);
    assert_eq!((last.cursor.next_item, last.cursor.copied_bytes), (3, 9));
    stored.committed = Some(last.cursor);
    assert_eq!(next(stored, stored.committed).err(), Some(Denial::Complete));
}

#[test]
fn no_prefix_checkpoint_on_reordered_changed_or_partial_readback() {
    let inventory = rows();
    let live = snapshot(&inventory);
    let stored = claim(live);
    for change in 0..9 {
        let chunk = all(live).unwrap().next_chunk(stored, None).unwrap();
        let mut copies = staged(chunk.entries(), stored.manifest_sha256);
        match change {
            0 => copies.truncate(1),
            1 => copies.swap(0, 1),
            2 => copies[1].bytes = b"xy!",
            3 => copies[1].bytes = b"xy",
            4 => copies[1].entry.record.holds = None,
            5 => copies[1].entry.version.0 += 1,
            6 => copies[1].entry.record.mailbox.tenant_id += 1,
            7 => copies[1].manifest_sha256.0[0] ^= 1,
            _ => copies.extend(staged(&inventory[2..], stored.manifest_sha256)),
        }
        assert_eq!(
            chunk.verify(all(live).unwrap(), &copies),
            Err(Denial::IntegrityMismatch)
        );
    }
}

#[test]
fn settlement_rechecks_protection_outside_the_chunk_and_rejects_clock_regression() {
    let inventory = rows();
    let live = snapshot(&inventory);
    let stored = claim(live);
    let chunk = || all(live).unwrap().next_chunk(stored, None).unwrap();
    let copies = staged(&inventory[..2], stored.manifest_sha256);
    let mut changed = inventory;
    changed[2].record.holds = Some(Holds {
        litigation: true,
        ..CLEAR
    });
    let fresh = bind(
        snapshot(&changed),
        changed[..2].iter().map(|e| e.record),
        NOW_US + 1,
    )
    .unwrap();
    assert_eq!(chunk().verify(fresh, &copies), Err(Denial::Forbidden));
    let stale = bind(live, inventory.iter().map(|e| e.record), NOW_US - 1).unwrap();
    assert_eq!(chunk().verify(stale, &copies), Err(Denial::Forbidden));
}

fn export_scope() -> case::Scope {
    case::Scope {
        mailbox: MAILBOX,
        actor: ActorId::new(11).unwrap(),
        session: Generation(3),
        case_id: 125,
        search_id: 126,
        export_id: 127,
    }
}

fn export_grant(entry: Entry) -> case::Grant {
    case::Grant {
        scope: export_scope(),
        record: case::Record {
            mailbox: MAILBOX,
            item_id: entry.record.content.item_id,
            version: entry.version,
        },
        case_active: true,
        completed_search_match: true,
        may_export: true,
        expires_at: NOW_US / 1_000_000 + 1,
    }
}

fn export_pin(entry: Entry) -> case::Pin {
    case::Pin {
        version: entry.version,
        content: entry.record.content,
    }
}

#[test]
fn case_evidence_cannot_choose_the_actor_mailbox_or_session() {
    let inventory = rows();
    let originals = inventory.map(export_pin);
    let mut live = snapshot(&inventory);
    live.job.grant.approved.operation = Operation::Export;
    for change in 0..7 {
        let mut scope = export_scope();
        match change {
            0 => scope.actor = ActorId::new(12).unwrap(),
            1 => scope.session.0 += 1,
            2 => scope.mailbox.tenant_id += 1,
            3 => scope.mailbox.mailbox_id += 1,
            4 => scope.case_id = 0,
            5 => scope.search_id = -1,
            _ => scope.export_id = 0,
        }
        let audit = case::AuditReceipt {
            scope,
            audit_id: 128,
            originals: &originals,
        };
        let grants = inventory.map(|entry| case::Grant {
            scope,
            ..export_grant(entry)
        });
        let export = Some(ExportEvidence {
            audit: &audit,
            grants: &grants,
        });
        assert_eq!(
            all(Snapshot { export, ..live }).err(),
            Some(Denial::MissingAudit)
        );
    }
}

#[test]
fn held_case_copies_require_complete_live_grants_and_independent_audit() {
    let mut inventory = rows();
    inventory[2].record.holds = Some(Holds {
        retention_lock: true,
        ..CLEAR
    });
    let originals = inventory.map(export_pin);
    let grants = inventory.map(export_grant);
    let audit = case::AuditReceipt {
        scope: export_scope(),
        audit_id: 128,
        originals: &originals,
    };
    let evidence = ExportEvidence {
        audit: &audit,
        grants: &grants,
    };
    let mut live = snapshot(&inventory);
    live.job.grant.approved.operation = Operation::Export;
    assert_eq!(all(live).err(), Some(Denial::MissingAudit));
    live.export = Some(evidence);
    let plan = all(live).unwrap();
    assert!(plan.selected == inventory);
    let mut stored = claim(live);
    for expected in [&inventory[..2], &inventory[2..]] {
        let chunk = all(live)
            .unwrap()
            .next_chunk(stored, stored.committed)
            .unwrap();
        let progress = chunk
            .verify(
                all(live).unwrap(),
                &staged(expected, stored.manifest_sha256),
            )
            .unwrap();
        assert_eq!(progress.complete, stored.committed.is_some());
        stored.committed = Some(progress.cursor);
    }
    assert_eq!(
        bind(live, inventory[..2].iter().map(|e| e.record), NOW_US).err(),
        Some(Denial::InvalidInventory)
    );

    for change in 0..10 {
        let mut changed = grants;
        let last = &mut changed[2];
        match change {
            0 => last.may_export = false,
            1 => last.completed_search_match = false,
            2 => last.case_active = false,
            3 => last.expires_at = NOW_US / 1_000_000,
            4 => last.scope.case_id += 1,
            5 => last.scope.search_id += 1,
            6 => last.scope.export_id += 1,
            7 => last.record.version.0 += 1,
            8 => last.scope.session.0 += 1,
            _ => last.record.mailbox.tenant_id += 1,
        }
        let export = Some(ExportEvidence {
            grants: &changed,
            ..evidence
        });
        assert_eq!(
            all(Snapshot { export, ..live }).err(),
            Some(Denial::Forbidden)
        );
    }
    let mut changed = originals;
    changed[2].content.sha256.0[0] ^= 1;
    for (audit_id, pins, expected) in [
        (0, &originals[..], Denial::MissingAudit),
        (128, &originals[..2], Denial::MissingAudit),
        (128, &changed[..], Denial::IntegrityMismatch),
    ] {
        let bad = case::AuditReceipt {
            scope: export_scope(),
            audit_id,
            originals: pins,
        };
        let export = Some(ExportEvidence {
            audit: &bad,
            ..evidence
        });
        assert_eq!(all(Snapshot { export, ..live }).err(), Some(expected));
    }
    let other = case::AuditReceipt {
        scope: export_scope(),
        audit_id: 129,
        originals: &originals,
    };
    let export = Some(ExportEvidence {
        audit: &other,
        ..evidence
    });
    assert_ne!(
        all(Snapshot { export, ..live }).unwrap().sha256(),
        plan.sha256()
    );
}

#[test]
fn diagnostics_expose_counts_only() {
    let inventory = rows();
    let live = snapshot(&inventory);
    let plan = all(live).unwrap();
    assert_eq!(format!("{plan:?}"), "Manifest { selected: 3, .. }");
    let chunk = plan.next_chunk(claim(live), None).unwrap();
    assert_eq!(format!("{chunk:?}"), "Chunk { items: 2, .. }");
    let progress = chunk
        .verify(
            all(live).unwrap(),
            &staged(&inventory[..2], claim(live).manifest_sha256),
        )
        .unwrap();
    assert_eq!(format!("{:?}", progress.cursor), "Cursor([redacted])");
}
