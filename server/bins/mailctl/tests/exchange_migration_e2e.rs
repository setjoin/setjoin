//! Offline Exchange cutover rehearsals (#1563, #1564, #1569).

use jiff::Timestamp;
use setjoin_backup::{dpv_pst_snapshot as pst, hex};
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_mailctl::exchange_migration_ops::{
    preflight, Approval, Checkpoint, DelegateScope, Error, Inventory, Observations, Preflight,
    Scope,
};
use setjoin_mailctl::exchange_migration_preflight;
use setjoin_workqueue::cutover_write_fence as fence;

const SCOPE: Scope = Scope {
    job: fence::Scope {
        tenant_id: 11,
        mailbox_id: 22,
        run_id: 33,
        holder_id: 44,
    },
    company_id: 55,
    generation: 66,
};
const EXPIRY: i64 = 120;
const APPROVED: fence::Digest = [7; 32];
const GRANTS: &[u64] = &[71, 72];

fn inventory() -> Inventory {
    let deadline = Some(Timestamp::from_second(EXPIRY).expect("valid retention deadline"));
    let original = pst::PstVersion {
        item_id: "inbox:42".into(),
        version_id: 1,
        size_bytes: 512,
        sha256: "b".repeat(64),
        retention: pst::Retention {
            delete_protected: false,
            legal_hold: true,
            worm_until: deadline,
        },
    };
    // A metadata-only revision shares its payload, but has its own retention.
    let revision = pst::PstVersion {
        version_id: 2,
        retention: pst::Retention {
            legal_hold: false,
            ..original.retention
        },
        ..original.clone()
    };
    let draft = pst::PstVersion {
        item_id: "drafts:8".into(),
        version_id: 1,
        size_bytes: 256,
        sha256: "c".repeat(64),
        retention: pst::Retention {
            worm_until: None,
            ..revision.retention
        },
    };
    Inventory {
        archive: pst::PstArchive {
            tenant_id: 11,
            mailbox_id: 22,
            format_version: 1,
            size_bytes: 4096,
            sha256: "a".repeat(64),
        },
        captured_utc: 90,
        source_total: 3,
        versions: vec![original, revision, draft],
    }
}

fn measured() -> Vec<pst::ObservedVersion> {
    inventory()
        .versions
        .into_iter()
        .enumerate()
        .map(|(index, version)| pst::ObservedVersion {
            version,
            protected: index < 2,
        })
        .collect()
}

// Mailctl leaves identity policy to its host. Bind the public macro to a
// stand-in that accepts only the complete, still-live collected proposal.
mod guard {
    pub(super) use super::DelegateScope as Scope;

    #[derive(Clone, Copy)]
    pub(super) struct Estate {
        pub scope: Scope,
        pub grants: &'static [u64],
    }

    pub(super) fn collect(trusted: Scope, source: Estate) -> Result<Estate, ()> {
        (trusted == source.scope).then_some(source).ok_or(())
    }

    impl Estate {
        pub(super) fn verify_migration(&self, live: Self, proposed: &[u64]) -> Result<(), ()> {
            (self.scope == live.scope && self.grants == proposed && live.grants == proposed)
                .then_some(())
                .ok_or(())
        }
    }
}

use guard::Estate;

fn delegates() -> Estate {
    Estate {
        scope: DelegateScope {
            tenant_id: 11,
            mailbox_id: MailboxId::new(22).expect("positive mailbox"),
            company_id: 55,
            generation: Generation(66),
        },
        grants: GRANTS,
    }
}

type Planner = Preflight<Estate, fn(&Estate, Estate, &[u64]) -> Result<(), ()>>;

fn prepare(input: Inventory) -> Result<Planner, Error> {
    exchange_migration_preflight!(guard, SCOPE, input, 100, delegates())
}

#[derive(Default)]
struct Journal(Option<(fence::Version, Vec<u8>)>);

impl fence::Store for Journal {
    fn load(&mut self, scope: fence::Scope) -> Result<(fence::Version, Vec<u8>), fence::Error> {
        self.0
            .as_ref()
            .filter(|(version, _)| version.scope == scope)
            .cloned()
            .ok_or(fence::Error::Storage)
    }

    fn commit(
        &mut self,
        expected: Option<fence::Version>,
        next: fence::Version,
        bytes: &[u8],
        _: fence::Effect<'_>,
    ) -> Result<(), fence::Error> {
        if self.0.as_ref().map(|row| row.0) != expected {
            return Err(fence::Error::Conflict);
        }
        self.0 = Some((next, bytes.to_vec()));
        Ok(())
    }
}

impl Journal {
    fn snapshot(&self) -> Checkpoint<'_> {
        let (version, bytes) = self.0.as_ref().expect("committed fence");
        Checkpoint {
            version: *version,
            bytes,
        }
    }
}

const POLICY: fence::Policy = fence::Policy {
    batch_size: 2,
    lease_secs: 5,
    retry_secs: 1,
    delta_delay_secs: 2,
};
const ENTRIES: [fence::Entry; 2] = [
    fence::Entry {
        sequence: 1,
        sha256: [1; 32],
    },
    fence::Entry {
        sequence: 2,
        sha256: [2; 32],
    },
];

fn drained(epoch: u64) -> Result<Journal, Error> {
    let mut db = Journal::default();
    let mut state = fence::Fence::start(&mut db, SCOPE.job, epoch, 2, POLICY, 101)?;
    let claim = state.claim(&mut db, 102)?;
    state.checkpoint(&mut db, claim, &ENTRIES, 103)?;
    state.freeze(&mut db, 2, 104)?;
    Ok(db)
}

fn approval(version: fence::Version, registered: &str) -> Approval<'_> {
    Approval {
        scope: SCOPE,
        frozen: version,
        registered_sha256: registered,
        approval_sha256: APPROVED,
    }
}

#[test]
fn freeze_reclaims_inflight_work_and_cutover_requires_final_drain() -> Result<(), Error> {
    let planner = prepare(inventory())?;
    let registered = &planner.manifest().manifest_sha256;
    let mut db = Journal::default();
    let mut state = fence::Fence::start(&mut db, SCOPE.job, 40, 2, POLICY, 101)?;
    let old = state.claim(&mut db, 102)?;
    let source = db.snapshot();
    assert_eq!(
        planner.plan_freeze(source, 1, 103),
        Err(Error::Fence(fence::Error::Incomplete))
    );
    let freeze = planner.plan_freeze(source, 2, 103)?;
    assert_eq!(freeze, planner.plan_freeze(source, 2, 103)?);
    assert_eq!(freeze.previous_sha256, hex(&source.version.sha256));
    assert_eq!(freeze.next_phase, fence::Phase::Frozen);
    assert_eq!((freeze.source_cursor, freeze.source_head), (0, 2));
    assert_eq!(state.phase(), fence::Phase::Source);
    state.freeze(&mut db, 2, 103)?;
    assert_eq!(freeze.next_sha256, hex(&state.version().sha256));
    assert_eq!(
        state.checkpoint(&mut db, old, &ENTRIES, 104),
        Err(fence::Error::LeaseLost)
    );

    let archive = inventory().archive;
    let rows = measured();
    let preview = |db: &Journal, approved| {
        planner.plan_cutover(
            db.snapshot(),
            approval(approved, registered),
            Observations {
                archive: &archive,
                versions: &rows,
            },
            112,
            delegates(),
            GRANTS,
        )
    };
    let before_drain = state.version();
    assert_eq!(
        preview(&db, before_drain),
        Err(Error::Fence(fence::Error::Incomplete))
    );
    let mut resumed = fence::Fence::resume(&mut db, SCOPE.job)?;
    let claim = resumed.claim(&mut db, 104)?;
    assert_eq!(claim.batch, old.batch);
    assert_eq!(
        resumed.checkpoint(&mut db, claim, &ENTRIES[..1], 105),
        Err(fence::Error::Incomplete)
    );
    assert_eq!(
        resumed.checkpoint(&mut db, claim, &ENTRIES, claim.expires_utc),
        Err(fence::Error::LeaseLost)
    );
    let retry = resumed.claim(&mut db, claim.expires_utc)?;
    assert_eq!(retry.batch, old.batch);
    resumed.checkpoint(&mut db, retry, &ENTRIES, 110)?;
    assert_eq!(preview(&db, before_drain), Err(Error::ApprovalMismatch));

    let frozen = resumed.version();
    let plan = preview(&db, frozen)?;
    assert_eq!(plan, preview(&db, frozen)?);
    assert_eq!(db.snapshot().version, frozen);
    assert_eq!(plan.manifest_sha256, *registered);
    assert_eq!(
        (plan.versions, plan.protected_versions, plan.total_bytes),
        (3, 2, 1280)
    );
    let next = plan.transition;
    assert_eq!(next.scope, SCOPE);
    assert_eq!(next.previous_sha256, hex(&frozen.sha256));
    assert_eq!((next.source_cursor, next.source_head), (2, 2));
    assert_eq!(
        (next.next_epoch, next.next_revision),
        (42, frozen.revision + 1)
    );
    resumed.cutover(&mut db, frozen, APPROVED, 112)?;
    assert_eq!(next.next_phase, resumed.phase());
    assert_eq!(next.next_sha256, hex(&resumed.version().sha256));
    assert_eq!(
        preview(&db, resumed.version()),
        Err(Error::Fence(fence::Error::Fenced))
    );
    Ok(())
}

#[test]
fn reject_foreign_evidence_at_each_scope_boundary() -> Result<(), Error> {
    let mut foreign = inventory();
    foreign.archive.tenant_id += 1;
    assert_eq!(prepare(foreign).err(), Some(Error::InvalidScope));
    let mut source = delegates();
    source.scope.company_id += 1;
    let denied = exchange_migration_preflight!(guard, SCOPE, inventory(), 100, source);
    assert_eq!(denied.err(), Some(Error::CollectionDenied));

    let planner = prepare(inventory())?;
    let db = drained(40)?;
    let frozen = db.snapshot();
    let rows = measured();
    let mut archive = inventory().archive;
    let preview = |scope, archive: &pst::PstArchive, live| {
        planner.plan_cutover(
            frozen,
            Approval {
                scope,
                ..approval(frozen.version, &planner.manifest().manifest_sha256)
            },
            Observations {
                archive,
                versions: &rows,
            },
            110,
            live,
            GRANTS,
        )
    };
    let mut scopes = [SCOPE; 6];
    scopes[0].job.tenant_id += 1;
    scopes[1].job.mailbox_id += 1;
    scopes[2].job.run_id += 1;
    scopes[3].job.holder_id += 1;
    scopes[4].company_id += 1;
    scopes[5].generation += 1;
    for scope in scopes {
        assert_eq!(
            preview(scope, &archive, delegates()),
            Err(Error::ApprovalMismatch),
            "{scope:?}"
        );
    }
    let mut live = delegates();
    live.scope.tenant_id += 1;
    assert_eq!(preview(SCOPE, &archive, live), Err(Error::MigrationDenied));
    archive.mailbox_id += 1;
    assert_eq!(
        preview(SCOPE, &archive, delegates()),
        Err(Error::DrillFailed)
    );
    Ok(())
}

#[test]
fn approval_and_drill_precede_live_revocation_at_the_retention_deadline() -> Result<(), Error> {
    let checks = std::cell::Cell::new(0);
    let planner = preflight(
        SCOPE,
        inventory(),
        100,
        |trusted| guard::collect(trusted, delegates()),
        |estate: &Estate, live: Estate, proposed: &[u64]| {
            checks.set(checks.get() + 1);
            estate.verify_migration(live, proposed)
        },
    )?;
    let db = drained(40)?;
    let frozen = db.snapshot();
    let registered = &planner.manifest().manifest_sha256;
    let archive = inventory().archive;
    let run = |digest: &str, rows: &[pst::ObservedVersion], now, live, proposed: &[u64]| {
        planner.plan_cutover(
            frozen,
            approval(frozen.version, digest),
            Observations {
                archive: &archive,
                versions: rows,
            },
            now,
            live,
            proposed,
        )
    };
    let mut rows = measured();
    let revoked = Estate {
        grants: &[71],
        ..delegates()
    };
    assert_eq!(
        run(registered, &rows, EXPIRY - 1, delegates(), GRANTS)?.protected_versions,
        2
    );
    assert_eq!(
        run("stale", &rows, EXPIRY, revoked, GRANTS),
        Err(Error::ApprovalMismatch)
    );
    assert_eq!(
        run(registered, &rows, EXPIRY, revoked, GRANTS),
        Err(Error::DrillFailed)
    );
    assert_eq!(checks.get(), 1);

    // The timed lock lapses exactly at expiry. The original's legal hold survives.
    rows[1].protected = false;
    assert_eq!(
        run(registered, &rows, EXPIRY, revoked, GRANTS),
        Err(Error::MigrationDenied)
    );
    let mut stale = delegates();
    stale.scope.generation = Generation(67);
    assert_eq!(
        run(registered, &rows, EXPIRY, stale, GRANTS),
        Err(Error::MigrationDenied)
    );
    assert_eq!(
        run(registered, &rows, EXPIRY, delegates(), &[71]),
        Err(Error::MigrationDenied)
    );
    assert_eq!(
        run(registered, &rows, EXPIRY, delegates(), GRANTS)?.protected_versions,
        1
    );
    assert_eq!(checks.get(), 5);
    rows[0].protected = false;
    assert_eq!(
        run(registered, &rows, EXPIRY, delegates(), GRANTS),
        Err(Error::DrillFailed)
    );
    Ok(())
}

#[test]
fn reordering_is_deterministic_but_every_version_and_byte_matters() -> Result<(), Error> {
    let planner = prepare(inventory())?;
    let mut shuffled = inventory();
    shuffled.versions.reverse();
    let reordered = prepare(shuffled)?;
    assert_eq!(planner.manifest(), reordered.manifest());
    let registered = &planner.manifest().manifest_sha256;
    let db = drained(40)?;
    let frozen = db.snapshot();
    let archive = inventory().archive;
    let preview = |p: &Planner, rows: &[pst::ObservedVersion]| {
        p.plan_cutover(
            frozen,
            approval(frozen.version, registered),
            Observations {
                archive: &archive,
                versions: rows,
            },
            110,
            delegates(),
            GRANTS,
        )
    };
    let mut rows = measured();
    let expected = preview(&planner, &rows)?;
    assert_eq!(preview(&planner, &rows[..2]), Err(Error::DrillFailed));
    rows.reverse();
    assert_eq!(preview(&reordered, &rows)?, expected);
    let mut extra = rows[0].clone();
    extra.version.version_id += 1;
    rows.push(extra);
    assert_eq!(preview(&planner, &rows), Err(Error::DrillFailed));
    let mut duplicate = measured();
    duplicate[2] = duplicate[1].clone();
    assert_eq!(preview(&planner, &duplicate), Err(Error::DrillFailed));
    let mut changed = measured();
    changed[2].version.size_bytes += 1;
    assert_eq!(preview(&planner, &changed), Err(Error::DrillFailed));
    let mut substituted = measured();
    substituted[2].version.sha256 = "d".repeat(64);
    assert_eq!(preview(&planner, &substituted), Err(Error::DrillFailed));
    let mut different = inventory();
    different.versions[2].sha256 = "d".repeat(64);
    assert_eq!(
        preview(&prepare(different)?, &measured()),
        Err(Error::ApprovalMismatch)
    );
    Ok(())
}

#[test]
fn missing_digests_and_duplicate_versions_stop_before_delegate_collection() {
    let mut missing = inventory();
    missing.archive.sha256.clear();
    let mut placeholder = inventory();
    placeholder.versions[2].sha256 = "0".repeat(64);
    let mut duplicate = inventory();
    duplicate.versions[1].version_id = 1;
    for (input, expected) in [
        (missing, Error::InvalidDigest),
        (placeholder, Error::InvalidDigest),
        (duplicate, Error::InvalidInventory),
    ] {
        let result = preflight(
            SCOPE,
            input,
            100,
            |_| -> Result<Estate, ()> { panic!("collection requires a complete manifest") },
            Estate::verify_migration,
        );
        assert_eq!(result.err(), Some(expected));
    }
}

#[test]
fn exact_identifier_byte_and_epoch_limits_round_trip_without_narrowing() -> Result<(), Error> {
    let mut input = inventory();
    input.versions[2].item_id = "x".repeat(128);
    input.versions[2].size_bytes = u64::MAX - 1024;
    let mut rows = measured();
    rows[2].version = input.versions[2].clone();
    let planner = prepare(input)?;
    let db = drained(u64::MAX - 2)?;
    let frozen = db.snapshot();
    let plan = planner.plan_cutover(
        frozen,
        approval(frozen.version, &planner.manifest().manifest_sha256),
        Observations {
            archive: &inventory().archive,
            versions: &rows,
        },
        110,
        delegates(),
        GRANTS,
    )?;
    assert_eq!(plan.total_bytes, u64::MAX);
    assert_eq!(plan.transition.next_epoch, u64::MAX);
    let summary = serde_json::to_value(&plan).expect("operator summary");
    assert_eq!(summary["total_bytes"].as_u64(), Some(u64::MAX));
    assert_eq!(summary["transition"]["next_epoch"].as_u64(), Some(u64::MAX));
    assert_eq!(
        drained(u64::MAX - 1).err(),
        Some(Error::Fence(fence::Error::Overflow))
    );

    let mut overflow = inventory();
    overflow.versions[2].size_bytes = u64::MAX - 1023;
    let mut long = inventory();
    long.versions[2].item_id = "x".repeat(129);
    let mut short = inventory();
    short.versions.truncate(2);
    let mut surplus = inventory();
    surplus.source_total = 2;
    for invalid in [overflow, long, short, surplus] {
        assert_eq!(prepare(invalid).err(), Some(Error::InvalidInventory));
    }
    Ok(())
}

#[test]
fn reject_stale_or_oversized_checkpoint_bytes_and_out_of_order_times() -> Result<(), Error> {
    let planner = prepare(inventory())?;
    let mut db = Journal::default();
    let mut state = fence::Fence::start(&mut db, SCOPE.job, 40, 2, POLICY, 101)?;
    let stale = db.snapshot().bytes.to_vec();
    state.claim(&mut db, 102)?;
    let source = db.snapshot();
    let mut oversized = source.bytes.to_vec();
    oversized.resize(8193, b' ');
    let mut foreign = source;
    foreign.version.scope.tenant_id += 1;
    for invalid in [
        foreign,
        Checkpoint {
            bytes: &stale,
            ..source
        },
        Checkpoint {
            bytes: &source.bytes[..source.bytes.len() - 1],
            ..source
        },
        Checkpoint {
            bytes: &oversized,
            ..source
        },
    ] {
        assert_eq!(
            planner.plan_freeze(invalid, 2, 102),
            Err(Error::Fence(fence::Error::InvalidCheckpoint))
        );
    }
    for now in [99, i64::MAX] {
        assert_eq!(planner.plan_freeze(source, 2, now), Err(Error::InvalidTime));
    }
    assert_eq!(
        planner.plan_freeze(source, 2, 101),
        Err(Error::Fence(fence::Error::ClockRegression))
    );
    assert_eq!(planner.plan_freeze(source, 2, 102)?.planned_utc, 102);
    Ok(())
}
