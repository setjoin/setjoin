//! Offline, single-mailbox Exchange migration previews (#1563, #1564, #1569).
//! The caller supplies trusted scope, independent measurements and positive UTC
//! Unix seconds. Only the operator summaries are serializable. A preview cannot
//! commit writes, grant permissions, release holds or replace a signed approval.
//!
//! The host owning `estate_delegate_collector_guard` binds its `collect` and
//! `Estate::verify_migration` calls with `exchange_migration_preflight!`.
//! Keep the actual Estate opaque here: never accept a CLI "delegates OK" flag.

use jiff::Timestamp;
use serde::Serialize;
use setjoin_backup::dpv_pst_snapshot as pst;
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_workqueue::cutover_write_fence as fence;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    InvalidTime,
    InvalidDigest,
    CollectionDenied,
    MigrationDenied,
    InvalidInventory,
    ApprovalMismatch,
    DrillFailed,
    Fence(fence::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidScope => "invalid or mismatched migration scope",
            Self::InvalidTime => "invalid or out-of-order UTC time",
            Self::InvalidDigest => "missing PST digest",
            Self::CollectionDenied => "delegate collection failed",
            Self::MigrationDenied => "live delegate verification failed",
            Self::InvalidInventory => "invalid PST source inventory",
            Self::ApprovalMismatch => "approval does not match the migration evidence",
            Self::DrillFailed => "PST exit drill failed",
            Self::Fence(reason) => {
                return write!(f, "write fence rejected the preview ({reason:?})")
            }
        })
    }
}

impl std::error::Error for Error {}

impl From<fence::Error> for Error {
    fn from(error: fence::Error) -> Self {
        Self::Fence(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Scope {
    pub job: fence::Scope,
    pub company_id: i64,
    /// Invalidate evidence on source, mapping, policy or revocation changes.
    pub generation: u64,
}

/// Fields for the identity guard's independently supplied Scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegateScope {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

impl Scope {
    fn delegates(self) -> Result<DelegateScope, Error> {
        if self.job.tenant_id <= 0
            || self.job.run_id <= 0
            || self.job.holder_id <= 0
            || self.company_id <= 0
            || self.generation == 0
        {
            return Err(Error::InvalidScope);
        }
        Ok(DelegateScope {
            tenant_id: self.job.tenant_id,
            company_id: self.company_id,
            mailbox_id: MailboxId::new(self.job.mailbox_id).map_err(|_| Error::InvalidScope)?,
            generation: Generation(self.generation),
        })
    }
}

pub struct Inventory {
    pub archive: pst::PstArchive,
    pub captured_utc: i64,
    /// Independently counted item/version pairs, unrelated to the journal head.
    pub source_total: u64,
    pub versions: Vec<pst::PstVersion>,
}

pub struct Observations<'a> {
    pub archive: &'a pst::PstArchive,
    pub versions: &'a [pst::ObservedVersion],
}

/// Protected version metadata and separately loaded checkpoint bytes.
#[derive(Clone, Copy)]
pub struct Checkpoint<'a> {
    pub version: fence::Version,
    pub bytes: &'a [u8],
}

/// Supply only after independently verifying the signature over this binding
/// and the proposed grants. The registered manifest digest comes from storage.
pub struct Approval<'a> {
    pub scope: Scope,
    pub frozen: fence::Version,
    pub registered_sha256: &'a str,
    pub approval_sha256: fence::Digest,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ManifestPlan {
    pub scope: Scope,
    pub captured_utc: i64,
    pub preflight_utc: i64,
    pub versions: u64,
    pub manifest_sha256: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Transition {
    pub scope: Scope,
    pub planned_utc: i64,
    pub previous_sha256: String,
    pub next_sha256: String,
    pub next_epoch: u64,
    pub next_revision: u64,
    pub next_phase: fence::Phase,
    pub source_cursor: u64,
    pub source_head: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CutoverPlan {
    pub transition: Transition,
    pub manifest_sha256: String,
    pub versions: u64,
    pub protected_versions: u64,
    pub total_bytes: u64,
}

pub struct Preflight<E, V> {
    plan: ManifestPlan,
    manifest: pst::PstManifest,
    estate: E,
    verify_migration: V,
}

fn timestamp(utc: i64) -> Result<Timestamp, Error> {
    if utc <= 0 {
        return Err(Error::InvalidTime);
    }
    Timestamp::from_second(utc).map_err(|_| Error::InvalidTime)
}

/// Bind the identity guard in the calling crate, where its types are available.
/// Pass the imported `estate_delegate_collector_guard` module and a resolved
/// SourceMailbox. The trusted scope never comes from the source report.
#[macro_export]
macro_rules! exchange_migration_preflight {
    ($guard:ident, $scope:expr, $inventory:expr, $now_utc:expr, $source:expr $(,)?) => {
        $crate::exchange_migration_ops::preflight(
            $scope,
            $inventory,
            $now_utc,
            |trusted| {
                $guard::collect(
                    $guard::Scope {
                        tenant_id: trusted.tenant_id,
                        company_id: trusted.company_id,
                        mailbox_id: trusted.mailbox_id,
                        generation: trusted.generation,
                    },
                    $source,
                )
            },
            $guard::Estate::verify_migration,
        )
    };
}

/// Collect the complete delegate estate for this scope. The guard owns
/// completeness, explicit zero probes and the independent permission ceilings.
/// Bind the guard's Estate::verify_migration method here so each preview
/// must supply a live mailbox and proposed grant slice to that same verifier.
pub fn preflight<E, D, V>(
    scope: Scope,
    inventory: Inventory,
    now_utc: i64,
    collect: impl FnOnce(DelegateScope) -> Result<E, D>,
    verify_migration: V,
) -> Result<Preflight<E, V>, Error> {
    let trusted = scope.delegates()?;
    let now = timestamp(now_utc)?;
    let captured = timestamp(inventory.captured_utc)?;
    if captured > now {
        return Err(Error::InvalidTime);
    }
    if inventory.archive.tenant_id != scope.job.tenant_id
        || inventory.archive.mailbox_id != scope.job.mailbox_id
    {
        return Err(Error::InvalidScope);
    }
    // The PST library checks hex syntax. Also refuse placeholder digests.
    let missing = |hash: &str| hash.bytes().all(|byte| byte == b'0');
    if missing(&inventory.archive.sha256)
        || inventory.versions.iter().any(|row| missing(&row.sha256))
    {
        return Err(Error::InvalidDigest);
    }
    let manifest = pst::PstManifest::freeze(
        inventory.archive,
        captured,
        inventory.source_total,
        inventory.versions,
    )
    .map_err(|_| Error::InvalidInventory)?;
    let estate = collect(trusted).map_err(|_| Error::CollectionDenied)?;
    Ok(Preflight {
        plan: ManifestPlan {
            scope,
            captured_utc: inventory.captured_utc,
            preflight_utc: now_utc,
            versions: inventory.source_total,
            manifest_sha256: manifest.sha256(),
        },
        manifest,
        estate,
        verify_migration,
    })
}

// Resume only from protected state. Simulate exactly one transition on an
// isolated Fence, with no reference to the caller's durable Store.
struct Preview<'a>(Checkpoint<'a>);

impl fence::Store for Preview<'_> {
    fn load(&mut self, scope: fence::Scope) -> Result<(fence::Version, Vec<u8>), fence::Error> {
        if self.0.version.scope != scope || self.0.bytes.len() > 8192 {
            return Err(fence::Error::InvalidCheckpoint);
        }
        Ok((self.0.version, self.0.bytes.to_vec()))
    }

    fn commit(
        &mut self,
        expected: Option<fence::Version>,
        next: fence::Version,
        _: &[u8],
        effect: fence::Effect<'_>,
    ) -> Result<(), fence::Error> {
        if expected != Some(self.0.version)
            || next.scope != self.0.version.scope
            || !matches!(effect, fence::Effect::Freeze | fence::Effect::Cutover(_))
        {
            return Err(fence::Error::Conflict);
        }
        Ok(())
    }
}

impl<E, V> Preflight<E, V> {
    /// Register this digest independently before attempting the exit drill.
    pub fn manifest(&self) -> &ManifestPlan {
        &self.plan
    }

    fn preview<T>(
        &self,
        checkpoint: Checkpoint<'_>,
        now_utc: i64,
        apply: impl FnOnce(&mut fence::Fence, &mut Preview<'_>, Timestamp) -> Result<T, Error>,
    ) -> Result<(Transition, T), Error> {
        if now_utc < self.plan.preflight_utc {
            return Err(Error::InvalidTime);
        }
        let now = timestamp(now_utc)?;
        let mut store = Preview(checkpoint);
        let mut fence = fence::Fence::resume(&mut store, self.plan.scope.job)?;
        let evidence = apply(&mut fence, &mut store, now)?;
        let next = fence.version();
        let (source_cursor, source_head) = fence.progress(fence::Side::Source);
        let transition = Transition {
            scope: self.plan.scope,
            planned_utc: now_utc,
            previous_sha256: setjoin_backup::hex(&checkpoint.version.sha256),
            next_sha256: setjoin_backup::hex(&next.sha256),
            next_epoch: next.epoch,
            next_revision: next.revision,
            next_phase: fence.phase(),
            source_cursor,
            source_head,
        };
        Ok((transition, evidence))
    }

    /// Both writers close at freeze. Final copying may still be necessary.
    pub fn plan_freeze(
        &self,
        source: Checkpoint<'_>,
        drained_head: u64,
        now_utc: i64,
    ) -> Result<Transition, Error> {
        let (transition, ()) = self.preview(source, now_utc, |fence, store, _| {
            fence.freeze(store, drained_head, now_utc)?;
            Ok(())
        })?;
        Ok(transition)
    }

    /// Reload the committed frozen checkpoint after final drain. Use the
    /// collected estate to verify the entire proposal against fresh live rights
    /// at now_utc, including the current generation and Sent-copy properties.
    pub fn plan_cutover<L, G, D>(
        &self,
        frozen: Checkpoint<'_>,
        approval: Approval<'_>,
        observed: Observations<'_>,
        now_utc: i64,
        live: L,
        proposed: &[G],
    ) -> Result<CutoverPlan, Error>
    where
        V: Fn(&E, L, &[G]) -> Result<(), D>,
    {
        if approval.scope != self.plan.scope
            || approval.frozen != frozen.version
            || approval.registered_sha256 != self.plan.manifest_sha256
            || approval.approval_sha256 == [0; 32]
        {
            return Err(Error::ApprovalMismatch);
        }
        let (transition, drill) = self.preview(frozen, now_utc, |fence, store, now| {
            fence.cutover(store, approval.frozen, approval.approval_sha256, now_utc)?;
            let report = self
                .manifest
                .verify_exit_drill(
                    approval.registered_sha256,
                    observed.archive,
                    observed.versions,
                    now,
                )
                .map_err(|_| Error::DrillFailed)?;
            (self.verify_migration)(&self.estate, live, proposed)
                .map_err(|_| Error::MigrationDenied)?;
            Ok(report)
        })?;
        Ok(CutoverPlan {
            transition,
            manifest_sha256: self.plan.manifest_sha256.clone(),
            versions: drill.versions,
            protected_versions: drill.protected_versions,
            total_bytes: drill.total_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        job: fence::Scope {
            tenant_id: 1,
            mailbox_id: 2,
            run_id: 3,
            holder_id: 4,
        },
        company_id: 5,
        generation: 6,
    };
    // Independent v1 encoding, including both hold records and UTC nanoseconds.
    const REGISTERED: &str = "ebdd1de79942edbb65573d33858d05f85307747737fb062e52963d3c914fa1c5";

    fn inventory() -> Inventory {
        let first = pst::PstVersion {
            item_id: "item-a".into(),
            version_id: 1,
            size_bytes: 4,
            sha256: "b".repeat(64),
            retention: pst::Retention {
                delete_protected: false,
                legal_hold: true,
                worm_until: None,
            },
        };
        let second = pst::PstVersion {
            item_id: "item-b".into(),
            version_id: 2,
            size_bytes: 6,
            sha256: "c".repeat(64),
            retention: pst::Retention {
                delete_protected: false,
                legal_hold: false,
                worm_until: Some(Timestamp::from_second(110).expect("fixture time")),
            },
        };
        Inventory {
            archive: pst::PstArchive {
                tenant_id: 1,
                mailbox_id: 2,
                format_version: 1,
                size_bytes: 100,
                sha256: "a".repeat(64),
            },
            captured_utc: 90,
            source_total: 2,
            versions: vec![first, second],
        }
    }

    fn measured() -> Vec<pst::ObservedVersion> {
        inventory()
            .versions
            .into_iter()
            .map(|version| pst::ObservedVersion {
                version,
                protected: true,
            })
            .collect()
    }

    // Exercise the host's two guard calls without importing an identity domain.
    mod guard {
        pub(super) use super::DelegateScope as Scope;
        pub(super) struct Estate(pub(super) Scope);

        pub(super) fn collect(trusted: Scope, source: Option<Scope>) -> Result<Estate, ()> {
            if Some(trusted) != source {
                return Err(());
            }
            Ok(Estate(trusted))
        }
    }
    use guard::Estate;

    struct Live<'a> {
        scope: DelegateScope,
        active: &'a [u64],
    }

    impl Estate {
        fn verify_migration(&self, live: Live<'_>, proposed: &[u64]) -> Result<(), ()> {
            if self.0 == live.scope && proposed == live.active {
                Ok(())
            } else {
                Err(())
            }
        }
    }

    fn live() -> Live<'static> {
        Live {
            scope: DelegateScope {
                tenant_id: 1,
                mailbox_id: MailboxId::new(2).expect("fixture mailbox"),
                company_id: 5,
                generation: Generation(6),
            },
            active: &[7],
        }
    }

    type Planner = Preflight<Estate, fn(&Estate, Live<'_>, &[u64]) -> Result<(), ()>>;

    fn prepare(scope: Scope, input: Inventory, now: i64) -> Result<Planner, Error> {
        exchange_migration_preflight!(guard, scope, input, now, Some(live().scope))
    }

    #[derive(Default)]
    struct Journal(Option<(fence::Version, Vec<u8>)>);

    impl fence::Store for Journal {
        fn load(&mut self, _: fence::Scope) -> Result<(fence::Version, Vec<u8>), fence::Error> {
            self.0.clone().ok_or(fence::Error::Storage)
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
            let (version, bytes) = self.0.as_ref().expect("fixture checkpoint");
            Checkpoint {
                version: *version,
                bytes,
            }
        }
    }

    fn start() -> Result<(Journal, fence::Fence), Error> {
        let mut db = Journal::default();
        let policy = fence::Policy {
            batch_size: 2,
            lease_secs: 10,
            retry_secs: 1,
            delta_delay_secs: 5,
        };
        let state = fence::Fence::start(&mut db, SCOPE.job, 8, 1, policy, 101)?;
        Ok((db, state))
    }

    fn drained() -> Result<Journal, Error> {
        let (mut db, mut state) = start()?;
        let claim = state.claim(&mut db, 102)?;
        let receipt = fence::Entry {
            sequence: 1,
            sha256: [1; 32],
        };
        state.checkpoint(&mut db, claim, &[receipt], 103)?;
        state.freeze(&mut db, 1, 104)?;
        Ok(db)
    }

    fn approval(checkpoint: Checkpoint<'_>) -> Approval<'static> {
        Approval {
            scope: SCOPE,
            frozen: checkpoint.version,
            registered_sha256: REGISTERED,
            approval_sha256: [9; 32],
        }
    }

    #[test]
    fn canonical_manifest_omits_raw_evidence() -> Result<(), Error> {
        let mut input = inventory();
        input.versions.reverse();
        let first = prepare(SCOPE, input, 100)?;
        let second = prepare(SCOPE, inventory(), 100)?;
        assert_eq!(first.manifest(), second.manifest());
        assert_eq!(first.manifest().manifest_sha256, REGISTERED);
        assert_eq!(first.manifest().versions, 2);
        let text = serde_json::to_string(first.manifest()).expect("summary");
        assert!(!text.contains("item-a"));
        assert!(!text.contains(&"b".repeat(64)));
        Ok(())
    }

    #[test]
    fn reject_bad_scope_missing_digests_and_incomplete_or_overflowing_inventories() {
        let mut invalid = [SCOPE; 6];
        invalid[0].job.tenant_id = 0;
        invalid[1].job.mailbox_id = -1;
        invalid[2].job.run_id = 0;
        invalid[3].job.holder_id = 0;
        invalid[4].company_id = 0;
        invalid[5].generation = 0;
        for scope in invalid {
            assert_eq!(
                prepare(scope, inventory(), 100).err(),
                Some(Error::InvalidScope)
            );
        }
        for now in [-1, 0, 89, i64::MAX] {
            assert_eq!(
                prepare(SCOPE, inventory(), now).err(),
                Some(Error::InvalidTime)
            );
        }
        let check = |change: fn(&mut Inventory), expected| {
            let mut input = inventory();
            change(&mut input);
            assert_eq!(prepare(SCOPE, input, 100).err(), Some(expected));
        };
        check(|i| i.archive.mailbox_id += 1, Error::InvalidScope);
        check(|i| i.archive.tenant_id += 1, Error::InvalidScope);
        check(|i| i.captured_utc = 0, Error::InvalidTime);
        check(|i| i.archive.sha256.clear(), Error::InvalidDigest);
        check(
            |i| i.versions[0].sha256 = "0".repeat(64),
            Error::InvalidDigest,
        );
        check(
            |i| i.versions[0].sha256 = "x".repeat(64),
            Error::InvalidInventory,
        );
        check(
            |i| {
                i.versions.clear();
                i.source_total = 0;
            },
            Error::InvalidInventory,
        );
        check(|i| i.source_total = 3, Error::InvalidInventory);
        check(
            |i| i.versions[1] = i.versions[0].clone(),
            Error::InvalidInventory,
        );
        check(
            |i| i.versions[1].size_bytes = u64::MAX,
            Error::InvalidInventory,
        );
    }

    #[test]
    fn collection_denial_blocks_manifest() {
        let result = exchange_migration_preflight!(guard, SCOPE, inventory(), 100, None);
        assert_eq!(result.err(), Some(Error::CollectionDenied));
        let changed = Scope {
            generation: 7,
            ..SCOPE
        };
        assert_eq!(
            prepare(changed, inventory(), 100).err(),
            Some(Error::CollectionDenied)
        );
    }

    #[test]
    fn freeze_preview_matches_real_fence_and_cannot_skip_final_drain() -> Result<(), Error> {
        let planner = prepare(SCOPE, inventory(), 100)?;
        let (mut db, mut state) = start()?;
        let source = db.snapshot();
        assert_eq!(
            planner.plan_freeze(source, 2, 102),
            Err(Error::Fence(fence::Error::Incomplete))
        );
        assert_eq!(planner.plan_freeze(source, 1, 99), Err(Error::InvalidTime));
        assert_eq!(
            planner.plan_freeze(source, 1, 100),
            Err(Error::Fence(fence::Error::ClockRegression))
        );
        let freeze = planner.plan_freeze(source, 1, 102)?;
        assert_eq!(freeze, planner.plan_freeze(source, 1, 102)?);
        assert_eq!(freeze.next_phase, fence::Phase::Frozen);
        assert_eq!((freeze.source_cursor, freeze.source_head), (0, 1));
        assert_eq!(state.phase(), fence::Phase::Source);
        state.freeze(&mut db, 1, 102)?;
        assert_eq!(
            freeze.next_sha256,
            setjoin_backup::hex(&state.version().sha256)
        );
        let frozen = db.snapshot();
        let observed = Observations {
            archive: &inventory().archive,
            versions: &measured(),
        };
        assert_eq!(
            planner.plan_cutover(frozen, approval(frozen), observed, 105, live(), &[7]),
            Err(Error::Fence(fence::Error::Incomplete))
        );
        Ok(())
    }

    #[test]
    fn checkpoint_scope_digest_and_exact_bytes_are_required() -> Result<(), Error> {
        let planner = prepare(SCOPE, inventory(), 100)?;
        let (db, _) = start()?;
        let source = db.snapshot();
        let mut wrong_job = source;
        wrong_job.version.scope.run_id += 1;
        let mut tampered = source;
        tampered.version.sha256[0] ^= 1;
        for bad in [
            wrong_job,
            tampered,
            Checkpoint {
                bytes: &[],
                ..source
            },
            Checkpoint {
                bytes: &[0; 8193],
                ..source
            },
        ] {
            assert_eq!(
                planner.plan_freeze(bad, 1, 102),
                Err(Error::Fence(fence::Error::InvalidCheckpoint))
            );
        }
        Ok(())
    }

    #[test]
    fn source_and_already_switched_checkpoints_cannot_be_approved() -> Result<(), Error> {
        let planner = prepare(SCOPE, inventory(), 100)?;
        let (db, _) = start()?;
        let check = |checkpoint: Checkpoint<'_>| {
            let preview = planner.plan_cutover(
                checkpoint,
                approval(checkpoint),
                Observations {
                    archive: &inventory().archive,
                    versions: &measured(),
                },
                106,
                live(),
                &[7],
            );
            assert_eq!(preview, Err(Error::Fence(fence::Error::Fenced)));
        };
        check(db.snapshot());
        let mut frozen = drained()?;
        let mut state = fence::Fence::resume(&mut frozen, SCOPE.job)?;
        state.cutover(&mut frozen, state.version(), [9; 32], 105)?;
        check(frozen.snapshot());
        Ok(())
    }

    #[test]
    fn cutover_rechecks_live_rights_and_exact_approval_each_time() -> Result<(), Error> {
        let planner = prepare(SCOPE, inventory(), 100)?;
        let db = drained()?;
        let frozen = db.snapshot();
        let run = |approval, live, proposed: &[u64]| {
            planner.plan_cutover(
                frozen,
                approval,
                Observations {
                    archive: &inventory().archive,
                    versions: &measured(),
                },
                105,
                live,
                proposed,
            )
        };
        let first = run(approval(frozen), live(), &[7])?;
        assert_eq!(first, run(approval(frozen), live(), &[7])?);
        assert_eq!(first.transition.next_epoch, 10);
        assert_eq!(first.transition.next_revision, 5);
        assert_eq!(
            first.transition.next_phase,
            fence::Phase::Target {
                approval_sha256: [9; 32]
            }
        );
        assert_eq!(
            (first.versions, first.protected_versions, first.total_bytes),
            (2, 2, 10)
        );
        assert_eq!(db.snapshot().version, frozen.version);

        let mut revoked = live();
        revoked.active = &[];
        assert_eq!(
            run(approval(frozen), revoked, &[7]),
            Err(Error::MigrationDenied)
        );
        assert_eq!(
            run(approval(frozen), live(), &[8]),
            Err(Error::MigrationDenied)
        );
        let mut stale = live();
        stale.scope.generation = Generation(7);
        assert_eq!(
            run(approval(frozen), stale, &[7]),
            Err(Error::MigrationDenied)
        );

        let mut old = approval(frozen);
        old.frozen.revision -= 1;
        let mut different = approval(frozen);
        different.scope.company_id += 1;
        for invalid in [
            old,
            different,
            Approval {
                registered_sha256: "",
                ..approval(frozen)
            },
            Approval {
                approval_sha256: [0; 32],
                ..approval(frozen)
            },
        ] {
            assert_eq!(run(invalid, live(), &[7]), Err(Error::ApprovalMismatch));
        }
        Ok(())
    }

    #[test]
    fn retention_is_measured_at_the_exact_cutover_instant() -> Result<(), Error> {
        let planner = prepare(SCOPE, inventory(), 100)?;
        let db = drained()?;
        let frozen = db.snapshot();
        let run = |archive: &pst::PstArchive, versions: &[pst::ObservedVersion], now| {
            planner.plan_cutover(
                frozen,
                approval(frozen),
                Observations { archive, versions },
                now,
                live(),
                &[7],
            )
        };
        let archive = inventory().archive;
        let mut rows = measured();
        assert_eq!(
            run(&archive, &rows, 103),
            Err(Error::Fence(fence::Error::ClockRegression))
        );
        assert_eq!(run(&archive, &rows, 110), Err(Error::DrillFailed));
        rows[1].protected = false;
        assert_eq!(run(&archive, &rows, 109), Err(Error::DrillFailed));
        assert_eq!(run(&archive, &rows, 110)?.protected_versions, 1);
        let mut other = archive.clone();
        other.mailbox_id += 1;
        assert_eq!(run(&other, &rows, 110), Err(Error::DrillFailed));
        assert_eq!(run(&archive, &rows[..1], 110), Err(Error::DrillFailed));
        let mut duplicate = rows.clone();
        duplicate.push(rows[0].clone());
        assert_eq!(run(&archive, &duplicate, 110), Err(Error::DrillFailed));
        rows[0].version.retention.legal_hold = false;
        rows[0].protected = false;
        assert_eq!(run(&archive, &rows, 110), Err(Error::DrillFailed));
        Ok(())
    }
}
