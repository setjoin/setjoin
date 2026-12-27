//! Exchange SE CU1 batch gate immediately before MX and Autodiscover cutover.
//! The caller supplies the frozen inventories, trusted folder progress floors,
//! commit times and current Unix time in seconds. Nonempty mailboxes need at
//! least one named digest sample. Only a trusted verifier can
//! establish live Exchange evidence for this exact attempt and its inventories.
//! The caller still owns authorization, write fences, DNS and flip confirmation.
#![forbid(unsafe_code)]

use super::{
    cutover_orchestrator::{CutoverOrchestrator, Phase, Step, StepKey, StepReceipt},
    delta_checkpoint::{
        Cursor, DeltaCheckpoint, Progress, Provider, ResumeDecision, Scope, MAX_CHECKPOINT_BYTES,
        MAX_CURSOR_BYTES, MAX_ID_BYTES,
    },
    parity_diff_report::{self, Finding, Inventory},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_MAILBOXES: usize = 10_000;
pub const MAX_FOLDERS: usize = 65_536;
pub const MAX_SAMPLES_PER_INVENTORY: usize = 65_536;

/// Inclusive batch budgets. A changed mailbox consumes one mailbox allowance
/// as well as each affected object allowance. Missing mailboxes, holds, extra
/// grants, structural changes and digest mismatches cannot be waived.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Thresholds {
    pub mismatched_mailboxes: u64,
    pub items: u64,
    pub attachments: u64,
    pub rules: u64,
    pub permissions: u64,
    pub poison_items: u64,
}

/// Counts after matching by stable identity and content. Unmatched objects on
/// either side consume budget independently, even when the totals agree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectParity {
    pub source: u64,
    pub target: u64,
    pub matched: u64,
}

impl ObjectParity {
    fn differences(self) -> Option<u64> {
        let missing = self.source.checked_sub(self.matched)?;
        let extra = self.target.checked_sub(self.matched)?;
        missing.checked_add(extra)
    }
}

#[derive(Clone, Copy)]
pub struct FolderCheckpoint<'a> {
    pub folder: &'a str,
    pub floor: Progress,
    pub encoded: &'a str,
    pub cursor: Cursor<'a>,
    pub committed_at: u64,
    pub more_changes: bool,
}

#[derive(Clone, Copy)]
pub struct MailboxEvidence<'a> {
    pub mailbox: &'a str,
    pub folders: &'a [FolderCheckpoint<'a>],
    pub matched_items: u64,
    pub attachments: ObjectParity,
    pub rules: ObjectParity,
    /// Grants matched by trustee, scope and rights, including inheritance.
    pub matched_permissions: u64,
    /// Unresolved quarantines, counted independently of item parity.
    pub poison_items: u64,
}

pub struct BatchEvidence<'a> {
    pub step: StepKey,
    pub tenant: &'a str,
    pub source: &'a Inventory,
    pub target: &'a Inventory,
    /// Same opaque mailbox keys as both inventories.
    pub mailboxes: &'a BTreeMap<u64, MailboxEvidence<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum VerificationTier {
    Static,
    LiveLab,
}

/// Supply a trusted check of the current live SE CU1 receipt, including its
/// binding to the batch, attempt, complete mailbox/folder set and evidence.
/// An absent or rejected receipt always leaves the gate at the static tier.
pub enum Verification<'a> {
    Static,
    LiveLab(&'a dyn Fn(&BatchEvidence<'_>, u64) -> bool),
}

pub struct ReadinessGate<'a> {
    pub thresholds: Thresholds,
    /// Inclusive. Zero requires a commit in the current second.
    pub max_checkpoint_age_seconds: u32,
    pub verification: Verification<'a>,
}

impl Default for ReadinessGate<'_> {
    fn default() -> Self {
        Self {
            thresholds: Thresholds::default(),
            max_checkpoint_age_seconds: 300,
            verification: Verification::Static,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Blocker {
    WrongStep,
    EvidenceLimit,
    InvalidParity,
    MailboxCoverage,
    MailboxParity,
    ItemParity,
    AttachmentParity,
    RuleParity,
    PermissionParity,
    HoldOrGrantViolation,
    StructuralMismatch,
    DigestMismatch,
    CheckpointCoverage,
    InvalidCheckpoint,
    StaleCheckpoint,
    PendingChanges,
    PoisonItems,
    LiveProofRequired,
    TransitionRejected,
}

/// Only fixed labels leave the gate. The registry ceiling for EXSE-CU1-ONPREM
/// remains experimental even when the current batch has live evidence.
#[must_use]
#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessReport {
    verification_tier: VerificationTier,
    claim_maximum: &'static str,
    mx_cutover_allowed: bool,
    autodiscover_cutover_allowed: bool,
    blockers: BTreeSet<Blocker>,
}

impl ReadinessReport {
    fn new(verification_tier: VerificationTier, blockers: BTreeSet<Blocker>) -> Self {
        let allowed = blockers.is_empty() && verification_tier == VerificationTier::LiveLab;
        Self {
            verification_tier,
            claim_maximum: "experimental",
            mx_cutover_allowed: allowed,
            autodiscover_cutover_allowed: allowed,
            blockers,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.mx_cutover_allowed && self.autodiscover_cutover_allowed
    }

    pub fn blockers(&self) -> &BTreeSet<Blocker> {
        &self.blockers
    }

    pub fn verification_tier(&self) -> VerificationTier {
        self.verification_tier
    }

    pub fn claim_maximum(&self) -> &'static str {
        self.claim_maximum
    }
}

impl ReadinessGate<'_> {
    pub fn evaluate(
        &self,
        batch: &CutoverOrchestrator,
        evidence: &BatchEvidence<'_>,
        now: u64,
    ) -> ReadinessReport {
        let mut blockers = BTreeSet::new();
        let current = evidence.step == batch.current() && evidence.step.phase == Phase::FinalSync;
        if !current {
            blockers.insert(Blocker::WrongStep);
        }
        let within_limits = bounded(evidence);
        if !within_limits {
            blockers.insert(Blocker::EvidenceLimit);
        } else {
            check_parity(evidence, self.thresholds, &mut blockers);
            check_checkpoints(
                evidence,
                now,
                self.max_checkpoint_age_seconds,
                &mut blockers,
            );
        }
        let tier = match self.verification {
            Verification::LiveLab(verify) if current && within_limits && verify(evidence, now) => {
                VerificationTier::LiveLab
            }
            _ => {
                blockers.insert(Blocker::LiveProofRequired);
                VerificationTier::Static
            }
        };
        ReadinessReport::new(tier, blockers)
    }

    /// Re-evaluate at the transition. A saved report cannot authorize a later
    /// attempt. Only a successful receipt admits both DNS changes.
    pub fn enter_cutover(
        &self,
        batch: &mut CutoverOrchestrator,
        evidence: &BatchEvidence<'_>,
        now: u64,
    ) -> Result<StepReceipt, ReadinessReport> {
        let report = self.evaluate(batch, evidence, now);
        if !report.is_ready() {
            return Err(report);
        }
        batch
            .apply(evidence.step, Step::AdvanceTo(Phase::Cutover))
            .map_err(|_| {
                ReadinessReport::new(
                    report.verification_tier,
                    BTreeSet::from([Blocker::TransitionRejected]),
                )
            })
    }
}

// Bound both inputs before compare allocates its union or reads sample keys.
fn bounded(evidence: &BatchEvidence<'_>) -> bool {
    if evidence.mailboxes.len() > MAX_MAILBOXES || evidence.tenant.len() > MAX_ID_BYTES {
        return false;
    }
    for inventory in [evidence.source, evidence.target] {
        if inventory.len() > MAX_MAILBOXES {
            return false;
        }
        let mut remaining = MAX_SAMPLES_PER_INVENTORY;
        for snapshot in inventory.values() {
            let Some(left) = remaining.checked_sub(snapshot.samples.len()) else {
                return false;
            };
            remaining = left;
            if snapshot.samples.keys().any(|key| key.len() > MAX_ID_BYTES) {
                return false;
            }
        }
    }
    let mut remaining = MAX_FOLDERS;
    for mailbox in evidence.mailboxes.values() {
        let Some(left) = remaining.checked_sub(mailbox.folders.len()) else {
            return false;
        };
        remaining = left;
        if mailbox.mailbox.len() > MAX_ID_BYTES {
            return false;
        }
        for page in mailbox.folders {
            if page.folder.len() > MAX_ID_BYTES
                || page.encoded.len() > MAX_CHECKPOINT_BYTES
                || matches!(page.cursor, Cursor::Available(raw) if raw.len() > MAX_CURSOR_BYTES)
            {
                return false;
            }
        }
    }
    true
}

fn check_parity(
    evidence: &BatchEvidence<'_>,
    mut budget: Thresholds,
    blockers: &mut BTreeSet<Blocker>,
) {
    for inventory in [evidence.source, evidence.target] {
        if inventory.values().any(|snapshot| {
            (snapshot.counts.items > 0 && snapshot.samples.is_empty())
                || snapshot.samples.keys().any(|key| key.trim().is_empty())
        }) {
            blockers.insert(Blocker::InvalidParity);
        }
    }
    let Ok(report) = parity_diff_report::compare(evidence.source, evidence.target) else {
        blockers.insert(Blocker::InvalidParity);
        return;
    };
    if report.cutover_blocked() {
        blockers.insert(Blocker::HoldOrGrantViolation);
    }
    if report.mailboxes.len() != evidence.mailboxes.len() {
        blockers.insert(Blocker::MailboxCoverage);
    }
    for (key, diff) in report.mailboxes {
        let (Some(source), Some(target), Some(mailbox)) =
            (diff.source, diff.target, evidence.mailboxes.get(&key))
        else {
            blockers.insert(Blocker::MailboxCoverage);
            continue;
        };
        if diff.findings.contains(&Finding::DigestMismatch) {
            blockers.insert(Blocker::DigestMismatch);
        }
        if source.folders != target.folders
            || source.bytes != target.bytes
            || source.holds != target.holds
        {
            blockers.insert(Blocker::StructuralMismatch);
        }
        if target.acl_grants > mailbox.matched_permissions {
            blockers.insert(Blocker::HoldOrGrantViolation);
        }
        let items = ObjectParity {
            source: source.items,
            target: target.items,
            matched: mailbox.matched_items,
        };
        let permissions = ObjectParity {
            source: source.acl_grants,
            target: target.acl_grants,
            matched: mailbox.matched_permissions,
        };
        let mut changed = false;
        for (counts, remaining, reason) in [
            (items, &mut budget.items, Blocker::ItemParity),
            (
                mailbox.attachments,
                &mut budget.attachments,
                Blocker::AttachmentParity,
            ),
            (mailbox.rules, &mut budget.rules, Blocker::RuleParity),
            (
                permissions,
                &mut budget.permissions,
                Blocker::PermissionParity,
            ),
        ] {
            let Some(delta) = counts.differences() else {
                blockers.insert(Blocker::InvalidParity);
                continue;
            };
            changed |= delta != 0;
            charge(remaining, delta, reason, blockers);
        }
        if changed {
            charge(
                &mut budget.mismatched_mailboxes,
                1,
                Blocker::MailboxParity,
                blockers,
            );
        }
        charge(
            &mut budget.poison_items,
            mailbox.poison_items,
            Blocker::PoisonItems,
            blockers,
        );
    }
}

fn charge(remaining: &mut u64, amount: u64, reason: Blocker, blockers: &mut BTreeSet<Blocker>) {
    if let Some(left) = remaining.checked_sub(amount) {
        *remaining = left;
    } else {
        blockers.insert(reason);
    }
}

fn check_checkpoints(
    evidence: &BatchEvidence<'_>,
    now: u64,
    max_age: u32,
    blockers: &mut BTreeSet<Blocker>,
) {
    let mut mailboxes = BTreeSet::new();
    for (key, mailbox) in evidence.mailboxes {
        let expected = evidence.source.get(key).map(|s| s.counts.folders);
        if !mailboxes.insert(mailbox.mailbox)
            || mailbox.folders.is_empty()
            || u64::try_from(mailbox.folders.len()).ok() != expected
        {
            blockers.insert(Blocker::CheckpointCoverage);
        }
        let mut folders = BTreeSet::new();
        for page in mailbox.folders {
            if !folders.insert(page.folder) {
                blockers.insert(Blocker::CheckpointCoverage);
            }
            if page.more_changes {
                blockers.insert(Blocker::PendingChanges);
            }
            if page.committed_at == 0
                || now
                    .checked_sub(page.committed_at)
                    .is_none_or(|age| age > u64::from(max_age))
            {
                blockers.insert(Blocker::StaleCheckpoint);
            }
            let scope = Scope {
                provider: Provider::Ews,
                tenant: evidence.tenant,
                mailbox: mailbox.mailbox,
                folder: page.folder,
            };
            let resume = DeltaCheckpoint::decode(page.encoded, scope, page.floor)
                .and_then(|mut checkpoint| checkpoint.validate_resume(scope, page.cursor));
            if resume != Ok(ResumeDecision::Resume) {
                blockers.insert(Blocker::InvalidCheckpoint);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::parity_diff_report::{Counts, MailboxSnapshot};
    use super::*;
    use Blocker::*;

    const NOW: u64 = 1_000;
    const EWS: Scope<'_> = Scope {
        provider: Provider::Ews,
        tenant: "tenant-one",
        mailbox: "mailbox-one",
        folder: "folder-one",
    };
    const FLOOR: Progress = Progress {
        watermark: 31,
        sequence: 4,
    };
    const STATE: &str = "opaque-state";
    const MATCH: ObjectParity = ObjectParity {
        source: 2,
        target: 2,
        matched: 2,
    };

    fn final_sync() -> CutoverOrchestrator {
        let mut batch = CutoverOrchestrator::new(42);
        for phase in [
            Phase::InitialSync,
            Phase::IncrementalDelta,
            Phase::Freeze,
            Phase::FinalSync,
        ] {
            batch
                .apply(batch.current(), Step::AdvanceTo(phase))
                .unwrap();
        }
        batch
    }

    fn live() -> ReadinessGate<'static> {
        ReadinessGate {
            verification: Verification::LiveLab(&|evidence, now| {
                evidence.step.batch_id == 42 && evidence.step.attempt == 1 && now == NOW
            }),
            ..ReadinessGate::default()
        }
    }

    fn wire(scope: Scope<'_>) -> String {
        DeltaCheckpoint::new(scope, FLOOR, STATE).unwrap().encode()
    }

    fn page(encoded: &str) -> FolderCheckpoint<'_> {
        FolderCheckpoint {
            folder: EWS.folder,
            floor: FLOOR,
            encoded,
            cursor: Cursor::Available(STATE),
            committed_at: 700,
            more_changes: false,
        }
    }

    struct Fixture<'a> {
        source: Inventory,
        target: Inventory,
        mailboxes: BTreeMap<u64, MailboxEvidence<'a>>,
    }

    impl<'a> Fixture<'a> {
        fn new(pages: &'a [FolderCheckpoint<'a>]) -> Self {
            let snapshot = MailboxSnapshot {
                counts: Counts {
                    folders: 1,
                    items: 3,
                    bytes: 500,
                    acl_grants: 2,
                    holds: 1,
                },
                samples: BTreeMap::from([("private-sample".into(), [1; 32])]),
            };
            let source = Inventory::from([(1, snapshot)]);
            let mailbox = MailboxEvidence {
                mailbox: EWS.mailbox,
                folders: pages,
                matched_items: 3,
                attachments: MATCH,
                rules: MATCH,
                matched_permissions: 2,
                poison_items: 0,
            };
            Self {
                target: source.clone(),
                source,
                mailboxes: BTreeMap::from([(1, mailbox)]),
            }
        }

        fn evidence(&self, step: StepKey) -> BatchEvidence<'_> {
            BatchEvidence {
                step,
                tenant: EWS.tenant,
                source: &self.source,
                target: &self.target,
                mailboxes: &self.mailboxes,
            }
        }

        fn denied(&self, gate: &ReadinessGate<'_>, expected: Blocker) {
            let mut batch = final_sync();
            let step = batch.current();
            let report = gate
                .enter_cutover(&mut batch, &self.evidence(step), NOW)
                .unwrap_err();
            assert!(report.blockers().contains(&expected), "{report:?}");
            assert!(!report.mx_cutover_allowed && !report.autodiscover_cutover_allowed);
            assert_eq!(batch.current(), step);
            assert_eq!(batch.receipt(step), None);
            assert!(!batch.mx_flip_confirmed());
        }
    }

    #[test]
    fn static_or_rejected_proof_cannot_release_dns_and_reports_are_redacted() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let data = Fixture::new(&pages);
        let batch = final_sync();
        for verification in [Verification::Static, Verification::LiveLab(&|_, _| false)] {
            let gate = ReadinessGate {
                verification,
                ..ReadinessGate::default()
            };
            data.denied(&gate, LiveProofRequired);
            let report = gate.evaluate(&batch, &data.evidence(batch.current()), NOW);
            assert_eq!(
                serde_json::to_value(report).unwrap(),
                serde_json::json!({
                    "verificationTier": "static",
                    "claimMaximum": "experimental",
                    "mxCutoverAllowed": false,
                    "autodiscoverCutoverAllowed": false,
                    "blockers": ["liveProofRequired"]
                })
            );
        }
    }

    #[test]
    fn verified_final_sync_enters_cutover_once_and_leaves_confirmation_to_caller() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let data = Fixture::new(&pages);
        let mut batch = final_sync();
        let evidence = data.evidence(batch.current());
        let gate = live();
        let report = gate.evaluate(&batch, &evidence, NOW);
        assert!(report.is_ready());
        assert_eq!(report.verification_tier(), VerificationTier::LiveLab);
        assert_eq!(report.claim_maximum(), "experimental");
        let receipt = gate.enter_cutover(&mut batch, &evidence, NOW).unwrap();
        assert_eq!(receipt.resulting_phase, Phase::Cutover);
        assert_eq!(batch.receipt(evidence.step), Some(receipt));
        assert!(!batch.mx_flip_confirmed());
        assert!(gate.enter_cutover(&mut batch, &evidence, NOW).is_err());
        batch.confirm_mx_flip(42).unwrap();
        assert!(batch.mx_flip_confirmed());
    }

    #[test]
    fn checkpoint_can_expire_between_evaluation_and_transition() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let data = Fixture::new(&pages);
        let mut batch = final_sync();
        let evidence = data.evidence(batch.current());
        let gate = ReadinessGate {
            verification: Verification::LiveLab(&|_, _| true),
            max_checkpoint_age_seconds: 30,
            ..ReadinessGate::default()
        };
        assert!(gate.evaluate(&batch, &evidence, 730).is_ready());
        let report = gate.enter_cutover(&mut batch, &evidence, 731).unwrap_err();
        assert_eq!(report.blockers(), &BTreeSet::from([StaleCheckpoint]));
        assert_eq!(batch.current(), evidence.step);
        assert_eq!(batch.receipt(evidence.step), None);
    }

    #[test]
    fn a_previous_pass_cannot_authorize_a_foreign_batch_retry_or_rollback() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let data = Fixture::new(&pages);
        let mut batch = final_sync();
        let step = batch.current();
        let gate = live();
        assert!(gate.evaluate(&batch, &data.evidence(step), NOW).is_ready());
        let foreign = data.evidence(StepKey {
            batch_id: 43,
            ..step
        });
        assert!(gate
            .enter_cutover(&mut batch, &foreign, NOW)
            .unwrap_err()
            .blockers()
            .contains(&WrongStep));
        batch.apply(step, Step::Retry).unwrap();
        assert!(gate
            .enter_cutover(&mut batch, &data.evidence(step), NOW)
            .unwrap_err()
            .blockers()
            .contains(&WrongStep));
        let retry = batch.current();
        assert!(gate
            .enter_cutover(&mut batch, &data.evidence(retry), NOW)
            .unwrap_err()
            .blockers()
            .contains(&LiveProofRequired));
        batch.apply(retry, Step::Rollback(None)).unwrap();
        assert!(gate
            .evaluate(&batch, &data.evidence(batch.current()), NOW)
            .blockers()
            .contains(&WrongStep));
    }

    #[test]
    fn every_budget_is_inclusive_and_independent() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let mut data = Fixture::new(&pages);
        let counts = &mut data.target.get_mut(&1).unwrap().counts;
        counts.items = 2;
        counts.acl_grants = 1;
        let mailbox = data.mailboxes.get_mut(&1).unwrap();
        mailbox.matched_items = 2;
        mailbox.matched_permissions = 1;
        mailbox.attachments.matched = 1; // One missing and one extra.
        mailbox.rules = ObjectParity {
            target: 1,
            matched: 1,
            ..MATCH
        };
        mailbox.poison_items = 1;
        let batch = final_sync();
        let evidence = data.evidence(batch.current());
        let mut gate = live();
        let report = gate.evaluate(&batch, &evidence, NOW);
        assert_eq!(
            report.blockers(),
            &BTreeSet::from([
                MailboxParity,
                ItemParity,
                AttachmentParity,
                RuleParity,
                PermissionParity,
                PoisonItems,
            ])
        );
        let limits = Thresholds {
            mismatched_mailboxes: 1,
            items: 1,
            attachments: 2,
            rules: 1,
            permissions: 1,
            poison_items: 1,
        };
        gate.thresholds = limits;
        assert!(gate.evaluate(&batch, &evidence, NOW).is_ready());
        for (thresholds, reason) in [
            (
                Thresholds {
                    mismatched_mailboxes: 0,
                    ..limits
                },
                MailboxParity,
            ),
            (Thresholds { items: 0, ..limits }, ItemParity),
            (
                Thresholds {
                    attachments: 1,
                    ..limits
                },
                AttachmentParity,
            ),
            (Thresholds { rules: 0, ..limits }, RuleParity),
            (
                Thresholds {
                    permissions: 0,
                    ..limits
                },
                PermissionParity,
            ),
            (
                Thresholds {
                    poison_items: 0,
                    ..limits
                },
                PoisonItems,
            ),
        ] {
            gate.thresholds = thresholds;
            data.denied(&gate, reason);
        }
    }

    #[test]
    fn equal_batch_counts_do_not_cancel_and_poison_budget_cannot_wrap() {
        let first = wire(EWS);
        let second = wire(Scope {
            mailbox: "mailbox-two",
            ..EWS
        });
        let pages = [page(&first)];
        let other_pages = [page(&second)];
        let mut data = Fixture::new(&pages);
        data.source.insert(2, data.source[&1].clone());
        data.target.insert(2, data.target[&1].clone());
        data.mailboxes.insert(
            2,
            MailboxEvidence {
                mailbox: "mailbox-two",
                folders: &other_pages,
                ..data.mailboxes[&1]
            },
        );
        data.target.get_mut(&1).unwrap().counts.items = 2;
        data.target.get_mut(&2).unwrap().counts.items = 4;
        data.mailboxes.get_mut(&1).unwrap().matched_items = 2;
        let mut gate = live();
        gate.thresholds.mismatched_mailboxes = 1;
        gate.thresholds.items = 1;
        data.denied(&gate, MailboxParity);
        data.denied(&gate, ItemParity);
        gate.thresholds.mismatched_mailboxes = 2;
        gate.thresholds.items = 2;
        gate.thresholds.poison_items = u64::MAX;
        data.mailboxes.get_mut(&1).unwrap().poison_items = u64::MAX;
        data.mailboxes.get_mut(&2).unwrap().poison_items = 1;
        data.denied(&gate, PoisonItems);
        data.source.get_mut(&1).unwrap().counts.bytes = u64::MAX;
        data.denied(&gate, InvalidParity);
    }

    #[test]
    fn thresholds_never_waive_holds_unmatched_grants_structural_or_digest_changes() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let mut gate = live();
        gate.thresholds.permissions = 10;
        gate.thresholds.mismatched_mailboxes = 1;
        let mut data = Fixture::new(&pages);
        data.mailboxes.get_mut(&1).unwrap().matched_permissions = 1;
        data.denied(&gate, HoldOrGrantViolation);
        let mut data = Fixture::new(&pages);
        data.target.get_mut(&1).unwrap().counts.holds = 0;
        data.denied(&gate, HoldOrGrantViolation);
        let mut data = Fixture::new(&pages);
        data.target.get_mut(&1).unwrap().counts.bytes = 501;
        data.denied(&gate, StructuralMismatch);
        let mut data = Fixture::new(&pages);
        data.target
            .get_mut(&1)
            .unwrap()
            .samples
            .insert("private-sample".into(), [2; 32]);
        data.denied(&gate, DigestMismatch);
    }

    #[test]
    fn checkpoint_requires_fresh_final_page_correct_scope_progress_and_cursor() {
        let encoded = wire(EWS);
        let mut expired = DeltaCheckpoint::new(EWS, FLOOR, STATE).unwrap();
        expired.validate_resume(EWS, Cursor::ExpiredToken).unwrap();
        let expired = expired.encode();
        let gate = live();
        let valid = page(&encoded);
        for bad in [
            page(&expired),
            page("malformed"),
            FolderCheckpoint {
                folder: "other",
                ..valid
            },
            FolderCheckpoint {
                floor: Progress {
                    sequence: 5,
                    ..FLOOR
                },
                ..valid
            },
            FolderCheckpoint {
                cursor: Cursor::ExpiredToken,
                ..valid
            },
            FolderCheckpoint {
                cursor: Cursor::Available("other"),
                ..valid
            },
        ] {
            Fixture::new(&[bad]).denied(&gate, InvalidCheckpoint);
        }
        for committed_at in [0, 699, 1001, u64::MAX] {
            Fixture::new(&[FolderCheckpoint {
                committed_at,
                ..valid
            }])
            .denied(&gate, StaleCheckpoint);
        }
        Fixture::new(&[FolderCheckpoint {
            more_changes: true,
            ..valid
        }])
        .denied(&gate, PendingChanges);
        Fixture::new(&[]).denied(&gate, CheckpointCoverage);
        let duplicate = [valid, valid];
        let mut data = Fixture::new(&duplicate);
        data.source.get_mut(&1).unwrap().counts.folders = 2;
        data.target.get_mut(&1).unwrap().counts.folders = 2;
        data.denied(&gate, CheckpointCoverage);
    }

    #[test]
    fn incomplete_impossible_or_oversized_evidence_fails_closed() {
        let encoded = wire(EWS);
        let pages = [page(&encoded)];
        let gate = live();
        let mut data = Fixture::new(&pages);
        data.mailboxes.get_mut(&1).unwrap().rules.matched = 3;
        data.denied(&gate, InvalidParity);
        data.mailboxes.get_mut(&1).unwrap().rules = ObjectParity {
            source: u64::MAX,
            target: 1,
            matched: 0,
        };
        data.denied(&gate, InvalidParity);
        data.mailboxes.clear();
        data.denied(&gate, MailboxCoverage);
        let mut data = Fixture::new(&pages);
        data.target.clear();
        data.denied(&gate, MailboxCoverage);
        data.source.clear();
        data.denied(&gate, InvalidParity);
        let mut data = Fixture::new(&pages);
        data.source.get_mut(&1).unwrap().samples.clear();
        data.denied(&gate, InvalidParity);
        data.target
            .get_mut(&1)
            .unwrap()
            .samples
            .insert("x".repeat(MAX_ID_BYTES + 1), [0; 32]);
        data.denied(&gate, EvidenceLimit);
    }
}
