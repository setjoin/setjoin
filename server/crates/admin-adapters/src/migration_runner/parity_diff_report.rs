//! Offline Exchange SE CU1 to Setjoin verification for one migration batch.
//! The caller maps both inventories to the same opaque mailbox keys and hashes
//! the same sample representation on each side. Equal ACL and hold counts
//! cannot establish the identities of grantees or the policies in force.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub folders: u64,
    pub items: u64,
    pub bytes: u64,
    pub acl_grants: u64,
    pub holds: u64,
}

#[derive(Clone, Default)]
pub struct MailboxSnapshot {
    pub counts: Counts,
    /// Stable sample key to raw SHA-256 digest. Neither leaves the comparison.
    pub samples: BTreeMap<String, [u8; 32]>,
}

pub type Inventory = BTreeMap<u64, MailboxSnapshot>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Matched,
    CountMismatch,
    DigestMismatch,
    MissingHold,
    UnexpectedGrant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailboxDiff {
    pub source: Option<Counts>,
    pub target: Option<Counts>,
    /// Each finding occurs at most once. Matched always stands alone.
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportError {
    EmptyBatch,
    TotalOverflow,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub counts: Counts,
    pub samples: u64,
}

impl Totals {
    fn from_inventory(inventory: &Inventory) -> Result<Self, ReportError> {
        let mut total = Self::default();
        for snapshot in inventory.values() {
            let add = |a: u64, b| a.checked_add(b).ok_or(ReportError::TotalOverflow);
            let counts = snapshot.counts;
            let sum = &mut total.counts;
            sum.folders = add(sum.folders, counts.folders)?;
            sum.items = add(sum.items, counts.items)?;
            sum.bytes = add(sum.bytes, counts.bytes)?;
            sum.acl_grants = add(sum.acl_grants, counts.acl_grants)?;
            sum.holds = add(sum.holds, counts.holds)?;
            let samples =
                u64::try_from(snapshot.samples.len()).map_err(|_| ReportError::TotalOverflow)?;
            total.samples = add(total.samples, samples)?;
        }
        Ok(total)
    }
}

impl fmt::Display for Totals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = self.counts;
        write!(
            f,
            "folders={} items={} bytes={} acl_grants={} holds={} samples={}",
            c.folders, c.items, c.bytes, c.acl_grants, c.holds, self.samples
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParityReport {
    pub source_totals: Totals,
    pub target_totals: Totals,
    pub mailboxes: BTreeMap<u64, MailboxDiff>,
}

impl ParityReport {
    pub fn affected_mailboxes(&self, finding: Finding) -> usize {
        self.mailboxes
            .values()
            .filter(|diff| diff.findings.contains(&finding))
            .count()
    }

    pub fn cutover_blocked(&self) -> bool {
        self.mailboxes.values().any(|diff| {
            diff.findings.contains(&Finding::MissingHold)
                || diff.findings.contains(&Finding::UnexpectedGrant)
        })
    }

    /// Only fixed labels and aggregates. Finding counts can overlap.
    pub fn sign_off_summary(&self) -> String {
        format!(
            "Exchange SE CU1 source {}\nSetjoin target {}\n\
             mailboxes={} Matched={} CountMismatch={} DigestMismatch={} \
             MissingHold={} UnexpectedGrant={} cutover_blocked={}",
            self.source_totals,
            self.target_totals,
            self.mailboxes.len(),
            self.affected_mailboxes(Finding::Matched),
            self.affected_mailboxes(Finding::CountMismatch),
            self.affected_mailboxes(Finding::DigestMismatch),
            self.affected_mailboxes(Finding::MissingHold),
            self.affected_mailboxes(Finding::UnexpectedGrant),
            self.cutover_blocked(),
        )
    }
}

/// Compare the union of mailbox keys so an absent mailbox cannot match an
/// empty one. Reject empty evidence and overflowing totals before sign-off.
pub fn compare(source: &Inventory, target: &Inventory) -> Result<ParityReport, ReportError> {
    if source.is_empty() && target.is_empty() {
        return Err(ReportError::EmptyBatch);
    }
    let source_totals = Totals::from_inventory(source)?;
    let target_totals = Totals::from_inventory(target)?;
    let mut mailboxes = BTreeMap::new();
    for (&key, snapshot) in source {
        mailboxes.insert(key, compare_mailbox(Some(snapshot), target.get(&key)));
    }
    for (&key, snapshot) in target {
        mailboxes
            .entry(key)
            .or_insert_with(|| compare_mailbox(None, Some(snapshot)));
    }
    Ok(ParityReport {
        source_totals,
        target_totals,
        mailboxes,
    })
}

fn compare_mailbox(
    source: Option<&MailboxSnapshot>,
    target: Option<&MailboxSnapshot>,
) -> MailboxDiff {
    let empty = MailboxSnapshot::default();
    let before = source.unwrap_or(&empty);
    let after = target.unwrap_or(&empty);
    let (a, b) = (before.counts, after.counts);
    let mut findings = Vec::new();
    if source.is_none()
        || target.is_none()
        || a.folders != b.folders
        || a.items != b.items
        || a.bytes != b.bytes
        || a.acl_grants > b.acl_grants
        || a.holds < b.holds
    {
        findings.push(Finding::CountMismatch);
    }
    if before.samples != after.samples {
        findings.push(Finding::DigestMismatch);
    }
    if a.holds > b.holds {
        findings.push(Finding::MissingHold);
    }
    if a.acl_grants < b.acl_grants {
        findings.push(Finding::UnexpectedGrant);
    }
    if findings.is_empty() {
        findings.push(Finding::Matched);
    }
    MailboxDiff {
        source: source.map(|s| s.counts),
        target: target.map(|s| s.counts),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Finding::*;

    fn snapshot() -> MailboxSnapshot {
        MailboxSnapshot {
            counts: Counts {
                folders: 2,
                items: 10,
                bytes: 500,
                acl_grants: 3,
                holds: 1,
            },
            samples: BTreeMap::from([("first".into(), [1; 32]), ("second".into(), [2; 32])]),
        }
    }

    #[test]
    fn matching_samples_and_mailboxes_are_order_independent() -> Result<(), ReportError> {
        let source = Inventory::from([(9, snapshot()), (2, snapshot())]);
        let mut reordered = snapshot();
        reordered.samples = reordered.samples.into_iter().rev().collect();
        let target = Inventory::from([(2, reordered), (9, snapshot())]);
        let report = compare(&source, &target)?;
        assert_eq!(report, compare(&target, &source)?);
        assert_eq!(report.mailboxes.keys().copied().collect::<Vec<_>>(), [2, 9]);
        assert_eq!(report.affected_mailboxes(Matched), 2);
        assert_eq!(report.source_totals, report.target_totals);
        assert!(!report.cutover_blocked());
        Ok(())
    }

    #[test]
    fn ordinary_count_differences_are_independent_of_blockers() -> Result<(), ReportError> {
        let original = snapshot().counts;
        let source = Inventory::from([(1, snapshot())]);
        for counts in [
            Counts {
                folders: 1,
                ..original
            },
            Counts {
                items: 11,
                ..original
            },
            Counts {
                bytes: 499,
                ..original
            },
            Counts {
                acl_grants: 2,
                ..original
            },
            Counts {
                holds: 2,
                ..original
            },
        ] {
            let target = Inventory::from([(
                1,
                MailboxSnapshot {
                    counts,
                    ..snapshot()
                },
            )]);
            let report = compare(&source, &target)?;
            assert_eq!(report.affected_mailboxes(CountMismatch), 1);
            assert_eq!(report.affected_mailboxes(Matched), 0);
            assert!(!report.cutover_blocked());
        }
        Ok(())
    }

    #[test]
    fn either_blocker_survives_equal_batch_totals() -> Result<(), ReportError> {
        let mut unheld = snapshot();
        unheld.counts.holds = 0;
        let mut extra_grant = snapshot();
        extra_grant.counts.acl_grants = 4;
        for (changed, blocker) in [(unheld, MissingHold), (extra_grant, UnexpectedGrant)] {
            let source = Inventory::from([(1, snapshot()), (2, changed.clone())]);
            let target = Inventory::from([(1, changed), (2, snapshot())]);
            let report = compare(&source, &target)?;
            assert_eq!(report.source_totals, report.target_totals);
            assert_eq!(report.affected_mailboxes(blocker), 1);
            assert_eq!(report.affected_mailboxes(CountMismatch), 1);
            assert!(report.cutover_blocked());
        }
        Ok(())
    }

    #[test]
    fn samples_must_match_by_key_and_digest() -> Result<(), ReportError> {
        let source = Inventory::from([(1, snapshot())]);
        for samples in [
            BTreeMap::from([("first".into(), [2; 32]), ("second".into(), [1; 32])]),
            BTreeMap::from([("first".into(), [1; 32])]),
            BTreeMap::new(),
        ] {
            let target = Inventory::from([(
                1,
                MailboxSnapshot {
                    samples,
                    ..snapshot()
                },
            )]);
            for report in [compare(&source, &target)?, compare(&target, &source)?] {
                assert_eq!(report.affected_mailboxes(DigestMismatch), 1);
                assert_eq!(report.affected_mailboxes(Matched), 0);
                assert!(!report.cutover_blocked());
            }
        }
        Ok(())
    }

    #[test]
    fn absent_mailboxes_are_distinct_from_empty_ones() -> Result<(), ReportError> {
        let source = Inventory::from([(1, snapshot()), (3, MailboxSnapshot::default())]);
        let target = Inventory::from([(2, snapshot())]);
        let report = compare(&source, &target)?;
        assert_eq!(report.affected_mailboxes(CountMismatch), 3);
        assert_eq!(report.affected_mailboxes(DigestMismatch), 2);
        assert_eq!(report.affected_mailboxes(MissingHold), 1);
        assert_eq!(report.affected_mailboxes(UnexpectedGrant), 1);
        assert!(report.cutover_blocked());
        assert_eq!(
            report.mailboxes.get(&3),
            Some(&MailboxDiff {
                source: Some(Counts::default()),
                target: None,
                findings: vec![CountMismatch],
            })
        );
        Ok(())
    }

    #[test]
    fn sign_off_includes_all_findings_and_only_aggregates() -> Result<(), ReportError> {
        let mut before = snapshot();
        before.samples.insert(
            "private@example.invalid\nSubject: private subject\nprivate body".into(),
            [0xab; 32],
        );
        let mut after = snapshot();
        after.counts.items = 9;
        after.counts.acl_grants = 5;
        after.counts.holds = 0;
        let source = Inventory::from([(123456, before), (987654, snapshot())]);
        let target = Inventory::from([(987654, snapshot()), (123456, after)]);
        let report = compare(&source, &target)?;
        assert_eq!(
            report.sign_off_summary(),
            "Exchange SE CU1 source folders=4 items=20 bytes=1000 acl_grants=6 holds=2 samples=5\n\
             Setjoin target folders=4 items=19 bytes=1000 acl_grants=8 holds=1 samples=4\n\
             mailboxes=2 Matched=1 CountMismatch=1 DigestMismatch=1 \
             MissingHold=1 UnexpectedGrant=1 cutover_blocked=true"
        );
        Ok(())
    }

    #[test]
    fn empty_evidence_and_overflow_cannot_produce_a_summary() -> Result<(), ReportError> {
        let empty = Inventory::new();
        assert_eq!(compare(&empty, &empty), Err(ReportError::EmptyBatch));
        let mut large = snapshot();
        large.counts.bytes = u64::MAX;
        let mut inventory = Inventory::from([(1, large)]);
        assert_eq!(
            compare(&inventory, &empty)?.source_totals.counts.bytes,
            u64::MAX
        );
        inventory.insert(2, snapshot());
        assert_eq!(compare(&inventory, &empty), Err(ReportError::TotalOverflow));
        assert_eq!(compare(&empty, &inventory), Err(ReportError::TotalOverflow));
        Ok(())
    }
}
