//! In-memory receive-pack decisions for one authenticated Drive grant.
//! The caller supplies live observations and policy from the same repository
//! snapshot. An approval records intent only. Recheck access, policy and the
//! expected tip at the authoritative ref write and persist its audit atomically.
#![forbid(unsafe_code)]

use crate::git_repo_engine::Fence;
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use crate::git_version_graph::{Oid, VersionGraph};
use crate::sync_conflict_policy::{Access, ConflictError, SyncConflictPolicy};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};

pub const MAX_ENTRIES: usize = 4096;
pub const MAX_DEVICES: usize = 1024;

/// Trusted, exact-ref policy. The wire request cannot supply these fields.
pub struct RefPolicy<'a> {
    pub name: &'a str,
    pub protection: Protection,
    pub compliance_pinned: bool,
}

#[derive(Clone, Copy)]
pub enum Protection {
    ProtectedBranch,
    UnprotectedBranch,
    /// Tags are absent from VersionGraph. Supply the live tag tip and the
    /// object whose signature, embedded tag name and target were verified
    /// for this ref. Only a verified creation is supported.
    SignedTag {
        current: Option<Oid>,
        verified: Option<Oid>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    CreateBranch,
    FastForward,
    ForcePush,
    DeleteBranch,
    CreateSignedTag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    InvalidCapacity,
    AllocationFailed,
    AllPinned,
    SequenceExhausted,
    DeviceLimit,
    Access(ConflictError),
    Revoked,
    InvalidRef,
    PolicyMismatch,
    InvalidOid,
    NoChange,
    StaleTip,
    UnknownCommit,
    NonFastForward,
    ProtectedDeletion,
    ImmutableTag,
    UnverifiedTag,
}

/// No raw ref names, device IDs, identities, messages or signature material.
/// The digest identifies the full ref, including its namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEntry {
    pub sequence: u64,
    pub at_unix_secs: u64,
    pub evidence: RefEvidence,
    pub decision: Result<Change, AuditError>,
    pub compliance_pinned: bool,
}

/// Leave unvalidated fields absent, including all ref data on a failed fence.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RefEvidence {
    pub ref_digest: Option<[u8; 32]>,
    /// None for tags or attempts rejected before checking a branch policy.
    pub protected_branch: Option<bool>,
    pub old: Option<Oid>,
    pub new: Option<Oid>,
}

pub struct ReflogAudit {
    entries: VecDeque<AuditEntry>,
    capacity: usize,
    sequence: u64,
    // SyncConflictPolicy owns the high-water marks, including late revocations.
    // Only accepted observations reach the live fence projection.
    access: SyncConflictPolicy,
    grant: Access,
    devices: BTreeMap<i64, Access>,
}

impl ReflogAudit {
    pub fn new(capacity: usize, grant: Access) -> Result<Self, AuditError> {
        if !(1..=MAX_ENTRIES).contains(&capacity) {
            return Err(AuditError::InvalidCapacity);
        }
        let mut entries = VecDeque::new();
        entries
            .try_reserve_exact(capacity)
            .map_err(|_| AuditError::AllocationFailed)?;
        Ok(Self {
            entries,
            capacity,
            sequence: 0,
            access: SyncConflictPolicy::new(grant),
            grant,
            devices: BTreeMap::new(),
        })
    }

    pub fn observe_grant(&mut self, grant: Access) -> Result<(), AuditError> {
        self.access
            .observe_grant(grant)
            .map_err(AuditError::Access)?;
        self.grant = grant;
        Ok(())
    }

    pub fn observe_device(&mut self, id: i64, access: Access) -> Result<(), AuditError> {
        if self.devices.len() >= MAX_DEVICES && !self.devices.contains_key(&id) {
            return Err(AuditError::DeviceLimit);
        }
        self.access
            .observe_device(id, access)
            .map_err(AuditError::Access)?;
        self.devices.insert(id, access);
        Ok(())
    }

    fn check(&self, fence: Fence) -> Result<(), AuditError> {
        let Access::Active(grant) = self.grant else {
            return Err(AuditError::Revoked);
        };
        if fence.device_id <= 0 {
            return Err(AuditError::Access(ConflictError::InvalidId));
        }
        let Access::Active(device) = self
            .devices
            .get(&fence.device_id)
            .ok_or(AuditError::Access(ConflictError::UnknownDevice))?
        else {
            return Err(AuditError::Revoked);
        };
        if grant != fence.grant_epoch || *device != fence.device_epoch {
            return Err(AuditError::Access(ConflictError::EpochMismatch));
        }
        Ok(())
    }

    /// Oldest first. Sequence numbers never change when retention leaves gaps.
    pub fn entries(
        &self,
        fence: Fence,
    ) -> Result<impl ExactSizeIterator<Item = &AuditEntry>, AuditError> {
        self.check(fence)?;
        Ok(self.entries.iter())
    }

    /// Record one approval or refusal. An unavailable audit slot blocks both
    /// outcomes without changing the sequence or removing any evidence.
    pub fn evaluate(
        &mut self,
        fence: Fence,
        graph: &VersionGraph,
        update: &RefUpdate<'_>,
        policy: &RefPolicy<'_>,
        at_unix_secs: u64,
    ) -> Result<Change, AuditError> {
        let access = self.check(fence);
        let (sequence, evict) = self
            .next_slot()
            .map_err(|error| access.err().unwrap_or(error))?;
        let mut evidence = RefEvidence::default();
        let decision = access.and_then(|()| evidence.assess(graph, update, policy));
        if let Some(index) = evict {
            self.entries.remove(index).ok_or(AuditError::AllPinned)?;
        }
        self.entries.push_back(AuditEntry {
            sequence,
            at_unix_secs,
            evidence,
            decision,
            compliance_pinned: policy.compliance_pinned && evidence.ref_digest.is_some(),
        });
        self.sequence = sequence;
        decision
    }

    fn next_slot(&self) -> Result<(u64, Option<usize>), AuditError> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(AuditError::SequenceExhausted)?;
        let evict = if self.entries.len() == self.capacity {
            Some(
                self.entries
                    .iter()
                    .position(|e| !e.compliance_pinned)
                    .ok_or(AuditError::AllPinned)?,
            )
        } else {
            None
        };
        Ok((sequence, evict))
    }
}

impl RefEvidence {
    fn assess(
        &mut self,
        graph: &VersionGraph,
        update: &RefUpdate<'_>,
        policy: &RefPolicy<'_>,
    ) -> Result<Change, AuditError> {
        validate_ref_name(update.name).map_err(|_| AuditError::InvalidRef)?;
        if update.name != policy.name {
            return Err(AuditError::PolicyMismatch);
        }
        match policy.protection {
            Protection::SignedTag { current, verified } => {
                if !update.name.starts_with("refs/tags/") {
                    return Err(AuditError::PolicyMismatch);
                }
                self.record_update(update)?;
                if current.is_some() || self.old.is_some() || self.new.is_none() {
                    return Err(AuditError::ImmutableTag);
                }
                if self.new != verified {
                    return Err(AuditError::UnverifiedTag);
                }
                Ok(Change::CreateSignedTag)
            }
            Protection::ProtectedBranch | Protection::UnprotectedBranch => {
                let branch = update
                    .name
                    .strip_prefix("refs/heads/")
                    .ok_or(AuditError::PolicyMismatch)?;
                if matches!(branch, "HEAD" | "@") || branch.starts_with("refs/") {
                    return Err(AuditError::InvalidRef);
                }
                self.record_update(update)?;
                let protected = matches!(policy.protection, Protection::ProtectedBranch);
                self.protected_branch = Some(protected);
                decide_branch(graph, branch, protected, self.old, self.new)
            }
        }
    }

    // A digest admits the policy pin even if the update itself is refused.
    // Record it only after the ref and its policy namespace have matched.
    fn record_update(&mut self, update: &RefUpdate<'_>) -> Result<(), AuditError> {
        self.ref_digest = Some(Sha256::digest(update.name.as_bytes()).into());
        (self.old, self.new) = (
            update.old.map(parse_oid).transpose()?,
            update.new.map(parse_oid).transpose()?,
        );
        Ok(())
    }
}

// A parsed receive-pack update expresses absence as None. Never reinterpret
// a manually supplied zero, short ID, uppercase hex or signed digit as valid.
fn parse_oid(text: &str) -> Result<Oid, AuditError> {
    let hex: &[u8; 64] = text
        .as_bytes()
        .try_into()
        .map_err(|_| AuditError::InvalidOid)?;
    if !hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || hex == &[b'0'; 64] {
        return Err(AuditError::InvalidOid);
    }
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(hex.as_chunks::<2>().0) {
        let digits = std::str::from_utf8(pair).map_err(|_| AuditError::InvalidOid)?;
        *byte = u8::from_str_radix(digits, 16).map_err(|_| AuditError::InvalidOid)?;
    }
    Ok(Oid(bytes))
}

fn decide_branch(
    graph: &VersionGraph,
    branch: &str,
    protected: bool,
    old: Option<Oid>,
    new: Option<Oid>,
) -> Result<Change, AuditError> {
    if old == new {
        return Err(AuditError::NoChange);
    }
    if graph.branch(branch) != old {
        return Err(AuditError::StaleTip);
    }
    let Some(tip) = new else {
        return if protected {
            Err(AuditError::ProtectedDeletion)
        } else {
            Ok(Change::DeleteBranch)
        };
    };
    let Some(previous) = old else {
        graph.commit(tip).map_err(|_| AuditError::UnknownCommit)?;
        return Ok(Change::CreateBranch);
    };
    if graph
        .lca(previous, tip)
        .map_err(|_| AuditError::UnknownCommit)?
        == Some(previous)
    {
        Ok(Change::FastForward)
    } else if protected {
        Err(AuditError::NonFastForward)
    } else {
        Ok(Change::ForcePush)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_smart_http::{encode_pkt_line, parse_push, ObjectFormat, PktLine};
    use crate::git_version_graph::{Commit, FileTree, GraphError};
    use Access::{Active, Revoked};
    use Protection::{ProtectedBranch, SignedTag, UnprotectedBranch};

    const FENCE: Fence = Fence {
        device_id: 3,
        device_epoch: 5,
        grant_epoch: 8,
    };
    const MAIN: RefPolicy<'static> = RefPolicy {
        name: "refs/heads/main",
        protection: ProtectedBranch,
        compliance_pinned: false,
    };
    const PINNED: RefPolicy<'static> = RefPolicy {
        compliance_pinned: true,
        ..MAIN
    };

    fn ledger(capacity: usize) -> Result<ReflogAudit, AuditError> {
        let mut log = ReflogAudit::new(capacity, Active(FENCE.grant_epoch))?;
        log.observe_device(FENCE.device_id, Active(FENCE.device_epoch))?;
        Ok(log)
    }

    fn commit(graph: &mut VersionGraph, parents: &[Oid], message: &str) -> Result<Oid, GraphError> {
        graph.insert(Commit {
            tree: FileTree::default().oid(),
            parents: parents.to_vec(),
            name: "Author".into(),
            email: "author@example.invalid".into(),
            timestamp: 1,
            message: message.into(),
        })
    }

    fn branch<'a>(old: Option<&'a str>, new: Option<&'a str>) -> RefUpdate<'a> {
        RefUpdate {
            name: MAIN.name,
            old,
            new,
        }
    }

    fn assert_unpinned_refusal(log: &ReflogAudit) {
        let entry = log.entries(FENCE).unwrap().last().unwrap();
        assert!(entry.decision.is_err());
        assert_eq!(entry.evidence, RefEvidence::default());
        assert!(!entry.compliance_pinned);
    }

    #[test]
    fn protected_branch_checks_real_ancestry_and_live_tip() {
        let mut graph = VersionGraph::default();
        let base = commit(&mut graph, &[], "root").unwrap();
        let left = commit(&mut graph, &[base], "left").unwrap();
        let right = commit(&mut graph, &[base], "right").unwrap();
        let merged = commit(&mut graph, &[right, left], "merged").unwrap();
        let [a, b, c, d] = [base, left, right, merged].map(|id| id.to_string());
        let mut log = ledger(12).unwrap();
        assert_eq!(
            log.evaluate(FENCE, &graph, &branch(None, Some(&b)), &MAIN, 1),
            Ok(Change::CreateBranch)
        );
        graph.update_branch("main", None, left).unwrap();
        for (old, new, result) in [
            (None, Some(&d), Err(AuditError::StaleTip)),
            (Some(&a), Some(&d), Err(AuditError::StaleTip)),
            (Some(&b), Some(&b), Err(AuditError::NoChange)),
            (Some(&b), Some(&a), Err(AuditError::NonFastForward)),
            (Some(&b), Some(&c), Err(AuditError::NonFastForward)),
            (Some(&b), None, Err(AuditError::ProtectedDeletion)),
            (Some(&b), Some(&d), Ok(Change::FastForward)),
        ] {
            let update = branch(old.map(String::as_str), new.map(String::as_str));
            assert_eq!(log.evaluate(FENCE, &graph, &update, &MAIN, 2), result);
            assert_eq!(log.entries(FENCE).unwrap().last().unwrap().decision, result);
        }
        let open = RefPolicy {
            protection: UnprotectedBranch,
            ..MAIN
        };
        let update = branch(Some(&b), Some(&c));
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &open, 3),
            Ok(Change::ForcePush)
        );
        assert_eq!(
            log.evaluate(FENCE, &graph, &branch(Some(&b), None), &open, 4),
            Ok(Change::DeleteBranch)
        );
        let unknown = Oid([9; 32]).to_string();
        let update = branch(Some(&b), Some(&unknown));
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &open, 5),
            Err(AuditError::UnknownCommit)
        );
        assert_eq!(graph.branch("main"), Some(left));
    }

    #[test]
    fn wire_deletion_and_replacement_cannot_bypass_signed_tag_policy() {
        let mut log = ledger(2).unwrap();
        let graph = VersionGraph::default();
        let name = "refs/tags/release/v1";
        let tag = Oid([0xab; 32]);
        let other = Oid([0xcd; 32]);
        let zero = "0".repeat(64);
        let tag_id = tag.to_string();
        let other_id = other.to_string();
        for (old, new, current, verified, result) in [
            (&zero, &tag_id, None, None, Err(AuditError::UnverifiedTag)),
            (
                &zero,
                &tag_id,
                None,
                Some(other),
                Err(AuditError::UnverifiedTag),
            ),
            (&zero, &tag_id, None, Some(tag), Ok(Change::CreateSignedTag)),
            (
                &tag_id,
                &zero,
                Some(tag),
                None,
                Err(AuditError::ImmutableTag),
            ),
            (
                &tag_id,
                &other_id,
                Some(tag),
                Some(other),
                Err(AuditError::ImmutableTag),
            ),
            (
                &zero,
                &other_id,
                Some(tag),
                Some(other),
                Err(AuditError::ImmutableTag),
            ),
        ] {
            let policy = RefPolicy {
                name,
                protection: SignedTag { current, verified },
                ..MAIN
            };
            let line = format!("{old} {new} {name}\0object-format=sha256\n");
            let mut body = Vec::new();
            encode_pkt_line(&mut body, PktLine::Data(line.as_bytes())).unwrap();
            encode_pkt_line(&mut body, PktLine::Flush).unwrap();
            let push = parse_push(&body, ObjectFormat::Sha256).unwrap();
            assert_eq!(
                log.evaluate(FENCE, &graph, &push.updates[0], &policy, 1),
                result
            );
        }
    }

    #[test]
    fn direct_updates_cannot_bypass_wire_or_policy_checks() {
        let mut log = ledger(1).unwrap();
        let graph = VersionGraph::default();
        for invalid in [
            String::new(),
            "a".repeat(40),
            "b".repeat(63),
            "c".repeat(65),
            "0".repeat(64),
            "A".repeat(64),
            "g".repeat(64),
            "+1".repeat(32),
            "é".repeat(32),
        ] {
            for update in [branch(None, Some(&invalid)), branch(Some(&invalid), None)] {
                assert_eq!(
                    log.evaluate(FENCE, &graph, &update, &MAIN, 1),
                    Err(AuditError::InvalidOid)
                );
            }
        }
        let oid = "a".repeat(64);
        let update = branch(None, Some(&oid));
        assert_eq!(
            log.evaluate(FENCE, &graph, &branch(None, None), &MAIN, 1),
            Err(AuditError::NoChange)
        );
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &MAIN, 1),
            Err(AuditError::UnknownCommit)
        );
        let wrong = RefPolicy {
            name: "refs/heads/other",
            protection: UnprotectedBranch,
            ..PINNED
        };
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &wrong, 1),
            Err(AuditError::PolicyMismatch)
        );
        assert_unpinned_refusal(&log);
        for name in [
            "refs/heads/../main",
            "refs/heads/HEAD",
            "refs/heads/a.lock",
            "refs/heads/a\n",
            &"x".repeat(4097),
        ] {
            let policy = RefPolicy { name, ..PINNED };
            assert_eq!(
                log.evaluate(FENCE, &graph, &RefUpdate { name, ..update }, &policy, 1),
                Err(AuditError::InvalidRef)
            );
            assert_unpinned_refusal(&log);
        }
        for name in ["main", "refs/tags/main", "refs/remotes/main"] {
            let policy = RefPolicy { name, ..PINNED };
            assert_eq!(
                log.evaluate(FENCE, &graph, &RefUpdate { name, ..update }, &policy, 1),
                Err(AuditError::PolicyMismatch)
            );
            assert_unpinned_refusal(&log);
        }
    }

    #[test]
    fn revoked_device_cannot_pin_the_last_audit_slot() {
        let mut log = ledger(1).unwrap();
        let mut graph = VersionGraph::default();
        let tip = commit(&mut graph, &[], "root").unwrap().to_string();
        let update = branch(None, Some(&tip));
        let revoked = Fence {
            device_id: 4,
            ..FENCE
        };
        log.observe_device(revoked.device_id, Revoked(revoked.device_epoch))
            .unwrap();
        assert_eq!(
            log.evaluate(revoked, &graph, &update, &PINNED, 1),
            Err(AuditError::Revoked)
        );
        assert_unpinned_refusal(&log);
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &PINNED, 2),
            Ok(Change::CreateBranch)
        );
        let approval = log.entries(FENCE).unwrap().next().unwrap();
        assert_eq!(approval.sequence, 2);
        assert!(approval.compliance_pinned);
    }

    #[test]
    fn stale_or_revoked_fences_cannot_read_or_authorize_and_do_not_capture_input() {
        let mut log = ledger(8).unwrap();
        let mut graph = VersionGraph::default();
        let tip = commit(&mut graph, &[], "root").unwrap().to_string();
        let update = branch(None, Some(&tip));
        for (fence, error) in [
            (
                Fence {
                    device_id: 0,
                    ..FENCE
                },
                ConflictError::InvalidId,
            ),
            (
                Fence {
                    device_id: 7,
                    ..FENCE
                },
                ConflictError::UnknownDevice,
            ),
            (
                Fence {
                    device_epoch: 4,
                    ..FENCE
                },
                ConflictError::EpochMismatch,
            ),
            (
                Fence {
                    grant_epoch: 9,
                    ..FENCE
                },
                ConflictError::EpochMismatch,
            ),
        ] {
            assert_eq!(
                log.evaluate(fence, &graph, &update, &PINNED, 1),
                Err(AuditError::Access(error))
            );
            assert_unpinned_refusal(&log);
            assert!(log.entries(fence).is_err());
        }
        log.observe_device(3, Revoked(1)).unwrap();
        assert_eq!(
            log.observe_device(3, Active(5)),
            Err(AuditError::Access(ConflictError::StaleEpoch))
        );
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &MAIN, 1),
            Err(AuditError::Revoked)
        );
        assert!(log.entries(FENCE).is_err());
        log.observe_device(3, Active(6)).unwrap();
        log.observe_grant(Revoked(7)).unwrap();
        assert_eq!(
            log.observe_grant(Active(8)),
            Err(AuditError::Access(ConflictError::StaleEpoch))
        );
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &MAIN, 1),
            Err(AuditError::Revoked)
        );
        log.observe_grant(Active(9)).unwrap();
        let live = Fence {
            device_epoch: 6,
            grant_epoch: 9,
            ..FENCE
        };
        assert!(log
            .entries(live)
            .unwrap()
            .all(|entry| entry.evidence == RefEvidence::default()));
        assert_eq!(
            log.evaluate(live, &graph, &update, &MAIN, 2),
            Ok(Change::CreateBranch)
        );
    }

    #[test]
    fn retained_evidence_is_ordered_redacted_and_never_overwrites_a_pin() {
        let mut log = ledger(3).unwrap();
        let mut graph = VersionGraph::default();
        let tip = commit(&mut graph, &[], "private-message").unwrap();
        let text = tip.to_string();
        let name = "refs/heads/author@example.invalid";
        let update = RefUpdate {
            name,
            old: None,
            new: Some(&text),
        };
        for time in 1..=10 {
            let policy = RefPolicy {
                name,
                compliance_pinned: matches!(time, 1 | 5 | 10),
                ..MAIN
            };
            assert_eq!(
                log.evaluate(FENCE, &graph, &update, &policy, time),
                Ok(Change::CreateBranch)
            );
            if time == 4 {
                assert!(log
                    .entries(FENCE)
                    .unwrap()
                    .map(|e| e.sequence)
                    .eq([1, 3, 4]));
            }
            if time == 9 {
                assert!(log
                    .entries(FENCE)
                    .unwrap()
                    .map(|e| e.sequence)
                    .eq([1, 5, 9]));
            }
        }
        let retained: Vec<_> = log.entries(FENCE).unwrap().copied().collect();
        assert_eq!(
            retained.iter().map(|e| e.sequence).collect::<Vec<_>>(),
            [1, 5, 10]
        );
        for entry in &retained {
            assert_eq!(entry.at_unix_secs, entry.sequence);
            assert_eq!(entry.evidence.new, Some(tip));
            assert_eq!(entry.evidence.protected_branch, Some(true));
            assert_eq!(entry.evidence.ref_digest, Some(Sha256::digest(name).into()));
            assert!(entry.compliance_pinned);
        }
        let debug = format!("{retained:?}");
        for private in [name, "author@example.invalid", "private-message", "Author"] {
            assert!(!debug.contains(private));
        }
        let policy = RefPolicy { name, ..MAIN };
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &policy, 11),
            Err(AuditError::AllPinned)
        );
        log.observe_grant(Revoked(8)).unwrap();
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &policy, 12),
            Err(AuditError::Revoked)
        );
        log.observe_grant(Active(9)).unwrap();
        let live = Fence {
            grant_epoch: 9,
            ..FENCE
        };
        assert!(log.entries(live).unwrap().eq(&retained));
    }

    #[test]
    fn limits_fail_closed_before_eviction() {
        for capacity in [0, MAX_ENTRIES + 1, usize::MAX] {
            assert!(matches!(ledger(capacity), Err(AuditError::InvalidCapacity)));
        }
        let mut log = ledger(1).unwrap();
        let graph = VersionGraph::default();
        let update = branch(None, None);
        log.sequence = u64::MAX - 1;
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &MAIN, 1),
            Err(AuditError::NoChange)
        );
        assert_eq!(
            log.evaluate(FENCE, &graph, &update, &MAIN, 2),
            Err(AuditError::SequenceExhausted)
        );
        assert_eq!(
            log.entries(FENCE).unwrap().next().unwrap().sequence,
            u64::MAX
        );
        for id in 1..=i64::try_from(MAX_DEVICES).unwrap() {
            log.observe_device(id, Active(5)).unwrap();
        }
        assert_eq!(
            log.observe_device(i64::MAX, Active(5)),
            Err(AuditError::DeviceLimit)
        );
        log.observe_device(3, Revoked(5)).unwrap();
        assert!(log.entries(FENCE).is_err());
    }
}
