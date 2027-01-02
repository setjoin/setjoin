//! Offline checkpoints for a complete, decoded PST inventory (#1569).
//! The caller supplies the authorized target, independently measured archive
//! identity and committed destination receipts. Persistence and mailbox writes
//! belong to the caller. Keep the checkpoint digest in trusted storage.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use setjoin_contracts::json::parse_json;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MAX_CHECKPOINT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DETAIL_BYTES: usize = 1024;
pub const MAX_REASON_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub tenant_id: i64,
    pub target_mailbox_id: i64,
    pub source_archive_sha256: [u8; 32],
    pub source_size_bytes: u64,
    /// Version reported by the validated PST header.
    pub format_version: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceItem {
    pub content_sha256: [u8; 32],
    pub size_bytes: u64,
    pub folder_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ItemState {
    Pending,
    Imported { dest_message_id: i64 },
    SkippedDuplicate { existing_dest_message_id: i64 },
    QuarantinedCorrupt { reason_code: String, detail: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub source: SourceItem,
    pub state: ItemState,
}

// Keep deserialization private so callers cannot bypass manifest validation.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    header: Header,
    source_total: u64,
    items: BTreeMap<String, Checkpoint>,
}

#[derive(Debug)]
pub struct Manifest(Snapshot);

/// Includes commits made before a crash that are absent from the checkpoint.
#[derive(Clone, Copy, Debug)]
pub struct MailboxMessage {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub content_sha256: [u8; 32],
    pub dest_message_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeAction {
    Import,
    SkipDuplicate {
        existing_dest_message_id: i64,
    },
    /// Another pending key with this digest goes first. Replan after its outcome.
    Defer,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub imported: u64,
    pub skipped_duplicate: u64,
    pub quarantined_corrupt: u64,
    pub pending: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidHeader,
    HeaderMismatch,
    InvalidItemKey,
    DuplicateItemKey,
    ConflictingDigest,
    InvalidFolderPath,
    InvalidDestination,
    InvalidQuarantine,
    UnknownItem,
    IllegalTransition,
    CountOverflow,
    CountMismatch { source_total: u64, accounted: u64 },
    InvalidCheckpoint,
    CheckpointTooLarge,
    DigestMismatch,
}

impl Counts {
    /// Only pending state values can grow. Size receipts at the widest positive
    /// ID, including a duplicate discovered after losing a delivery reply.
    /// The first excess quarantine is saved before the job stops.
    fn pending_growth(self, bad_item_limit: u32) -> Result<usize, Error> {
        let limit = u64::from(bad_item_limit);
        if self.pending == 0 || self.quarantined_corrupt > limit {
            return Ok(0);
        }
        let size = |state: ItemState| {
            serde_json::to_vec(&state)
                .map(|bytes| bytes.len() as u64)
                .map_err(|_| Error::InvalidCheckpoint)
        };
        let pending = size(ItemState::Pending)?;
        let receipt = size(ItemState::Imported {
            dest_message_id: i64::MAX,
        })?
        .max(size(ItemState::SkippedDuplicate {
            existing_dest_message_id: i64::MAX,
        })?);
        // Controls are rejected. Quotes and backslashes have the largest
        // compact JSON encoding per allowed input byte.
        let quarantine = size(ItemState::QuarantinedCorrupt {
            reason_code: "\"".repeat(MAX_REASON_BYTES),
            detail: "\\".repeat(MAX_DETAIL_BYTES),
        })?;
        let corrupt = self.pending.min(limit + 1 - self.quarantined_corrupt);
        let growth = self
            .pending
            .checked_mul(receipt.saturating_sub(pending))
            .and_then(|base| {
                corrupt
                    .checked_mul(quarantine.saturating_sub(receipt))
                    .and_then(|extra| base.checked_add(extra))
            })
            .ok_or(Error::CheckpointTooLarge)?;
        usize::try_from(growth).map_err(|_| Error::CheckpointTooLarge)
    }

    pub fn verify(&self, source_total: u64) -> Result<(), Error> {
        let accounted = self
            .imported
            .checked_add(self.skipped_duplicate)
            .and_then(|n| n.checked_add(self.quarantined_corrupt))
            .and_then(|n| n.checked_add(self.pending))
            .ok_or(Error::CountOverflow)?;
        if accounted != source_total {
            return Err(Error::CountMismatch {
                source_total,
                accounted,
            });
        }
        Ok(())
    }
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

impl ItemState {
    fn destination(&self) -> Option<i64> {
        match self {
            Self::Imported { dest_message_id } => Some(*dest_message_id),
            Self::SkippedDuplicate {
                existing_dest_message_id,
            } => Some(*existing_dest_message_id),
            Self::Pending | Self::QuarantinedCorrupt { .. } => None,
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.destination().is_some_and(|id| id <= 0) {
            return Err(Error::InvalidDestination);
        }
        if let Self::QuarantinedCorrupt {
            reason_code,
            detail,
        } = self
        {
            if reason_code.len() > MAX_REASON_BYTES
                || !valid_name(reason_code)
                || detail.len() > MAX_DETAIL_BYTES
                || detail.chars().any(char::is_control)
            {
                return Err(Error::InvalidQuarantine);
            }
        }
        Ok(())
    }
}

impl Manifest {
    /// Use stable, case-sensitive keys such as PST node IDs and the independently
    /// enumerated source total. Even identical repeated keys would hide a row.
    pub fn new(
        header: Header,
        source_total: u64,
        inventory: impl IntoIterator<Item = (String, SourceItem)>,
    ) -> Result<Self, Error> {
        let mut items = BTreeMap::new();
        for (item_key, source) in inventory {
            let digest = source.content_sha256;
            let entry = Checkpoint {
                source,
                state: ItemState::Pending,
            };
            if let Some(previous) = items.insert(item_key, entry) {
                return Err(if previous.source.content_sha256 == digest {
                    Error::DuplicateItemKey
                } else {
                    Error::ConflictingDigest
                });
            }
        }
        Self::validate(Snapshot {
            header,
            source_total,
            items,
        })
    }

    fn validate(snapshot: Snapshot) -> Result<Self, Error> {
        let header = snapshot.header;
        if header.tenant_id <= 0
            || header.target_mailbox_id <= 0
            || header.source_size_bytes == 0
            || header.format_version == 0
        {
            return Err(Error::InvalidHeader);
        }
        for (key, entry) in &snapshot.items {
            if !valid_name(key) {
                return Err(Error::InvalidItemKey);
            }
            let path = &entry.source.folder_path;
            if path.chars().any(char::is_control)
                || path
                    .split(['/', '\\'])
                    .any(|part| matches!(part.trim(), "" | "." | ".."))
            {
                return Err(Error::InvalidFolderPath);
            }
            entry.state.validate()?;
        }
        let manifest = Self(snapshot);
        manifest.reconcile_counts()?;
        Ok(manifest)
    }

    pub fn header(&self) -> &Header {
        &self.0.header
    }

    pub fn items(&self) -> &BTreeMap<String, Checkpoint> {
        &self.0.items
    }

    fn check_header(&self, current: &Header) -> Result<(), Error> {
        if self.header() != current {
            return Err(Error::HeaderMismatch);
        }
        Ok(())
    }

    /// Compact UTF-8 JSON in struct field order and ascending item-key order.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&self.0).map_err(|_| Error::InvalidCheckpoint)
    }

    /// Check the current ledger before provisioning, resuming or saving a job.
    /// Do not apply this reservation to the original source pin on restart.
    /// Settled rows in an older checkpoint already include their actual costs.
    pub fn checkpoint_bytes(&self, bad_item_limit: u32) -> Result<Vec<u8>, Error> {
        self.destination_digests(&[])?;
        let growth = self.reconcile_counts()?.pending_growth(bad_item_limit)?;
        let limit = MAX_CHECKPOINT_BYTES
            .checked_sub(growth)
            .ok_or(Error::CheckpointTooLarge)?;
        let bytes = self.canonical_bytes()?;
        if bytes.len() > limit {
            return Err(Error::CheckpointTooLarge);
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }

    /// Verify the saved bytes before decoding, then recheck all ledger invariants.
    pub fn restore(
        current: &Header,
        bytes: &[u8],
        expected_digest: [u8; 32],
    ) -> Result<Self, Error> {
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != expected_digest {
            return Err(Error::DigestMismatch);
        }
        let snapshot = parse_json(bytes).map_err(|_| Error::InvalidCheckpoint)?;
        let manifest = Self::validate(snapshot)?;
        manifest.check_header(current)?;
        manifest.destination_digests(&[])?;
        Ok(manifest)
    }

    fn destination_digests(
        &self,
        existing: &[MailboxMessage],
    ) -> Result<HashMap<i64, [u8; 32]>, Error> {
        let mut imported = HashSet::new();
        for entry in self.items().values() {
            let ItemState::Imported { .. } = entry.state else {
                continue;
            };
            if !imported.insert(entry.source.content_sha256) {
                return Err(Error::InvalidDestination);
            }
        }
        let saved = self.items().values().filter_map(|entry| {
            entry
                .state
                .destination()
                .map(|id| (id, entry.source.content_sha256))
        });
        let observed = existing
            .iter()
            .filter(|message| {
                message.tenant_id == self.header().tenant_id
                    && message.mailbox_id == self.header().target_mailbox_id
            })
            .map(|message| (message.dest_message_id, message.content_sha256));
        let mut digests = HashMap::new();
        for (id, digest) in saved.chain(observed) {
            if id <= 0 || digests.insert(id, digest).is_some_and(|old| old != digest) {
                return Err(Error::InvalidDestination);
            }
        }
        Ok(digests)
    }

    /// One action per pending key. Planning is read-only. Record a skip only
    /// against a known destination, never on the strength of a pending peer.
    pub fn plan_resume(
        &self,
        current: &Header,
        existing: &[MailboxMessage],
    ) -> Result<BTreeMap<String, ResumeAction>, Error> {
        self.check_header(current)?;
        let mut destinations = HashMap::new();
        // Prefer the lowest committed ID regardless of inventory order.
        for (id, digest) in self.destination_digests(existing)? {
            let best = destinations.entry(digest).or_insert(id);
            *best = (*best).min(id);
        }

        let mut scheduled = HashSet::new();
        let mut plan = BTreeMap::new();
        for (key, entry) in self.items() {
            if entry.state != ItemState::Pending {
                continue;
            }
            let digest = entry.source.content_sha256;
            let action = if let Some(&existing_dest_message_id) = destinations.get(&digest) {
                ResumeAction::SkipDuplicate {
                    existing_dest_message_id,
                }
            } else if scheduled.insert(digest) {
                ResumeAction::Import
            } else {
                ResumeAction::Defer
            };
            plan.insert(key.clone(), action);
        }
        Ok(plan)
    }

    /// Record only confirmed outcomes for this manifest's target.
    pub fn record_outcome(&mut self, item_key: &str, outcome: ItemState) -> Result<(), Error> {
        let entry = self.0.items.get_mut(item_key).ok_or(Error::UnknownItem)?;
        if entry.state != ItemState::Pending || outcome == ItemState::Pending {
            return Err(Error::IllegalTransition);
        }
        outcome.validate()?;
        entry.state = outcome;
        Ok(())
    }

    /// Caller must authorize the operator's explicit retry.
    pub fn retry_quarantined(&mut self, item_key: &str) -> Result<(), Error> {
        let entry = self.0.items.get_mut(item_key).ok_or(Error::UnknownItem)?;
        if !matches!(entry.state, ItemState::QuarantinedCorrupt { .. }) {
            return Err(Error::IllegalTransition);
        }
        entry.state = ItemState::Pending;
        Ok(())
    }

    pub fn reconcile_counts(&self) -> Result<Counts, Error> {
        let mut counts = Counts::default();
        for entry in self.items().values() {
            let count = match entry.state {
                ItemState::Pending => &mut counts.pending,
                ItemState::Imported { .. } => &mut counts.imported,
                ItemState::SkippedDuplicate { .. } => &mut counts.skipped_duplicate,
                ItemState::QuarantinedCorrupt { .. } => &mut counts.quarantined_corrupt,
            };
            *count = count.checked_add(1).ok_or(Error::CountOverflow)?;
        }
        counts.verify(self.0.source_total)?;
        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: Header = Header {
        tenant_id: 7,
        target_mailbox_id: 11,
        source_archive_sha256: [1; 32],
        source_size_bytes: 8192,
        format_version: 23,
    };

    fn item(key: &str, digest: u8) -> (String, SourceItem) {
        (
            key.into(),
            SourceItem {
                content_sha256: [digest; 32],
                size_bytes: 42,
                folder_path: "Inbox".into(),
            },
        )
    }

    fn corrupt(detail: &str) -> ItemState {
        ItemState::QuarantinedCorrupt {
            reason_code: "BAD_CRC".into(),
            detail: detail.into(),
        }
    }

    #[test]
    fn restore_and_planning_reject_each_binding_change() -> Result<(), Error> {
        let manifest = Manifest::new(HEADER, 1, [item("a", 1)])?;
        let bytes = manifest.canonical_bytes()?;
        let digest = manifest.digest()?;
        for changed in [
            Header {
                tenant_id: 8,
                ..HEADER
            },
            Header {
                target_mailbox_id: 12,
                ..HEADER
            },
            Header {
                source_archive_sha256: [9; 32],
                ..HEADER
            },
            Header {
                source_size_bytes: 8193,
                ..HEADER
            },
            Header {
                format_version: 36,
                ..HEADER
            },
        ] {
            assert_eq!(
                manifest.plan_resume(&changed, &[]),
                Err(Error::HeaderMismatch)
            );
            assert_eq!(
                Manifest::restore(&changed, &bytes, digest).err(),
                Some(Error::HeaderMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn restart_skips_all_terminal_states_and_accounts_for_every_key() -> Result<(), Error> {
        let mut manifest = Manifest::new(
            HEADER,
            4,
            [item("a", 1), item("b", 1), item("c", 2), item("d", 3)],
        )?;
        manifest.record_outcome(
            "a",
            ItemState::Imported {
                dest_message_id: 19,
            },
        )?;
        manifest.record_outcome(
            "b",
            ItemState::SkippedDuplicate {
                existing_dest_message_id: 19,
            },
        )?;
        manifest.record_outcome("c", corrupt("node 9"))?;
        let digest = manifest.digest()?;
        let restored = Manifest::restore(&HEADER, &manifest.canonical_bytes()?, digest)?;
        assert_eq!(restored.items(), manifest.items());
        let expected = BTreeMap::from([("d".to_owned(), ResumeAction::Import)]);
        for _ in 0..2 {
            assert_eq!(restored.plan_resume(&HEADER, &[])?, expected);
        }
        assert_eq!(restored.digest()?, digest);
        assert_eq!(
            restored.reconcile_counts()?,
            Counts {
                imported: 1,
                skipped_duplicate: 1,
                quarantined_corrupt: 1,
                pending: 1,
            }
        );
        Ok(())
    }

    #[test]
    fn pending_peers_wait_for_a_commit_even_across_quarantine() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 3, [item("z", 2), item("b", 2), item("a", 2)])?;
        let plan = manifest.plan_resume(&HEADER, &[])?;
        assert_eq!(plan["a"], ResumeAction::Import);
        assert_eq!(plan["b"], ResumeAction::Defer);
        assert_eq!(plan["z"], ResumeAction::Defer);

        manifest.record_outcome("a", corrupt("bad record"))?;
        assert_eq!(
            manifest.plan_resume(&HEADER, &[])?["b"],
            ResumeAction::Import
        );
        manifest.record_outcome(
            "b",
            ItemState::Imported {
                dest_message_id: 41,
            },
        )?;
        let skip = ResumeAction::SkipDuplicate {
            existing_dest_message_id: 41,
        };
        assert_eq!(manifest.plan_resume(&HEADER, &[])?["z"], skip);
        manifest.record_outcome(
            "z",
            ItemState::SkippedDuplicate {
                existing_dest_message_id: 41,
            },
        )?;
        assert!(manifest.plan_resume(&HEADER, &[])?.is_empty());

        manifest.retry_quarantined("a")?;
        assert_eq!(manifest.plan_resume(&HEADER, &[])?["a"], skip);
        assert_eq!(manifest.reconcile_counts()?.quarantined_corrupt, 0);
        Ok(())
    }

    #[test]
    fn recovers_uncheckpointed_destination_only_in_the_same_tenant_and_mailbox() -> Result<(), Error>
    {
        let manifest = Manifest::new(HEADER, 2, [item("a", 3), item("b", 4)])?;
        let committed = MailboxMessage {
            tenant_id: HEADER.tenant_id,
            mailbox_id: HEADER.target_mailbox_id,
            content_sha256: [3; 32],
            dest_message_id: 23,
        };
        let mut existing = [
            MailboxMessage {
                tenant_id: 8,
                content_sha256: [4; 32],
                ..committed
            },
            MailboxMessage {
                mailbox_id: 12,
                content_sha256: [4; 32],
                ..committed
            },
            MailboxMessage {
                dest_message_id: 30,
                ..committed
            },
            committed,
        ];
        let plan = manifest.plan_resume(&HEADER, &existing)?;
        assert_eq!(
            plan["a"],
            ResumeAction::SkipDuplicate {
                existing_dest_message_id: 23
            }
        );
        assert_eq!(plan["b"], ResumeAction::Import);
        existing.reverse();
        assert_eq!(manifest.plan_resume(&HEADER, &existing)?, plan);
        assert_eq!(manifest.reconcile_counts()?.pending, 2);
        Ok(())
    }

    #[test]
    fn resume_rejects_conflicting_contents_for_one_destination() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 2, [item("a", 1), item("b", 2)])?;
        let first = MailboxMessage {
            tenant_id: HEADER.tenant_id,
            mailbox_id: HEADER.target_mailbox_id,
            content_sha256: [1; 32],
            dest_message_id: 23,
        };
        let second = MailboxMessage {
            content_sha256: [2; 32],
            ..first
        };
        for receipts in [[first, second], [second, first]] {
            assert_eq!(
                manifest.plan_resume(&HEADER, &receipts),
                Err(Error::InvalidDestination)
            );
        }
        manifest.record_outcome(
            "a",
            ItemState::Imported {
                dest_message_id: 23,
            },
        )?;
        assert_eq!(
            manifest.plan_resume(&HEADER, &[second]),
            Err(Error::InvalidDestination)
        );
        assert_eq!(
            manifest.plan_resume(&HEADER, &[first])?["b"],
            ResumeAction::Import
        );
        Ok(())
    }

    #[test]
    fn one_destination_cannot_count_as_two_imports() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 2, [item("a", 1), item("b", 1)])?;
        for key in ["a", "b"] {
            manifest.record_outcome(
                key,
                ItemState::Imported {
                    dest_message_id: 23,
                },
            )?;
        }
        assert_eq!(manifest.checkpoint_bytes(0), Err(Error::InvalidDestination));
        assert_eq!(
            manifest.plan_resume(&HEADER, &[]),
            Err(Error::InvalidDestination)
        );
        assert_eq!(
            Manifest::restore(&HEADER, &manifest.canonical_bytes()?, manifest.digest()?).err(),
            Some(Error::InvalidDestination)
        );
        Ok(())
    }

    #[test]
    fn distinct_destinations_cannot_both_import_the_same_content() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 2, [item("a", 1), item("b", 1)])?;
        for (key, dest_message_id) in [("a", 23), ("b", 24)] {
            manifest.record_outcome(key, ItemState::Imported { dest_message_id })?;
        }
        assert_eq!(manifest.checkpoint_bytes(0), Err(Error::InvalidDestination));
        assert_eq!(
            manifest.plan_resume(&HEADER, &[]),
            Err(Error::InvalidDestination)
        );
        assert_eq!(
            Manifest::restore(&HEADER, &manifest.canonical_bytes()?, manifest.digest()?).err(),
            Some(Error::InvalidDestination)
        );
        Ok(())
    }

    #[test]
    fn conflicting_settled_destinations_cannot_be_saved_or_restored() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 2, [item("a", 1), item("b", 2)])?;
        manifest.record_outcome(
            "a",
            ItemState::Imported {
                dest_message_id: 23,
            },
        )?;
        manifest.record_outcome(
            "b",
            ItemState::SkippedDuplicate {
                existing_dest_message_id: 23,
            },
        )?;
        assert_eq!(manifest.checkpoint_bytes(0), Err(Error::InvalidDestination));
        assert_eq!(
            Manifest::restore(&HEADER, &manifest.canonical_bytes()?, manifest.digest()?).err(),
            Some(Error::InvalidDestination)
        );
        Ok(())
    }

    #[test]
    fn rejects_unknown_keys_and_all_illegal_transitions_without_mutation() -> Result<(), Error> {
        let states = [
            ItemState::Pending,
            ItemState::Imported { dest_message_id: 9 },
            ItemState::SkippedDuplicate {
                existing_dest_message_id: 10,
            },
            corrupt("node 7"),
        ];
        for initial in &states {
            let mut manifest = Manifest::new(HEADER, 1, [item("a", 1)])?;
            if *initial != ItemState::Pending {
                manifest.record_outcome("a", initial.clone())?;
            }
            let before = manifest.digest()?;
            for next in &states {
                if *initial != ItemState::Pending || *next == ItemState::Pending {
                    assert_eq!(
                        manifest.record_outcome("a", next.clone()),
                        Err(Error::IllegalTransition)
                    );
                }
            }
            if !matches!(initial, ItemState::QuarantinedCorrupt { .. }) {
                assert_eq!(
                    manifest.retry_quarantined("a"),
                    Err(Error::IllegalTransition)
                );
            }
            assert_eq!(
                manifest.record_outcome("missing", corrupt("bad")),
                Err(Error::UnknownItem)
            );
            assert_eq!(manifest.digest()?, before);
        }
        Ok(())
    }

    #[test]
    fn validates_quarantine_bytes_and_destinations_before_settlement() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 1, [item("a", 2)])?;
        let limit = "é".repeat(MAX_DETAIL_BYTES / 2);
        for invalid in [
            corrupt(&(limit.clone() + "a")),
            corrupt("line\nbreak"),
            ItemState::QuarantinedCorrupt {
                reason_code: " ".into(),
                detail: String::new(),
            },
            ItemState::QuarantinedCorrupt {
                reason_code: "r".repeat(MAX_REASON_BYTES + 1),
                detail: String::new(),
            },
        ] {
            assert_eq!(
                manifest.record_outcome("a", invalid),
                Err(Error::InvalidQuarantine)
            );
        }
        for invalid in [
            ItemState::Imported { dest_message_id: 0 },
            ItemState::SkippedDuplicate {
                existing_dest_message_id: -1,
            },
        ] {
            assert_eq!(
                manifest.record_outcome("a", invalid),
                Err(Error::InvalidDestination)
            );
        }
        manifest.record_outcome("a", corrupt(&limit))?;
        assert_eq!(manifest.items()["a"].state, corrupt(&limit));
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_keys_and_unsafe_folder_components() {
        for (second, error) in [(2, Error::DuplicateItemKey), (3, Error::ConflictingDigest)] {
            assert_eq!(
                Manifest::new(HEADER, 2, [item("a", 2), item("a", second)]).err(),
                Some(error)
            );
        }
        assert_eq!(
            Manifest::new(HEADER, 1, [item("", 1)]).err(),
            Some(Error::InvalidItemKey)
        );
        for path in [
            "",
            "  ",
            ".",
            "..",
            "../a",
            "a/../b",
            "a\\..\\b",
            "a/..",
            "a\r\nb",
            "a\0b",
            "a\u{85}b",
            "/Inbox",
            "Inbox/",
            "\\Inbox",
            "Inbox\\",
            "a//b",
            "a\\\\b",
            "a/\\b",
            "a/   /b",
            "a\\ \u{2003} \\b",
            "./a",
            "a\\.",
            "a/ . /b",
            "a\\ . \\b",
            "a/ .. /b",
            "a\\ .. \\b",
        ] {
            let (key, mut source) = item("a", 2);
            source.folder_path = path.into();
            assert_eq!(
                Manifest::new(HEADER, 1, [(key, source)]).err(),
                Some(Error::InvalidFolderPath),
                "{path:?}"
            );
        }
    }

    #[test]
    fn folder_paths_keep_both_separators_and_are_rechecked_on_restore() -> Result<(), Error> {
        for path in [
            "Inbox/Sub",
            r"Inbox\Sub",
            r"Inbox\ Sub /.hidden/...",
            "收件箱/邮件",
        ] {
            let (key, mut row) = item("a", 1);
            row.folder_path = path.into();
            let mut ledger = Manifest::new(HEADER, 1, [(key, row)])?;
            let restored =
                Manifest::restore(&HEADER, &ledger.canonical_bytes()?, ledger.digest()?)?;
            assert_eq!(restored.items()["a"].source.folder_path, path);
            ledger
                .0
                .items
                .get_mut("a")
                .ok_or(Error::UnknownItem)?
                .source
                .folder_path
                .push('/');
            assert_eq!(
                Manifest::restore(&HEADER, &ledger.canonical_bytes()?, ledger.digest()?).err(),
                Some(Error::InvalidFolderPath)
            );
        }
        Ok(())
    }

    #[test]
    fn checkpoint_growth_covers_receipts_and_the_first_excess_quarantine() -> Result<(), Error> {
        let mut ledger = Manifest::new(HEADER, 3, [item("a", 1), item("b", 2), item("c", 3)])?;
        let counts = ledger.reconcile_counts()?;
        let initial = ledger.canonical_bytes()?.len();
        let worst = ItemState::QuarantinedCorrupt {
            reason_code: "\\".repeat(MAX_REASON_BYTES),
            detail: "\"".repeat(MAX_DETAIL_BYTES),
        };
        ledger.record_outcome("a", worst.clone())?;
        let one = ledger.canonical_bytes()?.len() - initial;
        assert_eq!(counts.pending_growth(u32::MAX)?, 3 * one);
        let after_one = ledger.reconcile_counts()?;
        assert_eq!(after_one.pending_growth(0)?, 0);
        ledger.record_outcome(
            "b",
            ItemState::SkippedDuplicate {
                existing_dest_message_id: i64::MAX,
            },
        )?;
        let duplicate = ledger.canonical_bytes()?.len() - initial - one;
        assert_eq!(counts.pending_growth(0)?, one + 2 * duplicate);
        assert_eq!(after_one.pending_growth(1)?, one + duplicate);
        ledger.record_outcome("c", worst)?;
        assert_eq!(
            ledger.canonical_bytes()?.len(),
            initial + counts.pending_growth(1)?
        );
        assert_eq!(ledger.reconcile_counts()?.pending_growth(u32::MAX)?, 0);
        assert_eq!(
            Counts {
                pending: u64::MAX,
                ..Counts::default()
            }
            .pending_growth(0),
            Err(Error::CheckpointTooLarge)
        );
        Ok(())
    }

    #[test]
    fn independent_totals_detect_missing_extra_and_overflowing_counts() {
        for source_total in [0, 2] {
            assert_eq!(
                Manifest::new(HEADER, source_total, [item("a", 1)]).err(),
                Some(Error::CountMismatch {
                    source_total,
                    accounted: 1
                })
            );
        }
        let mut counts = Counts {
            imported: u64::MAX,
            ..Counts::default()
        };
        assert_eq!(counts.verify(u64::MAX), Ok(()));
        counts.pending = 1;
        assert_eq!(counts.verify(0), Err(Error::CountOverflow));
    }

    #[test]
    fn canonical_digest_is_stable_and_covers_metadata_and_state() -> Result<(), Error> {
        let single = Manifest::new(HEADER, 1, [item("nid:5", 2)])?;
        // Independent SHA-256 of the compact one-item JSON fixture.
        assert_eq!(
            single.digest()?,
            [
                0x46, 0x2f, 0xd1, 0x50, 0xf3, 0xd9, 0x68, 0x93, 0x06, 0x9b, 0x02, 0x52, 0x8d, 0xac,
                0x35, 0x91, 0x5b, 0x4a, 0x38, 0x9f, 0x52, 0xd0, 0xb9, 0x2a, 0xd8, 0xdf, 0x2f, 0xd1,
                0x09, 0x3b, 0xf2, 0xa1,
            ]
        );
        let mut first = Manifest::new(HEADER, 2, [item("b", 4), item("a", 3)])?;
        let second = Manifest::new(HEADER, 2, [item("a", 3), item("b", 4)])?;
        assert_eq!(first.canonical_bytes()?, second.canonical_bytes()?);
        assert_eq!(first.digest()?, second.digest()?);
        first.record_outcome("a", corrupt("bad block"))?;
        assert_ne!(first.digest()?, second.digest()?);
        assert_eq!(
            Manifest::restore(&HEADER, &first.canonical_bytes()?, second.digest()?).err(),
            Some(Error::DigestMismatch)
        );
        Ok(())
    }

    #[test]
    fn restore_rejects_duplicate_json_keys_before_map_decoding() -> Result<(), Error> {
        // A last-value-wins map would still reconcile to the declared total of one.
        let header = serde_json::to_string(&HEADER).map_err(|_| Error::InvalidCheckpoint)?;
        let row = |digest| {
            serde_json::to_string(&Checkpoint {
                source: item("a", digest).1,
                state: ItemState::Pending,
            })
            .map_err(|_| Error::InvalidCheckpoint)
        };
        let items = format!(r#"{{"a":{},"\u0061":{}}}"#, row(1)?, row(2)?);
        let bytes = format!(r#"{{"header":{header},"source_total":1,"items":{items}}}"#);
        let digest = Sha256::digest(bytes.as_bytes()).into();
        assert_eq!(
            Manifest::restore(&HEADER, bytes.as_bytes(), digest).err(),
            Some(Error::InvalidCheckpoint)
        );
        Ok(())
    }

    #[test]
    fn restore_revalidates_saved_items_and_source_total() -> Result<(), Error> {
        let mut manifest = Manifest::new(HEADER, 1, [item("a", 2)])?;
        let restore_error = |m: &Manifest| -> Result<Option<Error>, Error> {
            Ok(Manifest::restore(&HEADER, &m.canonical_bytes()?, m.digest()?).err())
        };
        let entry = manifest.0.items.get_mut("a").ok_or(Error::UnknownItem)?;
        entry.state = corrupt(&"x".repeat(MAX_DETAIL_BYTES + 1));
        assert_eq!(restore_error(&manifest)?, Some(Error::InvalidQuarantine));
        manifest.0.items.clear();
        assert_eq!(
            restore_error(&manifest)?,
            Some(Error::CountMismatch {
                source_total: 1,
                accounted: 0
            })
        );
        Ok(())
    }
}
