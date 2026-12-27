//! Offline checks over complete, independently measured mailbox inventories.
//! Use stable delivery identities across systems, never content hashes or
//! RFC Message-ID alone. Digests are SHA-256 over the same bytes on each side.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Attachment {
    pub sha256: [u8; 32],
    pub size_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Message {
    pub id: String,
    /// Stable logical recipient mailbox, independent of storage location.
    pub owner: String,
    pub content_sha256: [u8; 32],
    pub attachments: Vec<Attachment>,
    pub folder: String,
    pub tags: BTreeSet<String>,
    pub received_unix_ms: i64,
    pub sent_unix_ms: Option<i64>,
    pub read: bool,
    pub flagged: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub messages: Vec<Message>,
    /// Items the collector could not represent, with a reason for each.
    pub unsupported: Vec<(String, String)>,
}

/// Renames applied only to source names. Unlisted names retain their identity.
#[derive(Default)]
pub struct Mapping {
    pub folders: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Side {
    Source,
    Target,
    Accepted,
    Recovered,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Difference {
    Unsupported { side: Side, reason: String },
    InvalidIdentity(Side),
    Duplicate { side: Side, copies: usize },
    Missing,
    Unexpected,
    Owner,
    ContentSha256,
    Attachments,
    Folder,
    Tags,
    Received,
    Sent,
    Read,
    Flagged,
}

#[derive(Debug, Default, Eq, PartialEq)]
#[must_use]
pub struct Ledger {
    pub by_id: BTreeMap<String, Vec<Difference>>,
}

impl Ledger {
    pub fn allows_cutover(&self) -> bool {
        self.by_id.is_empty()
    }

    fn record(&mut self, id: &str, difference: Difference) {
        self.by_id
            .entry(id.to_owned())
            .or_default()
            .push(difference);
    }

    fn index<'a>(
        &mut self,
        snapshot: &'a Snapshot,
        extra: Option<&'a Message>,
        side: Side,
    ) -> BTreeMap<&'a str, Vec<&'a Message>> {
        for (id, reason) in &snapshot.unsupported {
            self.record(
                id,
                Difference::Unsupported {
                    side,
                    reason: reason.clone(),
                },
            );
        }
        let mut index = BTreeMap::<&str, Vec<&Message>>::new();
        for message in snapshot.messages.iter().chain(extra) {
            if message.id.trim().is_empty() || message.owner.trim().is_empty() {
                self.record(&message.id, Difference::InvalidIdentity(side));
            }
            index.entry(&message.id).or_default().push(message);
        }
        for (id, copies) in &index {
            if copies.len() > 1 {
                self.record(
                    id,
                    Difference::Duplicate {
                        side,
                        copies: copies.len(),
                    },
                );
            }
        }
        index
    }
}

fn mapped<'a>(names: &'a BTreeMap<String, String>, name: &'a str) -> &'a str {
    names.get(name).map_or(name, String::as_str)
}

fn attachments(message: &Message) -> Vec<&Attachment> {
    let mut parts: Vec<_> = message.attachments.iter().collect();
    parts.sort_unstable();
    parts
}

fn compare(expected: &Message, actual: &Message, mapping: &Mapping, ledger: &mut Ledger) {
    let tags: BTreeSet<_> = expected
        .tags
        .iter()
        .map(|tag| mapped(&mapping.tags, tag))
        .collect();
    let checks = [
        (expected.owner == actual.owner, Difference::Owner),
        (
            expected.content_sha256 == actual.content_sha256,
            Difference::ContentSha256,
        ),
        (
            attachments(expected) == attachments(actual),
            Difference::Attachments,
        ),
        (
            mapped(&mapping.folders, &expected.folder) == actual.folder,
            Difference::Folder,
        ),
        (
            tags.into_iter().eq(actual.tags.iter().map(String::as_str)),
            Difference::Tags,
        ),
        (
            expected.received_unix_ms == actual.received_unix_ms,
            Difference::Received,
        ),
        (
            expected.sent_unix_ms == actual.sent_unix_ms,
            Difference::Sent,
        ),
        (expected.read == actual.read, Difference::Read),
        (expected.flagged == actual.flagged, Difference::Flagged),
    ];
    for (matches, difference) in checks {
        if !matches {
            ledger.record(&expected.id, difference);
        }
    }
}

pub fn verify_fidelity(source: &Snapshot, target: &Snapshot, mapping: &Mapping) -> Ledger {
    reconcile(source, None, Side::Source, target, Side::Target, mapping)
}

fn reconcile(
    source: &Snapshot,
    extra: Option<&Message>,
    from: Side,
    target: &Snapshot,
    to: Side,
    mapping: &Mapping,
) -> Ledger {
    let mut ledger = Ledger::default();
    let expected = ledger.index(source, extra, from);
    let mut actual = ledger.index(target, None, to);
    for (id, originals) in expected {
        match actual.remove(id) {
            None => ledger.record(id, Difference::Missing),
            Some(copies) => {
                // An ambiguous identity already blocks cutover. Never pick a
                // winner based on the collector's iteration order.
                if let ([original], [copy]) = (originals.as_slice(), copies.as_slice()) {
                    compare(original, copy, mapping, &mut ledger);
                }
            }
        }
    }
    for id in actual.keys() {
        ledger.record(id, Difference::Unexpected);
    }
    for differences in ledger.by_id.values_mut() {
        differences.sort_unstable();
    }
    ledger
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    Replay,
    RestoreAndReconcile,
    DnsFlipOnly,
}

/// Sequence numbers come from the ordered event log of one cutover drill.
/// The acceptance record is independent of the final delivery inventory.
pub struct RecoveryDrill<'a> {
    pub cutover_succeeded_at: u64,
    pub target_accepted_at: u64,
    pub new_mail: &'a Message,
    pub failed_at: u64,
    pub recovery_completed_at: u64,
    pub action: RecoveryAction,
    /// All authoritative deliveries across both systems after recovery.
    pub recovered: &'a Snapshot,
    /// Include deferred and in-flight deliveries in each queue.
    pub source_pending: usize,
    pub target_pending: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub enum RecoveryFailure {
    CutoverBlocked(Ledger),
    InvalidSequence,
    NotNewMail,
    DnsFlipOnly,
    QueuesNotDrained { source: usize, target: usize },
    Reconciliation(Ledger),
}

/// Verify cutover first, then require exactly one authoritative delivery per
/// original and newly accepted identity, in the target naming scheme.
pub fn verify_recovery(
    source: &Snapshot,
    target_at_cutover: &Snapshot,
    mapping: &Mapping,
    drill: &RecoveryDrill<'_>,
) -> Result<(), RecoveryFailure> {
    let baseline = verify_fidelity(source, target_at_cutover, mapping);
    if !baseline.allows_cutover() {
        return Err(RecoveryFailure::CutoverBlocked(baseline));
    }
    if !(drill.cutover_succeeded_at < drill.target_accepted_at
        && drill.target_accepted_at < drill.failed_at
        && drill.failed_at < drill.recovery_completed_at)
    {
        return Err(RecoveryFailure::InvalidSequence);
    }
    if drill.action == RecoveryAction::DnsFlipOnly {
        return Err(RecoveryFailure::DnsFlipOnly);
    }
    if target_at_cutover
        .messages
        .iter()
        .any(|m| m.id == drill.new_mail.id)
    {
        return Err(RecoveryFailure::NotNewMail);
    }
    if drill.source_pending != 0 || drill.target_pending != 0 {
        return Err(RecoveryFailure::QueuesNotDrained {
            source: drill.source_pending,
            target: drill.target_pending,
        });
    }
    let ledger = reconcile(
        target_at_cutover,
        Some(drill.new_mail),
        Side::Accepted,
        drill.recovered,
        Side::Recovered,
        &Mapping::default(),
    );
    if ledger.allows_cutover() {
        Ok(())
    } else {
        Err(RecoveryFailure::Reconciliation(ledger))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(id: &str) -> Message {
        Message {
            id: id.into(),
            owner: "recipient".into(),
            content_sha256: [1; 32],
            attachments: vec![
                Attachment {
                    sha256: [2; 32],
                    size_bytes: 10,
                },
                Attachment {
                    sha256: [3; 32],
                    size_bytes: 20,
                },
            ],
            folder: "Inbox".into(),
            tags: BTreeSet::from(["Work".into(), "Urgent".into()]),
            received_unix_ms: 1234,
            sent_unix_ms: Some(1000),
            read: true,
            flagged: true,
        }
    }

    fn snapshot(ids: &[&str]) -> Snapshot {
        Snapshot {
            messages: ids.iter().map(|id| mail(id)).collect(),
            unsupported: vec![],
        }
    }

    #[test]
    fn mapped_match_ignores_message_and_attachment_order() {
        let source = snapshot(&["a", "b"]);
        let mut target = snapshot(&["b", "a"]);
        for m in &mut target.messages {
            m.attachments.reverse();
            m.folder = "Received".into();
            m.tags.remove("Work");
            m.tags.insert("Projects".into());
        }
        let mapping = Mapping {
            folders: BTreeMap::from([("Inbox".into(), "Received".into())]),
            tags: BTreeMap::from([("Work".into(), "Projects".into())]),
        };
        assert!(verify_fidelity(&source, &target, &mapping).allows_cutover());
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        assert_eq!(ledger.by_id["a"], [Difference::Folder, Difference::Tags]);
    }

    #[test]
    fn silent_body_corruption_blocks_even_with_equal_counts() {
        let source = snapshot(&["a"]);
        let mut target = source.clone();
        target.messages[0].content_sha256[31] ^= 1;
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        assert!(!ledger.allows_cutover());
        assert_eq!(ledger.by_id["a"], [Difference::ContentSha256]);
    }

    #[test]
    fn missing_attachment_flags_and_timestamp_changes_are_all_reported() {
        let source = snapshot(&["a"]);
        let mut target = source.clone();
        let m = &mut target.messages[0];
        m.attachments.pop();
        m.read = false;
        m.flagged = false;
        m.received_unix_ms += 1;
        m.sent_unix_ms = None;
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        assert_eq!(
            ledger.by_id["a"],
            [
                Difference::Attachments,
                Difference::Received,
                Difference::Sent,
                Difference::Read,
                Difference::Flagged,
            ]
        );
    }

    #[test]
    fn attachment_digest_size_and_multiplicity_each_matter() {
        let source = snapshot(&["a", "b", "c"]);
        let mut target = source.clone();
        target.messages[0].attachments[0].sha256[0] ^= 1;
        target.messages[1].attachments[0].size_bytes += 1;
        let part = target.messages[2].attachments[0].clone();
        target.messages[2].attachments.push(part);
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        for id in ["a", "b", "c"] {
            assert_eq!(ledger.by_id[id], [Difference::Attachments]);
        }
    }

    #[test]
    fn duplicate_and_substituted_identities_are_order_independent() {
        let source = snapshot(&["a", "a", "b", "c"]);
        let mut target = snapshot(&["a", "b", "b", "d"]);
        target.messages[1].read = false;
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        target.messages.reverse();
        assert_eq!(
            ledger,
            verify_fidelity(&source, &target, &Mapping::default())
        );
        assert_eq!(
            ledger.by_id["a"],
            [Difference::Duplicate {
                side: Side::Source,
                copies: 2
            }]
        );
        assert_eq!(
            ledger.by_id["b"],
            [Difference::Duplicate {
                side: Side::Target,
                copies: 2
            }]
        );
        assert_eq!(ledger.by_id["c"], [Difference::Missing]);
        assert_eq!(ledger.by_id["d"], [Difference::Unexpected]);
    }

    #[test]
    fn unsupported_items_alone_block_on_either_side() {
        let mut source = snapshot(&[]);
        source
            .unsupported
            .push(("x".into(), "unknown format".into()));
        let ledger = verify_fidelity(&source, &source, &Mapping::default());
        assert!(!ledger.allows_cutover());
        assert_eq!(
            ledger.by_id["x"],
            [Side::Source, Side::Target].map(|side| Difference::Unsupported {
                side,
                reason: "unknown format".into()
            })
        );
    }

    fn drill<'a>(new_mail: &'a Message, recovered: &'a Snapshot) -> RecoveryDrill<'a> {
        RecoveryDrill {
            cutover_succeeded_at: 1,
            target_accepted_at: 2,
            new_mail,
            failed_at: 3,
            recovery_completed_at: 4,
            action: RecoveryAction::Replay,
            recovered,
            source_pending: 0,
            target_pending: 0,
        }
    }

    fn check(drill: &RecoveryDrill<'_>) -> Result<(), RecoveryFailure> {
        let baseline = snapshot(&["old"]);
        verify_recovery(&baseline, &baseline, &Mapping::default(), drill)
    }

    #[test]
    fn recovery_requires_actual_new_mail_in_sequence_and_verified_cutover() {
        let new = mail("new");
        let recovered = snapshot(&["old", "new"]);
        let mut run = drill(&new, &recovered);
        assert_eq!(check(&run), Ok(()));
        assert!(matches!(
            verify_recovery(
                &snapshot(&["old"]),
                &snapshot(&[]),
                &Mapping::default(),
                &run
            ),
            Err(RecoveryFailure::CutoverBlocked(_))
        ));
        run.target_accepted_at = 3;
        assert_eq!(check(&run), Err(RecoveryFailure::InvalidSequence));
        assert_eq!(
            check(&drill(&mail("old"), &recovered)),
            Err(RecoveryFailure::NotNewMail)
        );
    }

    #[test]
    fn dns_only_and_nonempty_queues_fail_even_with_matching_mail() {
        let new = mail("new");
        let recovered = snapshot(&["old", "new"]);
        let mut run = drill(&new, &recovered);
        run.action = RecoveryAction::DnsFlipOnly;
        assert_eq!(check(&run), Err(RecoveryFailure::DnsFlipOnly));
        run.action = RecoveryAction::RestoreAndReconcile;
        for (source, target) in [(1, 0), (0, 1)] {
            run.source_pending = source;
            run.target_pending = target;
            assert_eq!(
                check(&run),
                Err(RecoveryFailure::QueuesNotDrained { source, target })
            );
        }
    }

    #[test]
    fn recovery_rejects_loss_duplicates_and_wrong_new_mail_owner() {
        let new = mail("new");
        let mut misdelivered = snapshot(&["old", "new"]);
        misdelivered.messages[1].owner = "other".into();
        for (recovered, id, difference) in [
            (snapshot(&["old"]), "new", Difference::Missing),
            (snapshot(&["new"]), "old", Difference::Missing),
            (
                snapshot(&["old", "new", "new"]),
                "new",
                Difference::Duplicate {
                    side: Side::Recovered,
                    copies: 2,
                },
            ),
            (misdelivered, "new", Difference::Owner),
        ] {
            let result = check(&drill(&new, &recovered));
            assert_eq!(
                result,
                Err(RecoveryFailure::Reconciliation(Ledger {
                    by_id: BTreeMap::from([(id.into(), vec![difference])]),
                }))
            );
        }
    }
}
