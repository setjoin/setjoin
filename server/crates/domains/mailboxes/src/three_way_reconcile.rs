//! Compare one mailbox at a common checkpoint across Exchange SE CU1,
//! Setjoin and a client. Callers supply complete snapshots of the same
//! population after identity mapping, normalization and approved exclusions.
//! Snapshot completeness and approval of exclusions are upstream checks.

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemKind {
    Mail,
    Calendar,
    Contact,
    Task,
    Note,
}

/// Stable source identities. Use opaque IDs, scoped to this mailbox.
/// Attachment IDs distinguish multiple copies of the same bytes on one item.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum EntityKey {
    Item {
        kind: ItemKind,
        id: String,
    },
    Attachment {
        kind: ItemKind,
        item_id: String,
        attachment_id: String,
    },
    Acl {
        scope: String,
        principal: String,
    },
    Hold {
        scope: String,
        id: String,
    },
}

impl EntityKey {
    fn is_valid(&self) -> bool {
        match self {
            Self::Item { id, .. } => !id.trim().is_empty(),
            Self::Attachment {
                item_id,
                attachment_id,
                ..
            } => !item_id.trim().is_empty() && !attachment_id.trim().is_empty(),
            Self::Acl { scope, principal } => {
                !scope.trim().is_empty() && !principal.trim().is_empty()
            }
            Self::Hold { scope, id } => !scope.trim().is_empty() && !id.trim().is_empty(),
        }
    }
}

/// SHA-256 of the attachment bytes, or of the normalized comparable fields
/// for an item, effective ACL rights for a principal, or hold terms and state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub key: EntityKey,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Observation {
    #[default]
    Missing,
    Present([u8; 32]),
    Duplicate,
    InvalidKey,
}

impl Observation {
    fn record(&mut self, entry: &Entry) {
        *self = if !entry.key.is_valid() {
            Self::InvalidKey
        } else if *self == Self::Missing {
            Self::Present(entry.sha256)
        } else {
            // Never choose a winner based on enumeration order.
            Self::Duplicate
        };
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Discrepancy {
    pub key: EntityKey,
    pub source: Observation,
    pub canonical: Observation,
    pub client: Observation,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    discrepancies: Vec<Discrepancy>,
    unexplained_loss: usize,
}

impl Report {
    /// Ordered by entity key, with one row per affected identity.
    pub fn discrepancies(&self) -> &[Discrepancy] {
        &self.discrepancies
    }

    /// All differences in the declared population are unexplained. This
    /// includes unexpected additions such as an unauthorized ACL grant.
    pub fn unexplained_loss(&self) -> usize {
        self.unexplained_loss
    }

    #[must_use]
    pub fn cutover_allowed(&self) -> bool {
        self.unexplained_loss == 0
    }
}

/// Compare the union of keys. Agreement between the two downstream views
/// cannot mask a loss from the source or override an ambiguous identity.
#[must_use]
pub fn reconcile(source: &[Entry], canonical: &[Entry], client: &[Entry]) -> Report {
    #[derive(Default)]
    struct Views {
        source: Observation,
        canonical: Observation,
        client: Observation,
    }

    let mut index = BTreeMap::<&EntityKey, Views>::new();
    for entry in source {
        index.entry(&entry.key).or_default().source.record(entry);
    }
    for entry in canonical {
        index.entry(&entry.key).or_default().canonical.record(entry);
    }
    for entry in client {
        index.entry(&entry.key).or_default().client.record(entry);
    }

    let mut discrepancies = Vec::new();
    for (key, views) in index {
        if matches!(views.source, Observation::Present(digest) if digest != [0; 32])
            && views.source == views.canonical
            && views.source == views.client
        {
            continue;
        }
        discrepancies.push(Discrepancy {
            key: key.clone(),
            source: views.source,
            canonical: views.canonical,
            client: views.client,
        });
    }
    Report {
        unexplained_loss: discrepancies.len(),
        discrepancies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Observation::{Duplicate, InvalidKey, Missing, Present};

    fn entry(key: EntityKey, byte: u8) -> Entry {
        Entry {
            key,
            sha256: [byte; 32],
        }
    }

    fn item(kind: ItemKind, id: &str) -> Entry {
        entry(
            EntityKey::Item {
                kind,
                id: id.into(),
            },
            1,
        )
    }

    fn attachment(parent: &str, id: &str, byte: u8) -> Entry {
        entry(
            EntityKey::Attachment {
                kind: ItemKind::Mail,
                item_id: parent.into(),
                attachment_id: id.into(),
            },
            byte,
        )
    }

    #[test]
    fn order_is_irrelevant_and_item_kinds_have_separate_identities() {
        let mut entries = [
            ItemKind::Mail,
            ItemKind::Calendar,
            ItemKind::Contact,
            ItemKind::Task,
            ItemKind::Note,
        ]
        .map(|kind| item(kind, "shared"));
        let source = entries.clone();
        entries.reverse();
        let report = reconcile(&source, &entries, &source);
        assert!(report.discrepancies().is_empty());
        assert_eq!(report.unexplained_loss(), 0);
        assert!(report.cutover_allowed());
        assert_eq!(reconcile(&source, &[], &[]).unexplained_loss(), 5);
    }

    #[test]
    fn only_three_equal_single_observations_pass_for_a_populated_key() {
        let mail = item(ItemKind::Mail, "m");
        let snapshots = [
            (vec![], Missing),
            (vec![mail.clone()], Present([1; 32])),
            (vec![entry(mail.key.clone(), 2)], Present([2; 32])),
            (vec![mail.clone(), mail.clone()], Duplicate),
        ];
        for (source, s) in &snapshots {
            for (canonical, c) in &snapshots {
                for (client, v) in &snapshots {
                    let report = reconcile(source, canonical, client);
                    let pass = s == c && s == v && *s != Duplicate;
                    assert_eq!(report.cutover_allowed(), pass, "{s:?} {c:?} {v:?}");
                    assert_eq!(report.unexplained_loss(), usize::from(!pass));
                    if !pass {
                        assert_eq!(
                            report.discrepancies(),
                            &[Discrepancy {
                                key: mail.key.clone(),
                                source: *s,
                                canonical: *c,
                                client: *v,
                            }]
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn matching_zero_digests_do_not_establish_attachment_equality() {
        let entries = [attachment("a", "1", 0), attachment("a", "2", 7)];
        let report = reconcile(&entries, &entries, &entries);
        assert!(!report.cutover_allowed());
        assert_eq!(report.unexplained_loss(), 1);
        assert_eq!(report.discrepancies()[0].key, entries[0].key);
    }

    #[test]
    fn attachment_hashes_are_bound_to_each_parent_and_occurrence() {
        let source = [
            attachment("a", "1", 7),
            attachment("a", "2", 7),
            attachment("b", "1", 8),
        ];
        let canonical = [attachment("b", "1", 7), attachment("a", "1", 8)];
        let report = reconcile(&source, &canonical, &source);
        assert_eq!(report.unexplained_loss(), 3);
        assert!(!report.cutover_allowed());
        let rows = report.discrepancies();
        assert_eq!(rows[0].canonical, Present([8; 32]));
        assert_eq!(rows[1].canonical, Missing);
        assert_eq!(rows[2].canonical, Present([7; 32]));
    }

    #[test]
    fn unexpected_grant_and_changed_hold_block_cutover() {
        let grant = entry(
            EntityKey::Acl {
                scope: "folder".into(),
                principal: "delegate".into(),
            },
            3,
        );
        let hold = EntityKey::Hold {
            scope: "mailbox".into(),
            id: "case".into(),
        };
        let source = [entry(hold.clone(), 4)];
        let canonical = [entry(hold, 5), grant];
        let report = reconcile(&source, &canonical, &canonical);
        assert!(!report.cutover_allowed());
        assert_eq!(report.unexplained_loss(), 2);
        assert_eq!(report.discrepancies()[0].source, Missing);
        assert_eq!(report.discrepancies()[1].source, Present([4; 32]));
    }

    #[test]
    fn conflicting_duplicates_and_blank_keys_fail_in_any_order() {
        let mut entries = [
            attachment("a", "1", 1),
            item(ItemKind::Task, "  "),
            attachment("a", "1", 2),
        ];
        let report = reconcile(&entries, &entries, &entries);
        entries.reverse();
        assert_eq!(report, reconcile(&entries, &entries, &entries));
        assert_eq!(report.unexplained_loss(), 2);
        assert_eq!(report.discrepancies()[0].source, InvalidKey);
        assert_eq!(report.discrepancies()[1].source, Duplicate);
        assert!(!report.cutover_allowed());
    }
}
