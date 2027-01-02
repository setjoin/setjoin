//! Stage B (#1113, #1114). Check a decoded inventory without consuming it.
//! Keep the complete source until a durable commit is confirmed. Quarantine
//! identifies records for repair, never permission to skip them on retry.
#![forbid(unsafe_code)]

use crate::canonical::CONTENT_BYTES_MAX;
use crate::conflict_merge_plan::PageScope;
use crate::notebook_import_preflight::{self as inventory, Classification, Fallback};
use crate::onenote_import::{Notebook, Origin, Permissions, Reason, SourceContent, SourceState};
use crate::protected_section_restore::{Access, ProtectedPage, ProtectedSection};
use crate::recovery::RecoveryError;
use crate::section_password_lock::PasswordVerifier;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ImportScope {
    pub destination: inventory::Scope,
    pub owner: i64,
    pub generation: i64,
    /// Trusted staging key for this immutable inventory and its manifest.
    pub batch_id: [u8; 16],
}

/// A live owner import grant after Notes admission. Resolve independently
/// of the requested scope and the decoded source, including on every retry.
pub struct ImportGrant<'a> {
    pub scope: ImportScope,
    pub actor: i64,
    pub sources: &'a Permissions,
    /// Inclusive local policy, subject to the canonical page and batch caps.
    pub max_item_bytes: u64,
}

impl ImportGrant<'_> {
    fn admits(&self, target: ImportScope, book: &Notebook) -> bool {
        let allowed = match book.origin {
            Origin::PrivateOriginal => &self.sources.private_originals,
            Origin::SharedCopy => &self.sources.shared_copies,
        };
        self.scope == target
            && target.destination.tenant_id > 0
            && target.destination.notebook_id != [0; 16]
            && target.owner > 0
            && target.generation > 0
            && target.batch_id != [0; 16]
            && self.actor == target.owner
            && self.max_item_bytes > 0
            && book.state == SourceState::Readable
            && !book.id.is_empty()
            && allowed.contains(&book.id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Unavailable,
    Invalid(inventory::Error),
    Quarantine,
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// Retain with the rejected batch. Validation may have stopped early.
    Held,
    Corrupt,
    Oversized,
    Unsupported(Reason),
    Lossy(Fallback),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Quarantine {
    pub corrupt: usize,
    pub oversized: usize,
    /// Logical payload bytes, including repeated associations.
    pub bytes: u64,
}

/// The entire notebook stays at source on every failure. Count non-root
/// items in original order, including placeholders and duplicate IDs.
#[derive(Eq, PartialEq)]
pub struct FailureReceipt {
    target: ImportScope,
    reason: Failure,
    retained: usize,
    quarantine: Quarantine,
    details: Vec<Disposition>,
}

impl fmt::Debug for FailureReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailureReceipt")
            .field("reason", &self.reason)
            .field("retained", &self.retained)
            .finish_non_exhaustive()
    }
}

impl FailureReceipt {
    /// The requested batch, never proof of access to the stored original.
    pub fn target(&self) -> ImportScope {
        self.target
    }

    pub fn reason(&self) -> Failure {
        self.reason
    }

    pub fn retained(&self) -> usize {
        self.retained
    }

    pub fn quarantine(&self) -> Quarantine {
        self.quarantine
    }

    /// One-based source ordinals. Even an over-limit inventory can be
    /// accounted for without allocating a row for every held item.
    pub fn items(&self) -> impl ExactSizeIterator<Item = (usize, Disposition)> + '_ {
        (0..self.retained).map(|index| {
            let status = self
                .details
                .get(index)
                .copied()
                .unwrap_or(Disposition::Held);
            (index + 1, status)
        })
    }
}

fn payload(content: &SourceContent) -> (&[u8], u64) {
    use SourceContent::*;
    match content {
        Page { text, .. }
        | Quote { text, .. }
        | EmailReference {
            quoted_text: text, ..
        } => (text.as_bytes(), CONTENT_BYTES_MAX as u64),
        Attachment { bytes, .. } => (bytes, inventory::MAX_BYTES),
        SectionGroup { .. } | Section { .. } | InternalLink { .. } | RevisionHistory => (&[], 0),
    }
}

/// Bound repair diagnostics to one batch. Only recheck individual digests
/// when Stage A could not verify the complete manifest.
fn diagnose(
    receipt: &mut FailureReceipt,
    book: &Notebook,
    max_item_bytes: u64,
    manifest: Option<&BTreeMap<&str, &str>>,
) {
    let mut remaining = inventory::MAX_BYTES;
    for (item, status) in book.items.iter().zip(&mut receipt.details) {
        let (bytes, cap) = payload(&item.content);
        let size = bytes.len() as u64;
        if size > cap.min(max_item_bytes) {
            receipt.quarantine.oversized += 1;
            *status = Disposition::Oversized;
        } else if item.state == SourceState::Unreadable {
            receipt.quarantine.corrupt += 1;
            *status = Disposition::Corrupt;
        } else if item.state == SourceState::Readable {
            let Some(left) = remaining.checked_sub(size) else {
                continue;
            };
            remaining = left;
            let corrupt = match (&item.content, manifest) {
                (SourceContent::Attachment { .. }, Some(hashes)) => {
                    bytes.is_empty()
                        || hashes.get(item.id.as_str()).is_none_or(|digest| {
                            digest.len() != 64 || format!("{:x}", Sha256::digest(bytes)) != *digest
                        })
                }
                (SourceContent::Attachment { .. }, None) => false,
                // Check canonical text only after source authorization.
                (_, None) if !matches!(*status, Disposition::Unsupported(_)) => bytes.contains(&0),
                _ => false,
            };
            if !corrupt {
                continue;
            }
            receipt.quarantine.corrupt += 1;
            *status = Disposition::Corrupt;
        } else {
            continue;
        }
        // Payloads are disjoint owned allocations in this decoded notebook.
        receipt.quarantine.bytes += size;
    }
}

/// Supply an independent, exact attachment digest manifest. Success means
/// every item is supported. It neither authorizes nor acknowledges a write.
pub fn preflight(
    target: ImportScope,
    grant: Option<&ImportGrant<'_>>,
    book: &Notebook,
    manifest: &BTreeMap<&str, &str>,
) -> Result<(), FailureReceipt> {
    let mut receipt = FailureReceipt {
        target,
        reason: Failure::Unavailable,
        retained: book.items.len(),
        quarantine: Quarantine::default(),
        details: Vec::new(),
    };
    let Some(grant) = grant.filter(|grant| grant.admits(target, book)) else {
        return Err(receipt);
    };
    if book.items.len() > inventory::MAX_ITEMS {
        receipt.reason = Failure::Invalid(inventory::Error::ItemLimit);
        return Err(receipt);
    }
    if manifest.len() > inventory::MAX_ATTACHMENTS {
        receipt.reason = Failure::Invalid(inventory::Error::AttachmentLimit);
        return Err(receipt);
    }
    let validation = if book.items.iter().any(|item| {
        let (bytes, cap) = payload(&item.content);
        bytes.len() as u64 > cap.min(grant.max_item_bytes)
    }) {
        Err(Failure::Quarantine)
    } else {
        inventory::preflight(
            grant.scope.destination,
            target.destination,
            book,
            grant.sources,
            manifest,
        )
        .map_err(Failure::Invalid)
    };
    let report = match validation {
        Ok(report) => report,
        Err(reason) => {
            receipt.reason = reason;
            receipt.details.resize(receipt.retained, Disposition::Held);
            diagnose(&mut receipt, book, grant.max_item_bytes, Some(manifest));
            return Err(receipt);
        }
    };
    if report.blocked {
        return Err(receipt);
    }
    let by_id: BTreeMap<_, _> = report
        .items
        .iter()
        .filter_map(|item| {
            let status = match item.classification {
                Classification::Supported => return None,
                Classification::Unsupported(reason) => Disposition::Unsupported(reason),
                Classification::LossyFallback(fallback) => Disposition::Lossy(fallback),
            };
            Some((item.source_id, status))
        })
        .collect();
    receipt.details = book
        .items
        .iter()
        .map(|item| {
            by_id
                .get(item.id.as_str())
                .copied()
                .unwrap_or(Disposition::Held)
        })
        .collect();
    diagnose(&mut receipt, book, grant.max_item_bytes, None);
    if receipt.quarantine != Quarantine::default() {
        receipt.reason = Failure::Quarantine;
    } else if !by_id.is_empty() {
        receipt.reason = Failure::Incomplete;
    } else {
        return Ok(());
    }
    Err(receipt)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Restore {
    pub target: PageScope,
    pub generation: i64,
    pub expected_head: i64,
    pub source: i64,
}

/// Retain the exact failed selection for review. Never retain an unlock
/// handle, a grant, or projected page contents in a receipt.
#[derive(Eq, PartialEq)]
pub struct RestoreFailure {
    pub request: Restore,
    pub reason: RecoveryError,
}

impl fmt::Debug for RestoreFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreFailure")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// Pass the explicit unlock epoch captured for this operation in
/// `access.handle` alongside fresh live grants. Never substitute the latest
/// handle on retry. E10 checks the session, expiry, grants and history
/// before appending a revision. A failed restore leaves history unchanged.
pub fn restore_protected<V: PasswordVerifier>(
    section: &mut ProtectedSection<V>,
    page: &mut ProtectedPage,
    request: Restore,
    access: Option<Access<'_>>,
) -> Result<i64, RestoreFailure> {
    let failed = |reason| RestoreFailure { request, reason };
    let access = access.ok_or_else(|| failed(RecoveryError::Unavailable))?;
    let selection = (request.target.tenant_id == access.tenant_id
        && request.target.key == access.live.key
        && request.generation == access.grant_generation
        && request.generation > 0
        && request.expected_head > 0
        && request.source > 0)
        .then_some((request.expected_head, request.source));
    section
        .restore_selection(page, access, selection)
        .map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::empty_document;
    use crate::onenote_import::SourceItem;
    use crate::protected_section_restore::{SectionGrant, UnlockHandle};
    use crate::recovery::{LiveAccess, PageId, PageKey, Policy, Protection, Revision};
    use crate::section_password_lock::Activity;
    use std::time::Duration;
    use Disposition::*;
    use SourceContent::*;

    const TARGET: ImportScope = ImportScope {
        destination: inventory::Scope {
            tenant_id: 7,
            notebook_id: [1; 16],
        },
        owner: 14,
        generation: 3,
        batch_id: [7; 16],
    };

    fn item(id: &str, parent: &str, content: SourceContent) -> SourceItem {
        SourceItem {
            id: id.into(),
            parent_id: parent.into(),
            state: SourceState::Readable,
            content,
        }
    }

    fn file(id: &str, bytes: &[u8]) -> SourceItem {
        item(
            id,
            "page",
            Attachment {
                name: "private.bin".into(),
                bytes: bytes.to_vec(),
            },
        )
    }

    fn notebook() -> Notebook {
        Notebook {
            id: "private-book".into(),
            origin: Origin::PrivateOriginal,
            title: "Private notebook".into(),
            state: SourceState::Readable,
            items: vec![
                file("file", b"abc"),
                item(
                    "page",
                    "s",
                    Page {
                        title: "Private page".into(),
                        text: "abc".into(),
                    },
                ),
                item(
                    "s",
                    "private-book",
                    Section {
                        title: "Private section".into(),
                    },
                ),
            ],
        }
    }

    fn sources() -> Permissions {
        let mut permissions = Permissions::default();
        permissions.private_originals.insert("private-book".into());
        permissions
    }

    fn grant(sources: &Permissions) -> ImportGrant<'_> {
        ImportGrant {
            scope: TARGET,
            actor: TARGET.owner,
            sources,
            max_item_bytes: inventory::MAX_BYTES,
        }
    }

    fn check(book: &Notebook, max: u64) -> Result<(), FailureReceipt> {
        let digest = format!("{:x}", Sha256::digest(b"abc"));
        let permissions = sources();
        let mut live = grant(&permissions);
        live.max_item_bytes = max;
        preflight(
            TARGET,
            Some(&live),
            book,
            &BTreeMap::from([("file", digest.as_str())]),
        )
    }

    #[test]
    fn authorization_precedes_inventory_diagnostics_even_for_matching_invalid_scopes() {
        let mut book = notebook();
        book.items[0].id.clear();
        let permissions = sources();
        let denied = |target, grant: Option<&ImportGrant<'_>>| {
            let receipt = preflight(target, grant, &book, &BTreeMap::new()).unwrap_err();
            assert!(receipt.target() == target);
            assert_eq!(receipt.reason(), Failure::Unavailable);
            assert_eq!(receipt.quarantine(), Quarantine::default());
            assert_eq!(
                receipt.items().collect::<Vec<_>>(),
                [(1, Held), (2, Held), (3, Held)]
            );
        };
        denied(TARGET, None);
        let live = grant(&permissions);
        let destination = TARGET.destination;
        for scope in [
            ImportScope {
                batch_id: [8; 16],
                ..TARGET
            },
            ImportScope {
                owner: 15,
                ..TARGET
            },
            ImportScope {
                generation: 4,
                ..TARGET
            },
            ImportScope {
                destination: inventory::Scope {
                    tenant_id: 8,
                    ..destination
                },
                ..TARGET
            },
            ImportScope {
                destination: inventory::Scope {
                    notebook_id: [2; 16],
                    ..destination
                },
                ..TARGET
            },
        ] {
            denied(scope, Some(&live));
        }
        for invalid in [0, -1] {
            for scope in [
                ImportScope {
                    batch_id: [0; 16],
                    ..TARGET
                },
                ImportScope {
                    owner: invalid,
                    ..TARGET
                },
                ImportScope {
                    generation: invalid,
                    ..TARGET
                },
                ImportScope {
                    destination: inventory::Scope {
                        tenant_id: invalid,
                        ..destination
                    },
                    ..TARGET
                },
                ImportScope {
                    destination: inventory::Scope {
                        notebook_id: [0; 16],
                        ..destination
                    },
                    ..TARGET
                },
            ] {
                let mut invalid_grant = grant(&permissions);
                invalid_grant.scope = scope;
                invalid_grant.actor = scope.owner;
                denied(scope, Some(&invalid_grant));
            }
        }
        let mut other = grant(&permissions);
        other.actor += 1;
        denied(TARGET, Some(&other));
        assert_eq!(check(&book, 0).unwrap_err().reason(), Failure::Unavailable);
    }

    #[test]
    fn private_permission_does_not_authorize_a_shared_copy_or_locked_root() {
        let mut book = notebook();
        assert_eq!(check(&book, 3), Ok(()));
        book.origin = Origin::SharedCopy;
        assert_eq!(check(&book, 3).unwrap_err().reason(), Failure::Unavailable);
        book.origin = Origin::PrivateOriginal;
        book.state = SourceState::UnknownPassword;
        assert_eq!(check(&book, 3).unwrap_err().reason(), Failure::Unavailable);
    }

    #[test]
    fn mixed_failures_count_each_position_once_and_preserve_the_original() {
        let mut book = notebook();
        book.items.push(file("empty", b""));
        book.items.push(file("large", b"abcd"));
        book.items.push(file("large", b"abcd"));
        book.items.push(file("broken", b"bad"));
        book.items[4].state = SourceState::Unreadable;
        book.items[6].state = SourceState::Unreadable;

        let receipt = check(&book, 3).unwrap_err();
        assert_eq!(receipt.reason(), Failure::Quarantine);
        assert_eq!(receipt.retained(), 7);
        assert_eq!(
            receipt.quarantine(),
            Quarantine {
                corrupt: 2,
                oversized: 2,
                bytes: 11
            }
        );
        assert_eq!(
            receipt.items().collect::<Vec<_>>(),
            [
                (1, Held),
                (2, Held),
                (3, Held),
                (4, Corrupt),
                (5, Oversized),
                (6, Oversized),
                (7, Corrupt)
            ]
        );
        assert_eq!(check(&book, 3), Err(receipt));
        let original = &book.items[4].content;
        assert!(matches!(original, Attachment { bytes, .. } if bytes.as_slice() == b"abcd"));
        book.items.truncate(3);
        assert_eq!(check(&book, 3), Ok(()));
    }

    #[test]
    fn bad_and_missing_digests_are_all_quarantined_without_exposing_payloads() {
        let mut book = notebook();
        book.items[0] = file("file", b"xyz");
        book.items.push(file("second", b"xyz"));
        let rejected = check(&book, 3).unwrap_err();
        assert_eq!(
            rejected.reason(),
            Failure::Invalid(inventory::Error::DigestMismatch)
        );
        assert_eq!(
            rejected.quarantine(),
            Quarantine {
                corrupt: 2,
                oversized: 0,
                bytes: 6
            }
        );
        assert_eq!(
            rejected.items().collect::<Vec<_>>(),
            [(1, Corrupt), (2, Held), (3, Held), (4, Corrupt)]
        );
        let debug = format!("{rejected:?}");
        for hidden in ["private", "xyz", "second", "Corrupt", "abc"] {
            assert!(!debug.contains(hidden));
        }
    }

    #[test]
    fn undecodable_and_invalid_text_differ_from_a_missing_record() {
        let mut book = notebook();
        book.items[0].state = SourceState::Unreadable;
        book.items[1].content = Page {
            title: String::new(),
            text: "a\0b".into(),
        };
        book.items.push(item("missing", "page", RevisionHistory));
        book.items[3].state = SourceState::Missing;
        let receipt = check(&book, 3).unwrap_err();
        assert_eq!(receipt.reason(), Failure::Quarantine);
        assert_eq!(
            receipt.quarantine(),
            Quarantine {
                corrupt: 2,
                oversized: 0,
                bytes: 6
            }
        );
        assert_eq!(
            receipt.items().collect::<Vec<_>>(),
            [
                (1, Corrupt),
                (2, Corrupt),
                (3, Held),
                (4, Unsupported(Reason::AbsentFromSource))
            ]
        );
    }

    #[test]
    fn exact_page_bytes_and_aggregate_text_limits_are_independent() {
        let mut book = notebook();
        book.items[1].content = Page {
            title: String::new(),
            text: "x".repeat(CONTENT_BYTES_MAX),
        };
        assert_eq!(check(&book, u64::MAX), Ok(()));
        book.items.push(item(
            "quote",
            "page",
            Quote {
                origin: Origin::PrivateOriginal,
                source_id: book.id.clone(),
                text: "x".into(),
            },
        ));
        assert_eq!(
            check(&book, u64::MAX).unwrap_err().reason(),
            Failure::Invalid(inventory::Error::ByteLimit)
        );
        book.items.pop();
        book.items[1].content = Page {
            title: String::new(),
            text: "x".repeat(CONTENT_BYTES_MAX + 1),
        };
        let receipt = check(&book, u64::MAX).unwrap_err();
        assert_eq!(receipt.quarantine().oversized, 1);
        assert_eq!(receipt.quarantine().bytes, CONTENT_BYTES_MAX as u64 + 1);
    }

    #[test]
    fn invalid_structure_and_excess_items_never_produce_a_partial_success() {
        let mut book = notebook();
        book.items[1].parent_id = "absent".into();
        assert_eq!(
            check(&book, 3).unwrap_err().reason(),
            Failure::Invalid(inventory::Error::InvalidParent)
        );
        book.items
            .resize_with(inventory::MAX_ITEMS, || file("file", b"abc"));
        assert_eq!(
            check(&book, 3).unwrap_err().reason(),
            Failure::Invalid(inventory::Error::DuplicateId)
        );
        book.items.push(file("last", b"abc"));
        let receipt = check(&book, 3).unwrap_err();
        assert_eq!(
            receipt.reason(),
            Failure::Invalid(inventory::Error::ItemLimit)
        );
        assert_eq!(receipt.items().len(), inventory::MAX_ITEMS + 1);
        assert!(receipt.items().all(|(_, disposition)| disposition == Held));
    }

    #[test]
    fn locked_ancestors_and_lossy_conversions_keep_every_item_at_source() {
        let mut book = notebook();
        book.items[2].state = SourceState::UnknownPassword;
        let receipt = check(&book, 3).unwrap_err();
        assert_eq!(receipt.reason(), Failure::Incomplete);
        assert_eq!(
            receipt.items().collect::<Vec<_>>(),
            [
                (1, Unsupported(Reason::ParentUnavailable)),
                (2, Unsupported(Reason::ParentUnavailable)),
                (3, Unsupported(Reason::UnknownPassword)),
            ]
        );
        book.items[2].state = SourceState::Readable;
        book.items.push(item("history", "page", RevisionHistory));
        book.items.push(item(
            "mail",
            "page",
            EmailReference {
                message_id: "denied".into(),
                quoted_text: String::new(),
            },
        ));
        let receipt = check(&book, 3).unwrap_err();
        assert_eq!(
            receipt.items().collect::<Vec<_>>(),
            [
                (1, Held),
                (2, Lossy(Fallback::PageWithoutUnsupportedItems)),
                (3, Held),
                (4, Unsupported(Reason::HistoryUnsupported)),
                (5, Unsupported(Reason::EmailDenied)),
            ]
        );
    }

    const PAGE: PageScope = PageScope {
        tenant_id: TARGET.destination.tenant_id,
        key: PageKey {
            owner: TARGET.owner,
            section: [3; 16],
            page: PageId::PrivateOriginal([4; 16]),
        },
    };
    const RESTORE: Restore = Restore {
        target: PAGE,
        generation: TARGET.generation,
        expected_head: 2,
        source: 1,
    };

    struct Verifier;

    impl PasswordVerifier for Verifier {
        fn verify_constant_time(&self, candidate: &[u8]) -> bool {
            !candidate.is_empty()
        }
    }

    fn session() -> (ProtectedSection<Verifier>, UnlockHandle) {
        let grant = SectionGrant {
            tenant_id: PAGE.tenant_id,
            owner: PAGE.key.owner,
            actor: PAGE.key.owner,
            generation: RESTORE.generation,
            section: PAGE.key.section,
        };
        let mut section = ProtectedSection::new(grant, Duration::from_secs(10), Verifier).unwrap();
        let epoch = section.unlock(Duration::ZERO, &[1]).unwrap();
        (section, epoch)
    }

    fn history() -> ProtectedPage {
        let revisions = (1..=2)
            .map(|number| Revision {
                number,
                deleted: number == 2,
                grants: Default::default(),
                policy: Policy::Clear,
                title: format!("Private {number}"),
                body: empty_document(),
                attachments: vec![],
                mail_refs: vec![],
            })
            .collect();
        ProtectedPage::load(PAGE, revisions).unwrap()
    }

    fn access(epoch: &UnlockHandle) -> Access<'_> {
        Access {
            handle: epoch,
            now: Duration::ZERO,
            activity: Activity::User,
            tenant_id: PAGE.tenant_id,
            grant_generation: RESTORE.generation,
            live: LiveAccess {
                key: PAGE.key,
                actor: PAGE.key.owner,
                protection: Protection::UnlockedFor(PAGE.key.owner),
                grants: Default::default(),
                readable_mail: Default::default(),
                policy: Policy::Clear,
            },
        }
    }

    #[test]
    fn only_the_explicit_current_session_epoch_can_restore_a_protected_page() {
        let (mut section, old) = session();
        let (_, foreign) = session();
        let mut page = history();
        section.lock();
        let current = section.unlock(Duration::ZERO, &[1]).unwrap();
        for proof in [None, Some(access(&old)), Some(access(&foreign))] {
            let denied = restore_protected(&mut section, &mut page, RESTORE, proof).unwrap_err();
            assert_eq!(denied.reason, RecoveryError::Unavailable);
            assert!(denied.request == RESTORE);
            assert!(!format!("{denied:?}").contains("PageKey"));
        }
        assert_eq!(
            restore_protected(&mut section, &mut page, RESTORE, Some(access(&current))),
            Ok(3)
        );
        let replay = restore_protected(&mut section, &mut page, RESTORE, Some(access(&current)))
            .unwrap_err();
        assert_eq!(replay.reason, RecoveryError::StaleRevision);
        for (number, deleted, source) in [(1, false, None), (2, true, None), (3, false, Some(1))] {
            let view = section.read_version(&page, access(&current), number, |v| {
                (v.deleted, v.restored_from)
            });
            assert_eq!(view, Ok((deleted, source)));
        }
    }

    #[test]
    fn wrong_scope_invalid_revisions_and_policy_failure_leave_the_head_intact() {
        let (mut section, epoch) = session();
        let mut page = history();
        let wrong_owner = PageKey {
            owner: 99,
            ..PAGE.key
        };
        for request in [
            Restore {
                target: PageScope {
                    tenant_id: 8,
                    ..PAGE
                },
                ..RESTORE
            },
            Restore {
                target: PageScope {
                    key: wrong_owner,
                    ..PAGE
                },
                ..RESTORE
            },
            Restore {
                generation: 4,
                ..RESTORE
            },
            Restore {
                generation: 0,
                ..RESTORE
            },
            Restore {
                source: -1,
                ..RESTORE
            },
            Restore {
                expected_head: 0,
                ..RESTORE
            },
        ] {
            let error = restore_protected(&mut section, &mut page, request, Some(access(&epoch)))
                .unwrap_err();
            assert_eq!(error.reason, RecoveryError::Unavailable);
            assert!(error.request == request);
        }
        let mut held = access(&epoch);
        held.live.policy = Policy::LegalHold;
        let error = restore_protected(&mut section, &mut page, RESTORE, Some(held)).unwrap_err();
        assert_eq!(
            error.reason,
            RecoveryError::PolicyBlocked(Policy::LegalHold)
        );
        assert_eq!(
            restore_protected(&mut section, &mut page, RESTORE, Some(access(&epoch))),
            Ok(3)
        );
    }

    #[test]
    fn stale_restore_still_revokes_a_replaced_grant() {
        let (mut section, epoch) = session();
        let mut page = history();
        let mut proof = access(&epoch);
        proof.grant_generation += 1;
        let error = restore_protected(&mut section, &mut page, RESTORE, Some(proof)).unwrap_err();
        assert_eq!(error.reason, RecoveryError::Unavailable);
        assert!(matches!(
            section.unlock(Duration::ZERO, &[1]),
            Err(crate::section_password_lock::LockError::Revoked)
        ));
    }

    #[test]
    fn invalid_restore_at_expiry_cannot_reuse_the_handle_after_clock_rollback() {
        let (mut section, epoch) = session();
        let mut page = history();
        let invalid = Restore {
            source: 0,
            ..RESTORE
        };
        for (request, seconds) in [(invalid, 10), (RESTORE, 9)] {
            let mut proof = access(&epoch);
            proof.now = Duration::from_secs(seconds);
            let error =
                restore_protected(&mut section, &mut page, request, Some(proof)).unwrap_err();
            assert_eq!(error.reason, RecoveryError::Unavailable);
        }
        let fresh = section.unlock(Duration::from_secs(10), &[1]).unwrap();
        let mut proof = access(&fresh);
        proof.now = Duration::from_secs(10);
        assert_eq!(
            restore_protected(&mut section, &mut page, RESTORE, Some(proof)),
            Ok(3)
        );
    }

    #[test]
    fn expired_revoked_and_replaced_grants_cannot_reuse_an_unlock() {
        let mut page = history();
        for case in 0..4 {
            let (mut section, epoch) = session();
            let mut proof = access(&epoch);
            let mut request = RESTORE;
            match case {
                0 => proof.now = Duration::from_secs(10),
                1 => section.revoke(),
                2 => {
                    request.generation += 1;
                    proof.grant_generation = request.generation;
                }
                _ => proof.live.protection = Protection::Open,
            }
            let now = proof.now;
            let error =
                restore_protected(&mut section, &mut page, request, Some(proof)).unwrap_err();
            assert_eq!(error.reason, RecoveryError::Unavailable);
            assert!(section.is_locked(now));
        }
    }
}
