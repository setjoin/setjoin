#![forbid(unsafe_code)]

use setjoin_notes::onenote_import::{
    preflight,
    Classification::{self, *},
    ImportLedger, ImportPlan, ItemKind, Notebook, Origin, Outcome, Permissions, PlannedContent,
    PlannedItem, Reason, SourceContent, SourceItem, SourceState,
};
use std::collections::BTreeSet;

fn item(id: &str, parent: &str, content: SourceContent) -> SourceItem {
    SourceItem {
        id: id.into(),
        parent_id: parent.into(),
        state: SourceState::Readable,
        content,
    }
}

fn page(id: &str, parent: &str) -> SourceItem {
    item(
        id,
        parent,
        SourceContent::Page {
            title: "2024-06-15".into(),
            text: "First line\n  第二行".into(),
        },
    )
}

fn link(id: &str, target: &str) -> SourceItem {
    item(
        id,
        "a",
        SourceContent::InternalLink {
            target_page_id: target.into(),
        },
    )
}

fn attachment(id: &str, page: &str) -> SourceItem {
    item(
        id,
        page,
        SourceContent::Attachment {
            name: format!("{id}.txt"),
            bytes: b"abc".to_vec(),
        },
    )
}

fn notebook() -> Notebook {
    use SourceContent::*;
    Notebook {
        id: "book".into(),
        title: "Field notes".into(),
        origin: Origin::PrivateOriginal,
        state: SourceState::Readable,
        items: vec![
            link("see-b", "b"),
            page("b", "deep"),
            item(
                "deep",
                "group",
                Section {
                    title: "Walks".into(),
                },
            ),
            attachment("one", "a"),
            item(
                "group",
                "book",
                SectionGroup {
                    title: "Travel".into(),
                },
            ),
            item(
                "flat",
                "book",
                Section {
                    title: "Inbox".into(),
                },
            ),
            page("a", "flat"),
            attachment("two", "b"),
        ],
    }
}

fn grants() -> Permissions {
    Permissions {
        private_originals: BTreeSet::from(["book".into()]),
        ..Permissions::default()
    }
}

fn planned<'p, 'a>(plan: &'p ImportPlan<'a>, id: &str) -> &'p PlannedItem<'a> {
    plan.pending
        .iter()
        .find(|i| i.source_id == id)
        .expect("planned source")
}

fn classification(plan: &ImportPlan<'_>, id: &str) -> Classification {
    plan.diagnostics
        .iter()
        .find(|d| d.source_id == id)
        .expect("classified source")
        .classification
}

#[test]
fn deterministic_hierarchy_text_forward_links_and_content_addressed_blobs() {
    let book = notebook();
    let mut reversed = notebook();
    reversed.items.reverse();
    let ledger = ImportLedger::default();
    let plan = preflight(&book, &grants(), &ledger);
    assert_eq!(plan, preflight(&reversed, &grants(), &ledger));
    assert_eq!(plan.outcome, Outcome::Complete);
    assert_eq!(plan.diagnostics.len(), 1 + book.items.len());
    assert!(plan
        .diagnostics
        .iter()
        .all(|d| d.classification == Convertible));
    assert_eq!(plan.left_at_source().count(), 0);
    assert_eq!(planned(&plan, "book").parent_id, None);
    for (child, parent) in [
        ("group", "book"),
        ("deep", "group"),
        ("b", "deep"),
        ("flat", "book"),
        ("a", "flat"),
        ("one", "a"),
        ("two", "b"),
        ("see-b", "a"),
    ] {
        let parent_id = &planned(&plan, parent).target_id;
        assert_eq!(planned(&plan, child).parent_id.as_ref(), Some(parent_id));
        assert_ne!(parent_id, parent);
    }
    assert_eq!(
        planned(&plan, "b").content,
        PlannedContent::Page {
            title: "2024-06-15",
            text: "First line\n  第二行",
        }
    );
    assert_eq!(
        planned(&plan, "see-b").content,
        PlannedContent::InternalLink {
            target_id: planned(&plan, "b").target_id.clone()
        }
    );
    let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(plan.blobs.len(), 1);
    assert_eq!(plan.blobs.get(sha).copied(), Some(b"abc".as_slice()));
    for (id, name) in [("one", "one.txt"), ("two", "two.txt")] {
        assert_eq!(
            planned(&plan, id).content,
            PlannedContent::Attachment {
                name,
                sha256: sha.into()
            }
        );
    }
}

#[test]
fn every_interruption_replays_only_the_uncommitted_suffix() {
    let book = notebook();
    let plan = preflight(&book, &grants(), &ImportLedger::default());
    assert_eq!(plan.pending.len(), 1 + book.items.len());
    for cut in 0..=plan.pending.len() {
        let mut ledger = ImportLedger::default();
        let mut targets = BTreeSet::new();
        let mut uploaded = false;
        for step in plan.pending.iter().take(cut) {
            if let Some(parent) = &step.parent_id {
                assert!(targets.contains(parent));
            }
            if let PlannedContent::InternalLink { target_id } = &step.content {
                assert!(targets.contains(target_id));
            }
            assert!(targets.insert(step.target_id.clone()));
            uploaded |= matches!(step.content, PlannedContent::Attachment { .. });
            ledger.record_committed(step);
        }
        let retry = preflight(&book, &grants(), &ledger);
        assert_eq!(retry.outcome, Outcome::Complete);
        assert_eq!(retry.pending, plan.pending[cut..]);
        assert_eq!(retry.blobs.is_empty(), uploaded);
        for step in &retry.pending {
            assert!(targets.insert(step.target_id.clone()));
            ledger.record_committed(step);
        }
        assert_eq!(targets.len(), 1 + book.items.len());
        let done = preflight(&book, &grants(), &ledger);
        assert!(done.pending.is_empty() && done.blobs.is_empty());
        assert_eq!(done.outcome, Outcome::Complete);
    }
}

#[test]
fn uploaded_blob_survives_interruption_before_either_association() {
    let book = notebook();
    let mut ledger = ImportLedger::default();
    let plan = preflight(&book, &grants(), &ledger);
    for digest in plan.blobs.keys() {
        ledger.record_blob_committed(digest);
    }
    let retry = preflight(&book, &grants(), &ledger);
    assert!(retry.blobs.is_empty());
    assert_eq!(retry.pending, plan.pending);
}

#[test]
fn unlocking_a_section_restores_its_subtree_and_link_without_recreating_the_book() {
    let mut locked = notebook();
    for source in &mut locked.items {
        if source.id == "deep" {
            source.state = SourceState::UnknownPassword;
        }
    }
    let mut ledger = ImportLedger::default();
    let partial = preflight(&locked, &grants(), &ledger);
    assert_eq!(partial.outcome, Outcome::Partial);
    assert_eq!(
        classification(&partial, "deep"),
        Protected(Reason::UnknownPassword)
    );
    assert_eq!(
        classification(&partial, "b"),
        PreserveOnly(Reason::ParentUnavailable)
    );
    assert_eq!(
        classification(&partial, "see-b"),
        PreserveOnly(Reason::TargetUnavailable)
    );
    for step in &partial.pending {
        ledger.record_committed(step);
    }
    let unlocked = notebook();
    let retry = preflight(&unlocked, &grants(), &ledger);
    assert_eq!(retry.outcome, Outcome::Complete);
    assert_eq!(
        retry
            .pending
            .iter()
            .map(|i| i.source_id)
            .collect::<Vec<_>>(),
        ["deep", "b", "two", "see-b"]
    );
    assert_eq!(
        planned(&retry, "deep").parent_id.as_ref(),
        Some(&planned(&partial, "group").target_id)
    );
    assert!(retry.blobs.is_empty());
}

#[test]
fn losses_are_itemized_and_stay_partial_on_replay() {
    let mut book = notebook();
    book.items
        .push(item("old", "a", SourceContent::RevisionHistory));
    book.items.push(link("dangling", "absent-page"));
    for (id, state) in [
        ("lost", SourceState::Missing),
        ("password", SourceState::UnknownPassword),
        ("drm", SourceState::DrmProtected),
        ("unknown", SourceState::UnknownProtection),
    ] {
        let mut source = page(id, "flat");
        source.state = state;
        book.items.push(source);
    }
    book.items.push(attachment("hidden", "password"));
    for source in &mut book.items {
        if source.id == "two" {
            source.state = SourceState::Unreadable;
        }
        if source.id == "b" {
            source.state = SourceState::Missing;
        }
    }
    let mut ledger = ImportLedger::default();
    let plan = preflight(&book, &grants(), &ledger);
    assert_eq!(plan.outcome, Outcome::Partial);
    assert_eq!(plan.diagnostics.len(), 1 + book.items.len());
    let losses = [
        (
            "old",
            ItemKind::RevisionHistory,
            PreserveOnly(Reason::HistoryUnsupported),
        ),
        (
            "dangling",
            ItemKind::InternalLink,
            Missing(Reason::TargetMissing),
        ),
        (
            "see-b",
            ItemKind::InternalLink,
            PreserveOnly(Reason::TargetUnavailable),
        ),
        ("b", ItemKind::Page, Missing(Reason::AbsentFromSource)),
        ("lost", ItemKind::Page, Missing(Reason::AbsentFromSource)),
        (
            "two",
            ItemKind::Attachment,
            Unreadable(Reason::CannotDecode),
        ),
        (
            "hidden",
            ItemKind::Attachment,
            PreserveOnly(Reason::ParentUnavailable),
        ),
        (
            "password",
            ItemKind::Page,
            Protected(Reason::UnknownPassword),
        ),
        ("drm", ItemKind::Page, Protected(Reason::Drm)),
        (
            "unknown",
            ItemKind::Page,
            Protected(Reason::UnknownProtection),
        ),
    ];
    assert_eq!(plan.left_at_source().count(), losses.len());
    for (id, kind, expected) in losses {
        assert_eq!(classification(&plan, id), expected, "source {id}");
        assert!(plan
            .left_at_source()
            .any(|d| d.source_id == id && d.kind == kind));
        assert!(!plan.pending.iter().any(|i| i.source_id == id));
    }
    assert_eq!(classification(&plan, "a"), Convertible);
    for step in &plan.pending {
        ledger.record_committed(step);
    }
    let retry = preflight(&book, &grants(), &ledger);
    assert!(retry.pending.is_empty());
    assert_eq!(retry.diagnostics, plan.diagnostics);
    assert_eq!(retry.outcome, Outcome::Partial);
}

#[test]
fn locked_or_unauthorized_root_blocks_the_entire_tree() {
    let mut book = notebook();
    let ledger = ImportLedger::default();
    for (origin, denied) in [
        (Origin::PrivateOriginal, Reason::OriginalDenied),
        (Origin::SharedCopy, Reason::SharedCopyDenied),
    ] {
        book.origin = origin;
        let mut permissions = Permissions::default();
        permissions.email_references.insert("book".into());
        match origin {
            Origin::PrivateOriginal => permissions.shared_copies.insert("book".into()),
            Origin::SharedCopy => permissions.private_originals.insert("book".into()),
        };
        let plan = preflight(&book, &permissions, &ledger);
        assert_eq!(classification(&plan, "book"), Protected(denied));
        assert_eq!(plan.outcome, Outcome::Blocked);
        assert!(plan.pending.is_empty() && plan.blobs.is_empty());
        assert_eq!(plan.left_at_source().count(), book.items.len() + 1);
        assert!(!format!("{plan:?}").contains("First line"));
    }
    book.origin = Origin::PrivateOriginal;
    book.state = SourceState::UnknownProtection;
    let plan = preflight(&book, &grants(), &ledger);
    assert_eq!(plan.outcome, Outcome::Blocked);
    assert!(plan.pending.is_empty() && plan.blobs.is_empty());
}

#[test]
fn each_quote_requires_its_own_grant_and_mail_is_always_zero_copy() {
    let mut book = notebook();
    for (id, origin, text) in [
        ("private", Origin::PrivateOriginal, "secret original"),
        ("shared", Origin::SharedCopy, "secret copy"),
    ] {
        book.items.push(item(
            id,
            "a",
            SourceContent::Quote {
                origin,
                source_id: "ref".into(),
                text: text.into(),
            },
        ));
    }
    book.items.push(item(
        "mail",
        "a",
        SourceContent::EmailReference {
            message_id: "ref".into(),
            quoted_text: "secret mail".into(),
        },
    ));
    let mut grants = grants();
    let mut ledger = ImportLedger::default();
    for mask in 0..8 {
        grants.private_originals.remove("ref");
        grants.shared_copies.clear();
        grants.email_references.clear();
        if mask & 1 != 0 {
            grants.private_originals.insert("ref".into());
        }
        if mask & 2 != 0 {
            grants.shared_copies.insert("ref".into());
        }
        if mask & 4 != 0 {
            grants.email_references.insert("ref".into());
        }
        let plan = preflight(&book, &grants, &ledger);
        let rendered = format!("{plan:?}");
        assert_eq!(rendered.contains("secret original"), mask & 1 != 0);
        assert_eq!(rendered.contains("secret copy"), mask & 2 != 0);
        assert!(!rendered.contains("secret mail"));
        for (id, bit, reason) in [
            ("private", 1, Reason::OriginalDenied),
            ("shared", 2, Reason::SharedCopyDenied),
            ("mail", 4, Reason::EmailDenied),
        ] {
            let authorized = mask & bit != 0;
            assert_eq!(plan.pending.iter().any(|i| i.source_id == id), authorized);
            assert_eq!(
                classification(&plan, id),
                if authorized {
                    Convertible
                } else {
                    Protected(reason)
                }
            );
        }
        if mask == 7 {
            assert_eq!(plan.outcome, Outcome::Complete);
            assert_eq!(
                planned(&plan, "mail").content,
                PlannedContent::EmailReference { message_id: "ref" }
            );
            for step in &plan.pending {
                ledger.record_committed(step);
            }
        } else {
            assert_eq!(plan.outcome, Outcome::Partial);
        }
    }
    grants.private_originals.remove("ref");
    let revoked = preflight(&book, &grants, &ledger);
    assert_eq!(revoked.outcome, Outcome::Partial);
    assert_eq!(
        classification(&revoked, "private"),
        Protected(Reason::OriginalDenied)
    );
    assert!(!format!("{revoked:?}").contains("secret original"));
}

#[test]
fn changed_payload_does_not_create_a_second_copy_or_reuse_a_stale_link() {
    let mut book = notebook();
    let mut ledger = ImportLedger::default();
    for step in &preflight(&book, &grants(), &ledger).pending {
        ledger.record_committed(step);
    }
    for source in &mut book.items {
        match &mut source.content {
            SourceContent::Attachment { bytes, .. } if source.id == "one" => bytes.push(0),
            SourceContent::Page { text, .. } if source.id == "b" => text.push('!'),
            _ => {}
        }
    }
    let plan = preflight(&book, &grants(), &ledger);
    assert_eq!(plan.outcome, Outcome::Partial);
    assert!(plan.pending.is_empty() && plan.blobs.is_empty());
    assert_eq!(
        classification(&plan, "one"),
        PreserveOnly(Reason::SourceChanged)
    );
    assert_eq!(
        classification(&plan, "b"),
        PreserveOnly(Reason::SourceChanged)
    );
    assert_eq!(
        classification(&plan, "see-b"),
        PreserveOnly(Reason::TargetUnavailable)
    );
}

#[test]
fn malformed_hierarchy_never_picks_a_duplicate_or_forgets_a_cycle() {
    let mut book = notebook();
    book.items.push(page("b", "flat"));
    book.items.push(page("orphan", "absent"));
    book.items.push(page("wrong", "book"));
    book.items.push(page("", "flat"));
    book.items.push(item(
        "cycle",
        "cycle",
        SourceContent::SectionGroup {
            title: "Loop".into(),
        },
    ));
    let plan = preflight(&book, &grants(), &ImportLedger::default());
    assert_eq!(plan.outcome, Outcome::Partial);
    assert_eq!(plan.diagnostics.len(), book.items.len() + 1);
    assert_eq!(
        plan.left_at_source()
            .filter(|d| d.source_id == "b" && d.classification == Unreadable(Reason::DuplicateId))
            .count(),
        2
    );
    assert_eq!(
        classification(&plan, "orphan"),
        Missing(Reason::InvalidParent)
    );
    assert_eq!(
        classification(&plan, "wrong"),
        Unreadable(Reason::InvalidParent)
    );
    assert_eq!(classification(&plan, ""), Unreadable(Reason::EmptyId));
    assert_eq!(
        classification(&plan, "cycle"),
        Unreadable(Reason::ParentCycle)
    );
    assert_eq!(
        classification(&plan, "two"),
        PreserveOnly(Reason::ParentUnavailable)
    );
}
