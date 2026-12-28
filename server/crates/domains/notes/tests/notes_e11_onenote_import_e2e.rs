//! E11 (#1114) admission and replay of decoded OneNote inventories in memory.

use setjoin_notes::canonical::{CONTENT_BYTES_MAX, FILES_MAX};
use setjoin_notes::notebook_import_preflight::{
    self as inventory, Error, Fallback, Scope, MAX_ATTACHMENTS, MAX_BYTES, MAX_DEPTH, MAX_ITEMS,
    MAX_PAGES, MAX_SECTIONS,
};
use setjoin_notes::onenote_import::{
    self as import, ImportLedger, Notebook, Origin, Outcome, Permissions, PlannedContent, Reason,
    SourceContent, SourceItem, SourceState,
};
use setjoin_notes::onenote_preflight::{
    preflight, Disposition, Failure, ImportGrant, ImportScope, Quarantine,
};
use std::collections::BTreeMap;

const TARGET: ImportScope = ImportScope {
    destination: Scope {
        tenant_id: 11,
        notebook_id: [2; 16],
    },
    owner: 23,
    generation: 4,
    batch_id: [5; 16],
};
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn sources() -> Permissions {
    let mut sources = Permissions::default();
    sources.private_originals.insert("book".into());
    sources
}

fn grant(sources: &Permissions) -> ImportGrant<'_> {
    ImportGrant {
        scope: TARGET,
        actor: TARGET.owner,
        sources,
        max_item_bytes: MAX_BYTES,
    }
}

fn item(id: &str, parent: &str, content: SourceContent) -> SourceItem {
    SourceItem {
        id: id.into(),
        parent_id: parent.into(),
        state: SourceState::Readable,
        content,
    }
}

fn page(id: &str, text: String) -> SourceItem {
    item(
        id,
        "section",
        SourceContent::Page {
            title: id.into(),
            text,
        },
    )
}

fn file(id: &str, parent: &str) -> SourceItem {
    item(
        id,
        parent,
        SourceContent::Attachment {
            name: format!("{id}.txt"),
            bytes: b"abc".to_vec(),
        },
    )
}

fn notebook() -> Notebook {
    Notebook {
        id: "book".into(),
        title: "Field notes".into(),
        origin: Origin::PrivateOriginal,
        state: SourceState::Readable,
        items: vec![
            item(
                "section",
                "book",
                SourceContent::Section {
                    title: "Walks".into(),
                },
            ),
            page("p0", "map".into()),
        ],
    }
}

#[test]
fn full_inventory_accepts_each_ceiling_and_rejects_one_more_of_each_kind() {
    let sources = sources();
    let live = grant(&sources);
    let mut book = notebook();
    let group = |i| {
        item(
            &format!("g{i}"),
            "book",
            SourceContent::SectionGroup {
                title: format!("Group {i}"),
            },
        )
    };
    book.items.extend((1..MAX_SECTIONS).map(group));
    book.items
        .extend((1..MAX_PAGES).map(|i| page(&format!("p{i}"), String::new())));
    let ids: Vec<_> = (0..MAX_ATTACHMENTS).map(|i| format!("f{i}")).collect();
    let manifest = ids.iter().map(|id| (id.as_str(), ABC)).collect();
    for (i, id) in ids.iter().enumerate() {
        book.items.push(file(id, &format!("p{}", i % MAX_PAGES)));
    }
    let link = |i| {
        item(
            &format!("link{i}"),
            "p0",
            SourceContent::InternalLink {
                target_page_id: "p1".into(),
            },
        )
    };
    book.items.extend((book.items.len()..MAX_ITEMS).map(link));
    assert_eq!(preflight(TARGET, Some(&live), &book, &manifest), Ok(()));

    book.items.push(link(MAX_ITEMS));
    let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Invalid(Error::ItemLimit));
    assert_eq!(rejected.retained(), MAX_ITEMS + 1);
    assert!(rejected
        .items()
        .eq((1..=MAX_ITEMS + 1).map(|i| (i, Disposition::Held))));

    // Replace a link to isolate each type limit from the total item limit.
    book.items.truncate(MAX_ITEMS - 1);
    for (extra, expected) in [
        (group(MAX_SECTIONS), Error::SectionLimit),
        (page("extra", String::new()), Error::PageLimit),
        (file("extra", "p0"), Error::AttachmentLimit),
    ] {
        book.items.push(extra);
        let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
        assert_eq!(rejected.reason(), Failure::Invalid(expected));
        assert_eq!(rejected.retained(), MAX_ITEMS);
        book.items.pop();
    }
}

#[test]
fn attachment_leaf_counts_toward_depth_even_when_its_section_is_locked() {
    let sources = sources();
    let live = grant(&sources);
    let mut book = notebook();
    let manifest = BTreeMap::from([("map", ABC)]);
    book.items.push(file("map", "p0"));
    let nest_section = |book: &mut Notebook, i: usize| {
        let id = format!("group{i}");
        let parent = std::mem::replace(&mut book.items[0].parent_id, id.clone());
        book.items.push(item(
            &id,
            &parent,
            SourceContent::SectionGroup {
                title: format!("Group {i}"),
            },
        ));
    };
    // Root, section, page and file already occupy four levels.
    for i in 4..MAX_DEPTH {
        nest_section(&mut book, i);
    }
    assert_eq!(preflight(TARGET, Some(&live), &book, &manifest), Ok(()));
    book.items[0].state = SourceState::UnknownPassword;
    assert_eq!(
        preflight(TARGET, Some(&live), &book, &manifest)
            .unwrap_err()
            .reason(),
        Failure::Incomplete
    );
    nest_section(&mut book, MAX_DEPTH);
    let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Invalid(Error::DepthLimit));
    assert_eq!(rejected.retained(), book.items.len());
}

#[test]
fn repeated_blob_counts_per_page_and_requires_each_digest_again_on_retry() {
    let sources = sources();
    let live = grant(&sources);
    let mut book = notebook();
    book.items.push(page("p1", String::new()));
    let ids: Vec<_> = (0..=FILES_MAX).map(|i| format!("f{i}")).collect();
    let mut manifest: BTreeMap<_, _> = ids.iter().map(|id| (id.as_str(), ABC)).collect();
    book.items.extend(ids.iter().map(|id| file(id, "p0")));
    let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Invalid(Error::AttachmentLimit));
    assert_eq!(rejected.quarantine(), Quarantine::default());

    book.items.last_mut().unwrap().parent_id = "p1".into();
    assert_eq!(preflight(TARGET, Some(&live), &book, &manifest), Ok(()));
    let mut ledger = ImportLedger::default();
    let plan = import::preflight(&book, &sources, &ledger);
    assert_eq!(plan.outcome, Outcome::Complete);
    assert_eq!(plan.blobs.len(), 1);
    assert_eq!(plan.blobs.get(ABC).copied(), Some(b"abc".as_slice()));
    assert_eq!(plan.pending.len(), book.items.len() + 1);
    let attachments: BTreeMap<_, _> = plan
        .pending
        .iter()
        .filter_map(|step| match &step.content {
            PlannedContent::Attachment { sha256, .. } => Some((step.source_id, sha256.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(attachments, manifest);
    ledger.record_blob_committed(ABC);

    manifest.remove("f0");
    let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Invalid(Error::DigestMismatch));
    assert_eq!(rejected.items().nth(3), Some((4, Disposition::Corrupt)));
    assert_eq!(
        rejected.quarantine(),
        Quarantine {
            corrupt: 1,
            oversized: 0,
            bytes: 3
        }
    );

    manifest.insert("f0", ABC);
    assert_eq!(preflight(TARGET, Some(&live), &book, &manifest), Ok(()));
    let retry = import::preflight(&book, &sources, &ledger);
    assert_eq!(retry.pending, plan.pending);
    assert!(retry.blobs.is_empty());
    for step in &retry.pending {
        ledger.record_committed(step);
    }
    let done = import::preflight(&book, &sources, &ledger);
    assert_eq!(done.outcome, Outcome::Complete);
    assert!(done.pending.is_empty() && done.blobs.is_empty());
}

#[test]
fn local_byte_cap_quarantines_each_association_only_after_live_admission() {
    let sources = sources();
    let mut live = grant(&sources);
    let mut book = notebook();
    book.items
        .extend([file("first", "p0"), file("second", "p0")]);
    let manifest = BTreeMap::from([("first", ABC), ("second", ABC)]);
    live.max_item_bytes = 3;
    assert_eq!(preflight(TARGET, Some(&live), &book, &manifest), Ok(()));
    live.max_item_bytes = 2;
    let next = ImportScope {
        generation: TARGET.generation + 1,
        ..TARGET
    };
    let denied = preflight(next, Some(&live), &book, &manifest).unwrap_err();
    assert!(denied.target() == next);
    assert_eq!(denied.reason(), Failure::Unavailable);
    assert_eq!(denied.quarantine(), Quarantine::default());
    assert!(denied.items().eq((1..=4).map(|i| (i, Disposition::Held))));

    live.scope = next;
    let rejected = preflight(next, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Quarantine);
    assert_eq!(
        rejected.quarantine(),
        Quarantine {
            corrupt: 0,
            oversized: 3,
            bytes: 9
        }
    );
    assert_eq!(
        rejected.items().collect::<Vec<_>>(),
        [
            (1, Disposition::Held),
            (2, Disposition::Oversized),
            (3, Disposition::Oversized),
            (4, Disposition::Oversized),
        ]
    );
}

#[test]
fn generous_local_policy_cannot_raise_the_canonical_page_limit() {
    let sources = sources();
    let live = grant(&sources);
    let mut book = notebook();
    let manifest = BTreeMap::new();
    let text = "é".repeat(CONTENT_BYTES_MAX / 2);
    book.items[1] = page("p0", text.clone());
    assert_eq!(preflight(TARGET, Some(&live), &book, &manifest), Ok(()));

    book.items[1] = page("p0", text + "x");
    let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Quarantine);
    assert_eq!(
        rejected.items().collect::<Vec<_>>(),
        [(1, Disposition::Held), (2, Disposition::Oversized)]
    );
    assert_eq!(
        rejected.quarantine(),
        Quarantine {
            oversized: 1,
            corrupt: 0,
            bytes: CONTENT_BYTES_MAX as u64 + 1,
        }
    );
}

#[test]
fn utf8_quote_shares_page_budget_even_when_permission_is_revoked() {
    let mut sources = sources();
    sources.shared_copies.insert("ref".into());
    let mut book = notebook();
    let manifest = BTreeMap::new();
    book.items[1] = page("p0", "a".repeat(CONTENT_BYTES_MAX - 2));
    book.items.push(item(
        "quote",
        "p0",
        SourceContent::Quote {
            origin: Origin::SharedCopy,
            source_id: "ref".into(),
            text: "é".into(),
        },
    ));
    assert_eq!(
        preflight(TARGET, Some(&grant(&sources)), &book, &manifest),
        Ok(())
    );
    sources.shared_copies.clear();
    let live = grant(&sources);
    let report = inventory::preflight(
        TARGET.destination,
        TARGET.destination,
        &book,
        &sources,
        &manifest,
    )
    .unwrap();
    assert!(!report.blocked);
    assert!(report
        .unsupported()
        .map(|item| item.source_id)
        .eq(["quote"]));
    let rejected = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(rejected.reason(), Failure::Incomplete);
    assert_eq!(
        rejected.items().collect::<Vec<_>>(),
        [
            (1, Disposition::Held),
            (2, Disposition::Lossy(Fallback::PageWithoutUnsupportedItems)),
            (3, Disposition::Unsupported(Reason::SharedCopyDenied)),
        ]
    );

    book.items[1] = page("p0", "a".repeat(CONTENT_BYTES_MAX - 1));
    let over = preflight(TARGET, Some(&live), &book, &manifest).unwrap_err();
    assert_eq!(over.reason(), Failure::Invalid(Error::ByteLimit));
    assert_eq!(over.quarantine(), Quarantine::default());
}
