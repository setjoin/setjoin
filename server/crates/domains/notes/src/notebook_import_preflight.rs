//! E11 Stage A. Check a complete, decoded OneNote inventory in memory.
//! Supply a verified destination grant and current source permissions. Decode
//! links as separate items, never as active markup in authored plain text.
//! No paths are resolved and no blobs, receipts or destination writes escape.
#![forbid(unsafe_code)]

use crate::canonical::{valid_filename, CONTENT_BYTES_MAX, FILES_MAX, TITLE_MAX};
pub use crate::hierarchy_cycle_guard::MAX_DEPTH;
pub use crate::notebook_export_cap::Scope;
use crate::onenote_import::{
    self, Classification as Conversion, ImportLedger, ImportPlan, ItemKind, Notebook, Outcome,
    Permissions, PlannedContent, Reason, SourceContent, SourceItem, SourceState,
};
pub use crate::section_export_plan::{MAX_ATTACHMENTS, MAX_BYTES, MAX_PAGES, MAX_SECTIONS};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

/// Groups share the section budget. The inventory also has room for four
/// auxiliary items per page on average (links, history and references).
pub const MAX_ITEMS: usize = MAX_SECTIONS + MAX_PAGES + MAX_ATTACHMENTS + MAX_PAGES * 4;
const MAX_ID_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unavailable,
    ItemLimit,
    SectionLimit,
    PageLimit,
    AttachmentLimit,
    DepthLimit,
    ByteLimit,
    InvalidId,
    DuplicateId,
    InvalidParent,
    UnsafeName,
    UnsafeReference,
    InvalidAttachment,
    DigestMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fallback {
    PageWithoutUnsupportedItems,
    MailReferenceOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Classification {
    Supported,
    LossyFallback(Fallback),
    Unsupported(Reason),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Item<'a> {
    pub source_id: &'a str,
    pub parent_id: Option<&'a str>,
    pub kind: ItemKind,
    pub classification: Classification,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Report<'a> {
    /// An inaccessible notebook cannot be imported, even partially.
    pub blocked: bool,
    /// Root first, siblings by ID, internal links after their endpoints.
    pub items: Vec<Item<'a>>,
}

impl<'a> Report<'a> {
    pub fn unsupported(&self) -> impl Iterator<Item = &Item<'a>> {
        self.items
            .iter()
            .filter(|item| matches!(item.classification, Classification::Unsupported(_)))
    }
}

type Index<'a> = BTreeMap<&'a str, &'a SourceItem>;

// Only local, opaque tokens can be endpoints. Never decode escapes or
// interpret an ID as a URI, filesystem path or destination selector.
fn local_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !id.starts_with('.')
        && !id.ends_with('.')
}

fn check_name(raw: &str, max: usize) -> Result<(), Error> {
    if raw.len() > max.saturating_mul(4) || raw.chars().count() > max {
        return Err(Error::UnsafeName);
    }
    // Check compatibility forms, but never rewrite or merge source names.
    let name: String = raw.nfkc().collect();
    if !valid_filename(&name)
        || name.trim() != name
        || name.ends_with('.')
        || name.contains([':', '?', '*', '"', '<', '>', '|', '∕', '⁄', '⧵'])
        || name.chars().any(|c| {
            matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        || name
            .as_bytes()
            .windows(3)
            .any(|w| matches!(w, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
    {
        return Err(Error::UnsafeName);
    }
    Ok(())
}

// Count the notebook as level one. Bound even disconnected cycles and
// locked subtrees independently of the planner's permission decisions.
fn check_parent(item: &SourceItem, root: &str, index: &Index<'_>) -> Result<(), Error> {
    use SourceContent::*;
    let mut parent = item.parent_id.as_str();
    let container = index.get(parent).map(|node| &node.content);
    let valid = match item.content {
        SectionGroup { .. } | Section { .. } => {
            parent == root || matches!(container, Some(SectionGroup { .. }))
        }
        Page { .. } => matches!(container, Some(Section { .. })),
        _ => matches!(container, Some(Page { .. })),
    };
    if !valid {
        return Err(Error::InvalidParent);
    }
    for _ in 1..MAX_DEPTH {
        if parent == root {
            return Ok(());
        }
        parent = &index.get(parent).ok_or(Error::InvalidParent)?.parent_id;
    }
    Err(Error::DepthLimit)
}

#[derive(Default)]
struct Budget<'a> {
    sections: usize,
    pages: usize,
    attachments: usize,
    files_per_page: BTreeMap<&'a str, usize>,
    text_per_page: BTreeMap<&'a str, usize>,
    bytes: u64,
}

fn charge(used: &mut usize, amount: usize, limit: usize, error: Error) -> Result<(), Error> {
    *used = used
        .checked_add(amount)
        .filter(|&n| n <= limit)
        .ok_or(error)?;
    Ok(())
}

impl<'a> Budget<'a> {
    fn text(&mut self, page: &'a str, text: &str) -> Result<(), Error> {
        charge(
            self.text_per_page.entry(page).or_default(),
            text.len(),
            CONTENT_BYTES_MAX,
            Error::ByteLimit,
        )?;
        self.payload(text.len())
    }

    fn payload(&mut self, size: usize) -> Result<(), Error> {
        let size = u64::try_from(size).map_err(|_| Error::ByteLimit)?;
        self.bytes = self
            .bytes
            .checked_add(size)
            .filter(|&n| n <= MAX_BYTES)
            .ok_or(Error::ByteLimit)?;
        Ok(())
    }

    fn check(&mut self, item: &'a SourceItem) -> Result<(), Error> {
        use SourceContent::*;
        let readable = item.state == SourceState::Readable;
        match &item.content {
            SectionGroup { title } | Section { title } => {
                charge(&mut self.sections, 1, MAX_SECTIONS, Error::SectionLimit)?;
                if readable || !title.is_empty() {
                    check_name(title, TITLE_MAX)?;
                }
            }
            Page { title, text } => {
                charge(&mut self.pages, 1, MAX_PAGES, Error::PageLimit)?;
                // Like Notes page creation, preserve untitled pages.
                if !title.is_empty() {
                    check_name(title, TITLE_MAX)?;
                }
                self.text(&item.id, text)?;
            }
            Attachment { name, bytes } => {
                charge(
                    &mut self.attachments,
                    1,
                    MAX_ATTACHMENTS,
                    Error::AttachmentLimit,
                )?;
                charge(
                    self.files_per_page.entry(&item.parent_id).or_default(),
                    1,
                    FILES_MAX,
                    Error::AttachmentLimit,
                )?;
                if readable && bytes.is_empty() {
                    return Err(Error::InvalidAttachment);
                }
                if readable || !name.is_empty() || !bytes.is_empty() {
                    check_name(name, 255)?;
                }
                self.payload(bytes.len())?;
            }
            InternalLink { target_page_id } => check_reference(target_page_id)?,
            Quote {
                source_id, text, ..
            } => {
                check_reference(source_id)?;
                self.text(&item.parent_id, text)?;
            }
            EmailReference {
                message_id,
                quoted_text,
            } => {
                check_reference(message_id)?;
                self.text(&item.parent_id, quoted_text)?;
            }
            RevisionHistory => {}
        }
        Ok(())
    }
}

fn check_reference(id: &str) -> Result<(), Error> {
    if !local_id(id) {
        return Err(Error::UnsafeReference);
    }
    Ok(())
}

/// The expected manifest must bind exactly one lowercase SHA-256 hex string
/// to each nonempty attachment's source ID, including repeated blob content.
/// Supply it independently of the decoded bytes. Reuse the planner's hashes
/// with a fresh, empty ledger so a prior receipt cannot bypass validation.
pub fn preflight<'a>(
    authorized: Scope,
    target: Scope,
    book: &'a Notebook,
    grants: &Permissions,
    sha256: &BTreeMap<&str, &str>,
) -> Result<Report<'a>, Error> {
    if authorized.tenant_id <= 0 || authorized.notebook_id == [0; 16] || target != authorized {
        return Err(Error::Unavailable);
    }
    if book.items.len() > MAX_ITEMS {
        return Err(Error::ItemLimit);
    }
    if sha256.len() > MAX_ATTACHMENTS {
        return Err(Error::AttachmentLimit);
    }
    if !local_id(&book.id) {
        return Err(Error::InvalidId);
    }
    check_name(&book.title, TITLE_MAX)?;
    let mut index = Index::new();
    let mut budget = Budget::default();
    for item in &book.items {
        if !local_id(&item.id) || !local_id(&item.parent_id) {
            return Err(Error::InvalidId);
        }
        if item.id == book.id || index.insert(&item.id, item).is_some() {
            return Err(Error::DuplicateId);
        }
        budget.check(item)?;
    }
    for item in &book.items {
        check_parent(item, &book.id, &index)?;
    }

    let plan = onenote_import::preflight(book, grants, &ImportLedger::default());
    check_digests(book, &plan, sha256)?;
    Ok(report(plan, &index))
}

fn check_digests(
    book: &Notebook,
    plan: &ImportPlan<'_>,
    sha256: &BTreeMap<&str, &str>,
) -> Result<(), Error> {
    let hashes: BTreeMap<_, _> = plan
        .pending
        .iter()
        .filter_map(|item| match &item.content {
            PlannedContent::Attachment { sha256, .. } => Some((item.source_id, sha256.as_str())),
            _ => None,
        })
        .collect();
    let mut expected = sha256.clone();
    for item in &book.items {
        if let SourceContent::Attachment { bytes, .. } = &item.content {
            if bytes.is_empty() {
                continue;
            }
            let digest = expected
                .remove(item.id.as_str())
                .ok_or(Error::DigestMismatch)?;
            // Even an unavailable parent must not hide corrupt payloads.
            let matches = match hashes.get(item.id.as_str()) {
                Some(&actual) => actual == digest,
                None => format!("{:x}", Sha256::digest(bytes)) == digest,
            };
            if !matches {
                return Err(Error::DigestMismatch);
            }
        }
    }
    if !expected.is_empty() {
        return Err(Error::DigestMismatch);
    }
    Ok(())
}

fn report<'a>(plan: ImportPlan<'a>, index: &Index<'a>) -> Report<'a> {
    let losses: BTreeSet<_> = plan
        .left_at_source()
        .filter_map(|d| index.get(d.source_id).map(|item| item.parent_id.as_str()))
        .collect();
    let mut items = Vec::with_capacity(plan.diagnostics.len());
    for d in plan.diagnostics {
        let source = index.get(d.source_id).copied();
        let classification = match (d.classification, source.map(|s| &s.content)) {
            (Conversion::Convertible, Some(SourceContent::Page { .. }))
                if losses.contains(d.source_id) =>
            {
                Classification::LossyFallback(Fallback::PageWithoutUnsupportedItems)
            }
            (Conversion::Convertible, Some(SourceContent::EmailReference { quoted_text, .. }))
                if !quoted_text.is_empty() =>
            {
                Classification::LossyFallback(Fallback::MailReferenceOnly)
            }
            (Conversion::Convertible, _) => Classification::Supported,
            (
                Conversion::PreserveOnly(reason)
                | Conversion::Protected(reason)
                | Conversion::Unreadable(reason)
                | Conversion::Missing(reason),
                _,
            ) => Classification::Unsupported(reason),
        };
        items.push(Item {
            source_id: d.source_id,
            parent_id: source.map(|s| s.parent_id.as_str()),
            kind: d.kind,
            classification,
        });
    }
    Report {
        blocked: plan.outcome == Outcome::Blocked,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onenote_import::Origin;
    use Classification::*;
    use SourceContent::*;

    const TARGET: Scope = Scope {
        tenant_id: 7,
        notebook_id: [1; 16],
    };
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn item(id: &str, parent: &str, content: SourceContent) -> SourceItem {
        SourceItem {
            id: id.into(),
            parent_id: parent.into(),
            state: SourceState::Readable,
            content,
        }
    }

    fn file(name: &str) -> SourceContent {
        Attachment {
            name: name.into(),
            bytes: b"abc".to_vec(),
        }
    }

    fn book() -> Notebook {
        Notebook {
            id: "book".into(),
            title: "Field notes".into(),
            origin: Origin::PrivateOriginal,
            state: SourceState::Readable,
            items: vec![
                item("file", "page", file("notes.txt")),
                item(
                    "page",
                    "section",
                    Page {
                        title: "日記".into(),
                        text: "private".into(),
                    },
                ),
                item(
                    "section",
                    "group",
                    Section {
                        title: "Fieldwork".into(),
                    },
                ),
                item(
                    "group",
                    "book",
                    SectionGroup {
                        title: "Travel".into(),
                    },
                ),
            ],
        }
    }

    fn grants() -> Permissions {
        Permissions {
            private_originals: BTreeSet::from(["book".into()]),
            email_references: BTreeSet::from(["message".into()]),
            ..Permissions::default()
        }
    }

    fn check(book: &Notebook) -> Result<Report<'_>, Error> {
        preflight(
            TARGET,
            TARGET,
            book,
            &grants(),
            &BTreeMap::from([("file", ABC)]),
        )
    }

    #[test]
    fn preserves_structure_and_forward_links_independently_of_input_order() {
        let linked = || {
            let mut input = book();
            input.items.push(item(
                "link",
                "page",
                InternalLink {
                    target_page_id: "next".into(),
                },
            ));
            input.items.push(item(
                "next",
                "section",
                Page {
                    title: String::new(),
                    text: String::new(),
                },
            ));
            input
        };
        let input = linked();
        let report = check(&input).unwrap();
        assert!(!report.blocked);
        assert!(report.items.iter().all(|i| i.classification == Supported));
        assert_eq!(
            report
                .items
                .iter()
                .map(|i| (i.source_id, i.parent_id))
                .collect::<Vec<_>>(),
            [
                ("book", None),
                ("group", Some("book")),
                ("section", Some("group")),
                ("next", Some("section")),
                ("page", Some("section")),
                ("file", Some("page")),
                ("link", Some("page")),
            ]
        );
        let mut reversed = linked();
        reversed.items.reverse();
        assert_eq!(check(&reversed).unwrap(), report);
    }

    #[test]
    fn reports_each_loss_without_quotations_or_content() {
        let mut input = book();
        input.items.extend([
            item("history", "page", RevisionHistory),
            item(
                "link",
                "page",
                InternalLink {
                    target_page_id: "absent".into(),
                },
            ),
            item(
                "mail",
                "page",
                EmailReference {
                    message_id: "message".into(),
                    quoted_text: "secret".into(),
                },
            ),
            item(
                "quote",
                "page",
                Quote {
                    origin: Origin::SharedCopy,
                    source_id: "denied".into(),
                    text: "secret".into(),
                },
            ),
        ]);
        let report = check(&input).unwrap();
        assert_eq!(report.items.len(), input.items.len() + 1);
        let status = |id: &str| {
            report
                .items
                .iter()
                .find(|i| i.source_id == id)
                .unwrap()
                .classification
        };
        assert_eq!(
            status("page"),
            LossyFallback(Fallback::PageWithoutUnsupportedItems)
        );
        assert_eq!(status("mail"), LossyFallback(Fallback::MailReferenceOnly));
        assert_eq!(status("history"), Unsupported(Reason::HistoryUnsupported));
        assert_eq!(status("quote"), Unsupported(Reason::SharedCopyDenied));
        assert_eq!(status("link"), Unsupported(Reason::TargetMissing));
        assert_eq!(report.unsupported().count(), 3);
        let debug = format!("{report:?}");
        for private in ["secret", "private", "denied", "notes.txt", ABC] {
            assert!(!debug.contains(private));
        }
    }

    #[test]
    fn source_denial_blocks_the_root_and_locked_sections_never_promote_children() {
        let mut input = book();
        let denied = preflight(
            TARGET,
            TARGET,
            &input,
            &Permissions::default(),
            &BTreeMap::from([("file", ABC)]),
        )
        .unwrap();
        assert!(denied.blocked);
        assert_eq!(denied.unsupported().count(), input.items.len() + 1);
        input.items[2].state = SourceState::UnknownPassword;
        let report = check(&input).unwrap();
        assert!(!report.blocked);
        assert_eq!(
            report
                .unsupported()
                .map(|i| i.classification)
                .collect::<Vec<_>>(),
            [
                Unsupported(Reason::UnknownPassword),
                Unsupported(Reason::ParentUnavailable),
                Unsupported(Reason::ParentUnavailable),
            ]
        );
        input.items[0].content = Attachment {
            name: "notes.txt".into(),
            bytes: b"abd".to_vec(),
        };
        assert_eq!(check(&input), Err(Error::DigestMismatch));
    }

    #[test]
    fn exact_manifest_per_association_even_for_identical_bytes() {
        let mut input = book();
        for bad in ["", "abcd", &ABC.to_uppercase(), &"0".repeat(64)] {
            let manifest = BTreeMap::from([("file", bad)]);
            assert_eq!(
                preflight(TARGET, TARGET, &input, &grants(), &manifest),
                Err(Error::DigestMismatch)
            );
        }
        let manifest = BTreeMap::from([("file", ABC), ("copy", ABC)]);
        assert_eq!(
            preflight(TARGET, TARGET, &input, &grants(), &manifest),
            Err(Error::DigestMismatch)
        );
        input.items.push(item("copy", "page", file("copy.txt")));
        assert_eq!(check(&input), Err(Error::DigestMismatch));
        assert!(preflight(TARGET, TARGET, &input, &grants(), &manifest).is_ok());
        input.items[0].content = Attachment {
            name: "empty".into(),
            bytes: vec![],
        };
        assert_eq!(check(&input), Err(Error::InvalidAttachment));
    }

    #[test]
    fn rejects_mismatched_or_empty_scope_before_inspecting_input() {
        let mut input = book();
        input.id.clear();
        for target in [
            Scope {
                tenant_id: 8,
                ..TARGET
            },
            Scope {
                notebook_id: [2; 16],
                ..TARGET
            },
            Scope {
                tenant_id: 0,
                ..TARGET
            },
            Scope {
                notebook_id: [0; 16],
                ..TARGET
            },
        ] {
            assert_eq!(
                preflight(TARGET, target, &input, &grants(), &BTreeMap::new()),
                Err(Error::Unavailable)
            );
        }
        assert_eq!(check(&input), Err(Error::InvalidId));
    }

    #[test]
    fn unsafe_paths_and_resource_targets_fail_even_under_locked_parents() {
        let mut input = book();
        input.items[2].state = SourceState::DrmProtected;
        for path in [
            "..",
            "../a",
            r"..\a",
            "C:stream",
            "%2e%2e%2f",
            "．．／a",
            "a\0b",
            "file:///a",
        ] {
            input.items[0].content = file(path);
            assert_eq!(check(&input), Err(Error::UnsafeName), "{path}");
        }
        for target in [
            "https://example.org",
            "//host",
            r"\\host",
            "data:,x",
            "file:x",
            "a%2fb",
            "../x",
        ] {
            input.items[0].content = InternalLink {
                target_page_id: target.into(),
            };
            assert_eq!(check(&input), Err(Error::UnsafeReference), "{target}");
        }
    }

    #[test]
    fn rejects_duplicate_or_misplaced_nodes_and_bounds_cycles() {
        let mut input = book();
        input.items[0].id = "book".into();
        assert_eq!(check(&input), Err(Error::DuplicateId));
        input.items[0].id = "page".into();
        assert_eq!(check(&input), Err(Error::DuplicateId));
        input.items[0].id = "file".into();
        for parent in ["missing", "section", "book"] {
            input.items[0].parent_id = parent.into();
            assert_eq!(check(&input), Err(Error::InvalidParent));
        }
        input.items[0].parent_id = "page".into();
        input.items[3].parent_id = "group".into();
        assert_eq!(check(&input), Err(Error::DepthLimit));
    }

    #[test]
    fn depth_includes_root_and_leaf() {
        let mut input = book();
        for i in 6..=MAX_DEPTH {
            let id = format!("group{i}");
            input.items.last_mut().unwrap().parent_id = id.clone();
            input
                .items
                .push(item(&id, "book", SectionGroup { title: id.clone() }));
        }
        assert!(check(&input).is_ok());
        input.items.last_mut().unwrap().parent_id = "extra".into();
        input.items.push(item(
            "extra",
            "book",
            SectionGroup {
                title: "Extra".into(),
            },
        ));
        assert_eq!(check(&input), Err(Error::DepthLimit));
    }

    #[test]
    fn counts_groups_pages_and_attachments_before_planning() {
        let mut input = book();
        for i in 2..=MAX_SECTIONS {
            input.items.push(item(
                &format!("s{i}"),
                "book",
                Section {
                    title: format!("Section {i}"),
                },
            ));
        }
        assert_eq!(check(&input), Err(Error::SectionLimit));
        input.items.pop();
        for i in 1..=MAX_PAGES {
            input.items.push(item(
                &format!("p{i}"),
                "section",
                Page {
                    title: format!("Page {i}"),
                    text: String::new(),
                },
            ));
        }
        assert_eq!(check(&input), Err(Error::PageLimit));
        input.items.pop();
        assert!(check(&input).is_ok());
        for i in 1..=FILES_MAX {
            input
                .items
                .push(item(&format!("f{i}"), "page", file("copy")));
        }
        assert_eq!(check(&input), Err(Error::AttachmentLimit));
    }

    #[test]
    fn counts_utf8_and_denied_text_toward_page_and_notebook_budgets() {
        let mut input = book();
        input.items[1].content = Page {
            title: "Test".into(),
            text: "é".repeat(CONTENT_BYTES_MAX / 2),
        };
        assert!(check(&input).is_ok());
        input.items.push(item(
            "quote",
            "page",
            Quote {
                origin: Origin::SharedCopy,
                source_id: "denied".into(),
                text: "x".into(),
            },
        ));
        assert_eq!(check(&input), Err(Error::ByteLimit));

        let mut budget = Budget::default();
        assert_eq!(budget.payload(MAX_BYTES as usize), Ok(()));
        assert_eq!(budget.payload(1), Err(Error::ByteLimit));
        assert_eq!(budget.payload(usize::MAX), Err(Error::ByteLimit));
    }
}
