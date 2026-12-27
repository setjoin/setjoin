//! Preflight a decoded OneNote inventory. No file, network or database access.
//! IDs are opaque and unique within a notebook. The caller supplies a fresh,
//! trusted permission snapshot and keeps one ledger per destination account.
#![forbid(unsafe_code)]

use crate::request_digest;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    PrivateOriginal,
    SharedCopy,
}

impl Origin {
    fn namespace(self) -> &'static str {
        match self {
            Self::PrivateOriginal => "onenote.original",
            Self::SharedCopy => "onenote.copy",
        }
    }
}

#[derive(Default)]
pub struct Permissions {
    pub private_originals: BTreeSet<String>,
    pub shared_copies: BTreeSet<String>,
    pub email_references: BTreeSet<String>,
}

impl Permissions {
    fn check(&self, origin: Origin, id: &str) -> Result<(), Classification> {
        let (grants, denied) = match origin {
            Origin::PrivateOriginal => (&self.private_originals, Reason::OriginalDenied),
            Origin::SharedCopy => (&self.shared_copies, Reason::SharedCopyDenied),
        };
        if id.trim().is_empty() || !grants.contains(id) {
            return Err(Classification::Protected(denied));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceState {
    Readable,
    UnknownPassword,
    DrmProtected,
    UnknownProtection,
    Unreadable,
    Missing,
}

pub struct Notebook {
    pub id: String,
    pub origin: Origin,
    pub title: String,
    pub state: SourceState,
    /// Include placeholders for unavailable objects, even under locked sections.
    pub items: Vec<SourceItem>,
}

pub struct SourceItem {
    pub id: String,
    pub parent_id: String,
    pub state: SourceState,
    pub content: SourceContent,
}

/// Page text is authored text only. Keep all quotations in separate items so
/// each reference can be authorized independently before building any output.
pub enum SourceContent {
    SectionGroup {
        title: String,
    },
    Section {
        title: String,
    },
    Page {
        title: String,
        text: String,
    },
    Attachment {
        name: String,
        bytes: Vec<u8>,
    },
    RevisionHistory,
    InternalLink {
        target_page_id: String,
    },
    Quote {
        origin: Origin,
        source_id: String,
        text: String,
    },
    EmailReference {
        message_id: String,
        quoted_text: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemKind {
    Notebook,
    SectionGroup,
    Section,
    Page,
    Attachment,
    RevisionHistory,
    InternalLink,
    Quote,
    EmailReference,
}

impl SourceContent {
    fn kind(&self) -> ItemKind {
        match self {
            Self::SectionGroup { .. } => ItemKind::SectionGroup,
            Self::Section { .. } => ItemKind::Section,
            Self::Page { .. } => ItemKind::Page,
            Self::Attachment { .. } => ItemKind::Attachment,
            Self::RevisionHistory => ItemKind::RevisionHistory,
            Self::InternalLink { .. } => ItemKind::InternalLink,
            Self::Quote { .. } => ItemKind::Quote,
            Self::EmailReference { .. } => ItemKind::EmailReference,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    UnknownPassword,
    Drm,
    UnknownProtection,
    OriginalDenied,
    SharedCopyDenied,
    EmailDenied,
    CannotDecode,
    AbsentFromSource,
    EmptyId,
    DuplicateId,
    InvalidParent,
    ParentUnavailable,
    ParentCycle,
    HistoryUnsupported,
    TargetMissing,
    TargetUnavailable,
    SourceChanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Classification {
    Convertible,
    PreserveOnly(Reason),
    Protected(Reason),
    Unreadable(Reason),
    Missing(Reason),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Diagnostic<'a> {
    pub source_id: &'a str,
    pub kind: ItemKind,
    pub classification: Classification,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Complete,
    Partial,
    Blocked,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PlannedContent<'a> {
    Notebook {
        title: &'a str,
    },
    SectionGroup {
        title: &'a str,
    },
    Section {
        title: &'a str,
    },
    Page {
        title: &'a str,
        text: &'a str,
    },
    Attachment {
        name: &'a str,
        sha256: String,
    },
    InternalLink {
        target_id: String,
    },
    Quote {
        text: &'a str,
    },
    /// Mail remains a zero-copy reference, even with a current grant.
    EmailReference {
        message_id: &'a str,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub struct PlannedItem<'a> {
    pub source_id: &'a str,
    pub target_id: String,
    pub parent_id: Option<String>,
    pub content: PlannedContent<'a>,
    digest: String,
}

/// Coverage of this inventory, including previously committed items. Complete
/// describes fidelity of the plan, never an acknowledgement of pending writes.
#[derive(Debug, Eq, PartialEq)]
pub struct ImportPlan<'a> {
    pub outcome: Outcome,
    pub diagnostics: Vec<Diagnostic<'a>>,
    /// Parent before child, all pages before links. Only uncommitted items.
    pub pending: Vec<PlannedItem<'a>>,
    /// Each new blob occurs once, independently of its page associations.
    pub blobs: BTreeMap<String, &'a [u8]>,
}

impl<'a> ImportPlan<'a> {
    pub fn left_at_source(&self) -> impl Iterator<Item = &Diagnostic<'a>> {
        self.diagnostics
            .iter()
            .filter(|d| d.classification != Classification::Convertible)
    }
}

/// In-memory receipts only. Target keys bind origin, source notebook and item
/// identity. Payload digests detect changed input without minting a second ID.
#[derive(Default)]
pub struct ImportLedger {
    committed: BTreeMap<String, String>,
    blobs: BTreeSet<String>,
}

impl ImportLedger {
    /// An upload may finish before the page association commits. Acknowledge
    /// its key from `ImportPlan::blobs` so the next plan can reuse the bytes.
    pub fn record_blob_committed(&mut self, sha256: &str) {
        self.blobs.insert(sha256.to_owned());
    }

    /// Call in plan order only after the item and any referenced blob commit.
    /// A failed or interrupted write must not advance the receipt.
    pub fn record_committed(&mut self, item: &PlannedItem<'_>) {
        self.committed
            .entry(item.target_id.clone())
            .or_insert_with(|| item.digest.clone());
        if let PlannedContent::Attachment { sha256, .. } = &item.content {
            self.record_blob_committed(sha256);
        }
    }
}

fn check_state(state: SourceState) -> Result<(), Classification> {
    use Classification::*;
    match state {
        SourceState::Readable => Ok(()),
        SourceState::UnknownPassword => Err(Protected(Reason::UnknownPassword)),
        SourceState::DrmProtected => Err(Protected(Reason::Drm)),
        SourceState::UnknownProtection => Err(Protected(Reason::UnknownProtection)),
        SourceState::Unreadable => Err(Unreadable(Reason::CannotDecode)),
        SourceState::Missing => Err(Missing(Reason::AbsentFromSource)),
    }
}

impl Notebook {
    fn target_id(&self, source_id: &str) -> String {
        request_digest(
            self.origin.namespace(),
            &[("book", &self.id), ("item", source_id)],
        )
    }
}

struct Planner<'a, 'p> {
    book: &'a Notebook,
    permissions: &'p Permissions,
    ledger: &'p ImportLedger,
    plan: ImportPlan<'a>,
    // Only current, convertible items can be parents or link targets. A
    // receipt alone is never evidence of present access.
    available: BTreeMap<&'a str, ItemKind>,
    duplicates: BTreeSet<&'a str>,
}

impl<'a> Planner<'a, '_> {
    fn check_id(&self, id: &str) -> Result<(), Classification> {
        if id.trim().is_empty() {
            Err(Classification::Unreadable(Reason::EmptyId))
        } else if self.duplicates.contains(id) {
            Err(Classification::Unreadable(Reason::DuplicateId))
        } else {
            Ok(())
        }
    }

    fn stage(
        &mut self,
        id: &'a str,
        kind: ItemKind,
        parent: Option<&str>,
        content: PlannedContent<'a>,
        fields: &[(&str, &str)],
    ) -> Result<(), Classification> {
        let target_id = self.book.target_id(id);
        let parent_id = parent.map(|p| self.book.target_id(p));
        let mut payload = vec![("parent", parent_id.as_deref().unwrap_or_default())];
        payload.extend_from_slice(fields);
        let digest = request_digest("onenote.payload", &payload);
        match self.ledger.committed.get(&target_id) {
            Some(saved) if saved != &digest => {
                return Err(Classification::PreserveOnly(Reason::SourceChanged))
            }
            Some(_) => {}
            None => self.plan.pending.push(PlannedItem {
                source_id: id,
                target_id,
                parent_id,
                content,
                digest,
            }),
        }
        self.available.insert(id, kind);
        Ok(())
    }

    fn root(&mut self) -> Result<(), Classification> {
        let book = self.book;
        self.permissions.check(book.origin, &book.id)?;
        check_state(book.state)?;
        self.check_id(&book.id)?;
        self.stage(
            &book.id,
            ItemKind::Notebook,
            None,
            PlannedContent::Notebook { title: &book.title },
            &[("notebook", &book.title)],
        )
    }

    fn item(&mut self, item: &'a SourceItem, ids: &BTreeSet<&str>) -> Result<(), Classification> {
        use Classification::*;
        use SourceContent::*;
        check_state(item.state)?;
        self.check_id(&item.id)?;
        let parent = self.available.get(item.parent_id.as_str()).ok_or_else(|| {
            if ids.contains(item.parent_id.as_str()) {
                PreserveOnly(Reason::ParentUnavailable)
            } else {
                Missing(Reason::InvalidParent)
            }
        })?;
        let valid = match item.content {
            SectionGroup { .. } | Section { .. } => {
                matches!(parent, ItemKind::Notebook | ItemKind::SectionGroup)
            }
            Page { .. } => *parent == ItemKind::Section,
            _ => *parent == ItemKind::Page,
        };
        if !valid {
            return Err(Unreadable(Reason::InvalidParent));
        }
        let stage = |planner: &mut Self, content, fields: &[(&str, &str)]| {
            planner.stage(
                &item.id,
                item.content.kind(),
                Some(&item.parent_id),
                content,
                fields,
            )
        };
        match &item.content {
            SectionGroup { title } => stage(
                self,
                PlannedContent::SectionGroup { title },
                &[("group", title)],
            ),
            Section { title } => stage(
                self,
                PlannedContent::Section { title },
                &[("section", title)],
            ),
            Page { title, text } => stage(
                self,
                PlannedContent::Page { title, text },
                &[("page", title), ("text", text)],
            ),
            Attachment { name, bytes } => {
                let sha256 = format!("{:x}", Sha256::digest(bytes));
                stage(
                    self,
                    PlannedContent::Attachment {
                        name,
                        sha256: sha256.clone(),
                    },
                    &[("name", name), ("sha256", &sha256)],
                )?;
                if !self.ledger.blobs.contains(&sha256) {
                    self.plan.blobs.insert(sha256, bytes);
                }
                Ok(())
            }
            RevisionHistory => Err(PreserveOnly(Reason::HistoryUnsupported)),
            InternalLink { target_page_id } => {
                if !ids.contains(target_page_id.as_str()) {
                    return Err(Missing(Reason::TargetMissing));
                }
                if self.available.get(target_page_id.as_str()) != Some(&ItemKind::Page) {
                    return Err(PreserveOnly(Reason::TargetUnavailable));
                }
                let target_id = self.book.target_id(target_page_id);
                stage(
                    self,
                    PlannedContent::InternalLink {
                        target_id: target_id.clone(),
                    },
                    &[("target", &target_id)],
                )
            }
            Quote {
                origin,
                source_id,
                text,
            } => {
                self.permissions.check(*origin, source_id)?;
                stage(
                    self,
                    PlannedContent::Quote { text },
                    &[
                        ("origin", origin.namespace()),
                        ("source", source_id),
                        ("text", text),
                    ],
                )
            }
            EmailReference { message_id, .. } => {
                if message_id.trim().is_empty()
                    || !self.permissions.email_references.contains(message_id)
                {
                    return Err(Protected(Reason::EmailDenied));
                }
                stage(
                    self,
                    PlannedContent::EmailReference { message_id },
                    &[("message", message_id)],
                )
            }
        }
    }
}

/// Classify the entire inventory before the caller commits anything. Resolve
/// parents iteratively (including nested groups) and links in a second pass.
pub fn preflight<'a>(
    book: &'a Notebook,
    permissions: &Permissions,
    ledger: &ImportLedger,
) -> ImportPlan<'a> {
    use Classification::*;
    let mut ids = BTreeSet::from([book.id.as_str()]);
    let mut duplicates = BTreeSet::new();
    let mut children: BTreeMap<&str, Vec<&SourceItem>> = BTreeMap::new();
    for item in &book.items {
        if !ids.insert(item.id.as_str()) {
            duplicates.insert(item.id.as_str());
        }
        children.entry(&item.parent_id).or_default().push(item);
    }

    let mut planner = Planner {
        book,
        permissions,
        ledger,
        available: BTreeMap::new(),
        duplicates,
        plan: ImportPlan {
            outcome: Outcome::Complete,
            diagnostics: Vec::new(),
            pending: Vec::new(),
            blobs: BTreeMap::new(),
        },
    };
    let root = planner.root();
    planner.plan.diagnostics.push(Diagnostic {
        source_id: &book.id,
        kind: ItemKind::Notebook,
        classification: root.err().unwrap_or(Convertible),
    });

    let mut queue = VecDeque::from([book.id.as_str()]);
    queue.extend(children.keys().copied().filter(|id| !ids.contains(id)));
    let mut ordered = Vec::new();
    let mut links = Vec::new();
    while let Some(parent) = queue.pop_front() {
        if let Some(mut siblings) = children.remove(parent) {
            siblings.sort_by_key(|item| item.id.as_str());
            for item in siblings {
                queue.push_back(&item.id);
                if matches!(item.content, SourceContent::InternalLink { .. }) {
                    links.push(item);
                } else {
                    ordered.push(item);
                }
            }
        }
    }
    for item in ordered.into_iter().chain(links) {
        let classification = planner.item(item, &ids).err().unwrap_or(Convertible);
        planner.plan.diagnostics.push(Diagnostic {
            source_id: &item.id,
            kind: item.content.kind(),
            classification,
        });
    }
    // The remaining components have no root, even through an absent parent.
    for item in children.into_values().flatten() {
        planner.plan.diagnostics.push(Diagnostic {
            source_id: &item.id,
            kind: item.content.kind(),
            classification: check_state(item.state)
                .and_then(|()| planner.check_id(&item.id))
                .err()
                .unwrap_or(Unreadable(Reason::ParentCycle)),
        });
    }
    let plan = &mut planner.plan;
    if root.is_err() {
        plan.outcome = Outcome::Blocked;
    } else if plan.left_at_source().next().is_some() {
        plan.outcome = Outcome::Partial;
    }
    planner.plan
}
