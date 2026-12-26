//! Offline planning for one authorized Exchange mailbox snapshot. Supply a
//! complete category catalogue and task forest, with category references
//! resolved to source IDs. Categories are literal user labels, even when
//! their names match a localized system folder. No target reads or writes.
//!
//! Only the report is suitable for logging. Keep the snapshot for review
//! and for fetching the attachment content identified by each digest.
#![forbid(unsafe_code)]

use super::{microsoft, MAX_CATEGORY_BYTES, MAX_MAIL_CATEGORIES};
use setjoin_http_wire::ews_create_item::{
    MAX_ADDRESS_BYTES, MAX_ATTACHMENTS, MAX_ATTACHMENT_BYTES, MAX_TOTAL_ATTACHMENT_BYTES,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

pub const MAX_ITEMS: usize = 4096;
const MAX_TEXT_BYTES: usize = 1024;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;

/// Borrowed text on input and cleaned, owned text on import. Opaque IDs
/// remain case-sensitive throughout.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Fields<'a, T> {
    Category {
        name: T,
    },
    Contact {
        display_name: T,
        primary_email: Option<T>,
    },
    Task {
        subject: T,
        due_unix_seconds: Option<i64>,
        completed: bool,
        parent_id: Option<&'a str>,
    },
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Attachment<T> {
    pub name: T,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Item<'a> {
    pub source_id: &'a str,
    pub fields: Fields<'a, &'a str>,
    pub category_ids: &'a [&'a str],
    pub attachments: &'a [Attachment<&'a str>],
    /// The decoder must flag any unmapped property. Its name and value
    /// are unnecessary for planning and must stay in the source inventory.
    pub has_custom_properties: bool,
}

#[derive(Eq, PartialEq)]
pub struct Import<'a> {
    pub source_id: &'a str,
    pub fields: Fields<'a, String>,
    pub category_ids: BTreeSet<&'a str>,
    pub attachments: Vec<Attachment<String>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    EmptyInventory,
    LimitExceeded,
    InvalidId,
    DuplicateId,
    InvalidText,
    InvalidEmail,
    InvalidCategory,
    MissingCategory,
    MissingParent,
    ParentCycle,
    AttachmentLimit,
    InvalidAttachmentDigest,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewReason {
    UnsupportedCustomProperty,
    ConflictingDuplicate,
    UnresolvedDependency,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Decision<'a> {
    Import,
    Duplicate { of: &'a str },
    ManualReview(ReviewReason),
}

/// Counts by kind and attachment totals include only planned imports.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub categories: usize,
    pub contacts: usize,
    pub tasks: usize,
    pub duplicates: usize,
    pub manual_review: usize,
    pub attachments: usize,
    pub attachment_bytes: u64,
}

impl Report {
    pub fn sign_off_summary(&self) -> String {
        format!(
            "categories={} contacts={} tasks={} duplicates={} ManualReview={} \
             attachments={} attachment_bytes={}",
            self.categories,
            self.contacts,
            self.tasks,
            self.duplicates,
            self.manual_review,
            self.attachments,
            self.attachment_bytes
        )
    }
}

#[derive(Default, Eq, PartialEq)]
#[must_use]
pub struct MigrationPlan<'a> {
    /// Categories precede their users and parents precede their children.
    pub imports: Vec<Import<'a>>,
    pub decisions: BTreeMap<&'a str, Decision<'a>>,
    pub report: Report,
}

impl fmt::Debug for MigrationPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationPlan")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn clean(raw: &str) -> Result<String, PlanError> {
    let stripped: String = raw
        .chars()
        .filter(|&c| c.is_whitespace() || !forbidden(c))
        .collect();
    let value = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if value.is_empty() {
        return Err(PlanError::InvalidText);
    }
    Ok(value)
}

fn email(raw: &str) -> Result<String, PlanError> {
    // Stripping controls inside a routing address could identify another person.
    let value = raw.trim();
    let (local, domain) = value.split_once('@').ok_or(PlanError::InvalidEmail)?;
    if raw.contains(forbidden)
        || value.contains(char::is_whitespace)
        || local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
    {
        return Err(PlanError::InvalidEmail);
    }
    Ok(value.to_ascii_lowercase())
}

fn charge(remaining: &mut usize, value: &str, limit: usize) -> Result<(), PlanError> {
    if value.len() > limit {
        return Err(PlanError::LimitExceeded);
    }
    *remaining = remaining
        .checked_sub(value.len())
        .ok_or(PlanError::LimitExceeded)?;
    Ok(())
}

fn check_id(remaining: &mut usize, id: &str) -> Result<(), PlanError> {
    microsoft::validate_id(id).map_err(|_| PlanError::InvalidId)?;
    if id.contains(forbidden) {
        return Err(PlanError::InvalidId);
    }
    charge(remaining, id, 4096)
}

/// Bound the raw inventory before sorting, cleaning or discarding duplicates.
/// Each item must fit one EWS CreateItem attachment budget on its own.
fn validate(item: Item<'_>, remaining: &mut usize) -> Result<(), PlanError> {
    check_id(remaining, item.source_id)?;
    if item.category_ids.len() > MAX_MAIL_CATEGORIES {
        return Err(PlanError::LimitExceeded);
    }
    if item.attachments.len() > MAX_ATTACHMENTS {
        return Err(PlanError::AttachmentLimit);
    }
    for id in item.category_ids {
        check_id(remaining, id)?;
    }
    let mut total = 0usize;
    for file in item.attachments {
        charge(remaining, file.name, MAX_TEXT_BYTES)?;
        if file.sha256 == [0; 32] {
            return Err(PlanError::InvalidAttachmentDigest);
        }
        let bytes = usize::try_from(file.bytes).map_err(|_| PlanError::AttachmentLimit)?;
        if bytes > MAX_ATTACHMENT_BYTES {
            return Err(PlanError::AttachmentLimit);
        }
        total = total.checked_add(bytes).ok_or(PlanError::Overflow)?;
        if total > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(PlanError::AttachmentLimit);
        }
    }
    match item.fields {
        Fields::Category { name } => {
            if !item.category_ids.is_empty() || !item.attachments.is_empty() {
                return Err(PlanError::InvalidCategory);
            }
            charge(remaining, name, MAX_CATEGORY_BYTES)?;
        }
        Fields::Contact {
            display_name,
            primary_email,
        } => {
            charge(remaining, display_name, MAX_TEXT_BYTES)?;
            if let Some(address) = primary_email {
                charge(remaining, address, MAX_ADDRESS_BYTES)?;
            }
        }
        Fields::Task {
            subject, parent_id, ..
        } => {
            charge(remaining, subject, MAX_TEXT_BYTES)?;
            if let Some(id) = parent_id {
                check_id(remaining, id)?;
            }
        }
    }
    Ok(())
}

/// Validate the original graph even for records that will need review.
/// Iteration over the ID index fixes tie order independently of wire order.
fn ordered<'a>(items: &[Item<'a>]) -> Result<Vec<Item<'a>>, PlanError> {
    if items.is_empty() {
        return Err(PlanError::EmptyInventory);
    }
    if items.len() > MAX_ITEMS {
        return Err(PlanError::LimitExceeded);
    }
    let mut remaining = MAX_METADATA_BYTES;
    let mut index = BTreeMap::new();
    for &item in items {
        validate(item, &mut remaining)?;
        if index.insert(item.source_id, item).is_some() {
            return Err(PlanError::DuplicateId);
        }
    }

    let mut result = Vec::with_capacity(items.len());
    let mut roots = VecDeque::new();
    let mut children = BTreeMap::<_, Vec<_>>::new();
    for &item in index.values() {
        for id in item.category_ids {
            if !matches!(
                index.get(id).map(|row| row.fields),
                Some(Fields::Category { .. })
            ) {
                return Err(PlanError::MissingCategory);
            }
        }
        match item.fields {
            Fields::Category { .. } => result.push(item),
            Fields::Task {
                parent_id: Some(id),
                ..
            } => {
                if !matches!(
                    index.get(id).map(|row| row.fields),
                    Some(Fields::Task { .. })
                ) {
                    return Err(PlanError::MissingParent);
                }
                children.entry(id).or_default().push(item);
            }
            _ => roots.push_back(item),
        }
    }
    while let Some(item) = roots.pop_front() {
        result.push(item);
        if let Some(next) = children.remove(item.source_id) {
            roots.extend(next);
        }
    }
    if result.len() != items.len() {
        return Err(PlanError::ParentCycle);
    }
    Ok(result)
}

// Keep key components separate so punctuation in user text cannot alias a
// boundary. A name alone is insufficient to match an email-less contact.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Key<'a> {
    Category(String),
    Email(String),
    ContactId(&'a str),
    Task(Option<&'a str>, String, Option<i64>),
}

impl<'a> Import<'a> {
    fn key(&self) -> Key<'a> {
        match &self.fields {
            Fields::Category { name } => Key::Category(name.to_lowercase()),
            Fields::Contact { primary_email, .. } => match primary_email {
                Some(address) => Key::Email(address.clone()),
                None => Key::ContactId(self.source_id),
            },
            Fields::Task {
                parent_id,
                subject,
                due_unix_seconds,
                ..
            } => Key::Task(*parent_id, subject.to_lowercase(), *due_unix_seconds),
        }
    }

    // Equal keys are only candidates. Never lose differing data on a skip.
    fn compatible(&self, other: &Self) -> bool {
        self.attachments == other.attachments
            && self.category_ids == other.category_ids
            && match (&self.fields, &other.fields) {
                (Fields::Category { .. }, Fields::Category { .. }) => true,
                (
                    Fields::Contact {
                        display_name: a, ..
                    },
                    Fields::Contact {
                        display_name: b, ..
                    },
                ) => a.to_lowercase() == b.to_lowercase(),
                (Fields::Task { completed: a, .. }, Fields::Task { completed: b, .. }) => a == b,
                _ => false,
            }
    }
}

fn add(count: &mut usize, amount: usize) -> Result<(), PlanError> {
    *count = count.checked_add(amount).ok_or(PlanError::Overflow)?;
    Ok(())
}

impl<'a> MigrationPlan<'a> {
    fn resolve(&self, id: &'a str) -> Option<&'a str> {
        match self.decisions.get(id)? {
            Decision::Import => Some(id),
            Decision::Duplicate { of } => Some(*of),
            Decision::ManualReview(_) => None,
        }
    }

    fn project(&self, item: Item<'a>) -> Result<Option<Import<'a>>, PlanError> {
        let mut category_ids = BTreeSet::new();
        for id in item.category_ids {
            let Some(target) = self.resolve(id) else {
                return Ok(None);
            };
            category_ids.insert(target);
        }
        let fields = match item.fields {
            Fields::Category { name } => Fields::Category { name: clean(name)? },
            Fields::Contact {
                display_name,
                primary_email,
            } => Fields::Contact {
                display_name: clean(display_name)?,
                primary_email: primary_email.map(email).transpose()?,
            },
            Fields::Task {
                subject,
                due_unix_seconds,
                completed,
                parent_id,
            } => {
                let parent_id = if let Some(id) = parent_id {
                    let Some(parent) = self.resolve(id) else {
                        return Ok(None);
                    };
                    Some(parent)
                } else {
                    None
                };
                Fields::Task {
                    subject: clean(subject)?,
                    due_unix_seconds,
                    completed,
                    parent_id,
                }
            }
        };
        let mut attachments = Vec::with_capacity(item.attachments.len());
        for file in item.attachments {
            attachments.push(Attachment {
                name: clean(file.name)?,
                bytes: file.bytes,
                sha256: file.sha256,
            });
        }
        attachments.sort_unstable();
        Ok(Some(Import {
            source_id: item.source_id,
            fields,
            category_ids,
            attachments,
        }))
    }

    fn decide(
        &mut self,
        item: Item<'a>,
        retained: &mut BTreeMap<Key<'a>, usize>,
    ) -> Result<Decision<'a>, PlanError> {
        if item.has_custom_properties {
            return Ok(Decision::ManualReview(
                ReviewReason::UnsupportedCustomProperty,
            ));
        }
        let Some(row) = self.project(item)? else {
            return Ok(Decision::ManualReview(ReviewReason::UnresolvedDependency));
        };
        let key = row.key();
        if let Some(&pos) = retained.get(&key) {
            let first = self.imports.get(pos).ok_or(PlanError::InvalidId)?;
            return Ok(if first.compatible(&row) {
                Decision::Duplicate {
                    of: first.source_id,
                }
            } else {
                Decision::ManualReview(ReviewReason::ConflictingDuplicate)
            });
        }
        retained.insert(key, self.imports.len());
        let count = match row.fields {
            Fields::Category { .. } => &mut self.report.categories,
            Fields::Contact { .. } => &mut self.report.contacts,
            Fields::Task { .. } => &mut self.report.tasks,
        };
        add(count, 1)?;
        add(&mut self.report.attachments, row.attachments.len())?;
        for file in &row.attachments {
            self.report.attachment_bytes = self
                .report
                .attachment_bytes
                .checked_add(file.bytes)
                .ok_or(PlanError::Overflow)?;
        }
        self.imports.push(row);
        Ok(Decision::Import)
    }
}

/// Retain the first eligible record in breadth-first order, visiting siblings
/// by source ID. Match categories by lowercase name, contacts by trimmed
/// ASCII-lowercase email (otherwise exact ID), and tasks by retained parent,
/// lowercase subject and exact due instant. A record under review never
/// reserves a key or supplies a parent or category.
pub fn plan<'a>(items: &[Item<'a>]) -> Result<MigrationPlan<'a>, PlanError> {
    let mut result = MigrationPlan::default();
    let mut retained = BTreeMap::new();
    for item in ordered(items)? {
        let decision = result.decide(item, &mut retained)?;
        match decision {
            Decision::Import => {}
            Decision::Duplicate { .. } => add(&mut result.report.duplicates, 1)?,
            Decision::ManualReview(_) => add(&mut result.report.manual_review, 1)?,
        }
        result.decisions.insert(item.source_id, decision);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::{Duplicate, ManualReview};
    use ReviewReason::*;

    fn item<'a>(source_id: &'a str, fields: Fields<'a, &'a str>) -> Item<'a> {
        Item {
            source_id,
            fields,
            category_ids: &[],
            attachments: &[],
            has_custom_properties: false,
        }
    }

    fn category<'a>(id: &'a str, name: &'a str) -> Item<'a> {
        item(id, Fields::Category { name })
    }

    fn contact<'a>(id: &'a str, name: &'a str, address: Option<&'a str>) -> Item<'a> {
        item(
            id,
            Fields::Contact {
                display_name: name,
                primary_email: address,
            },
        )
    }

    fn task<'a>(id: &'a str, subject: &'a str, parent_id: Option<&'a str>) -> Item<'a> {
        item(
            id,
            Fields::Task {
                subject,
                parent_id,
                due_unix_seconds: None,
                completed: false,
            },
        )
    }

    fn file(bytes: u64) -> Attachment<&'static str> {
        Attachment {
            name: "private\u{2067}.txt\n",
            bytes,
            sha256: [17; 32],
        }
    }

    #[test]
    fn clean_preserves_word_boundaries_but_strips_other_controls() -> Result<(), PlanError> {
        let text = " \tA\tB\nC\rD\u{0085}E\u{2028}F\u{2029}G\r\n H\0I\u{202e}J\u{2067} ";
        assert_eq!(clean(text)?, "A B C D E F G HIJ");
        assert_eq!(
            clean("\t\r\n\u{0085}\u{2028}\u{2029}"),
            Err(PlanError::InvalidText)
        );
        Ok(())
    }

    #[test]
    fn canonical_keys_clean_text_and_preserve_literal_categories() -> Result<(), PlanError> {
        let mut first = contact("A", " Al\u{0}ex   Lee ", Some(" A@EXAMPLE.invalid "));
        first.category_ids = &["cat2", "cat1", "cat1"];
        let mut second = contact("B", "alex lee", Some("a@example.invalid"));
        second.category_ids = &["cat1"];
        let mut rows = [
            second,
            category("cat2", "inbox"),
            category("cat1", " In\u{202e}box "),
            category("cat3", "收件箱"),
            first,
            contact("C", "Alex Lee", None),
            contact("D", "Alex Lee", None),
        ];
        let result = plan(&rows)?;
        rows.reverse();
        assert_eq!(result, plan(&rows)?);
        assert_eq!(result.report.categories, 2);
        assert_eq!(result.report.contacts, 3);
        assert_eq!(result.report.duplicates, 2);
        assert!(result.decisions.get("B") == Some(&Duplicate { of: "A" }));
        assert!(result.decisions.get("cat2") == Some(&Duplicate { of: "cat1" }));
        assert!(matches!(&result.imports[0].fields, Fields::Category { name } if name == "Inbox"));
        assert!(matches!(&result.imports[1].fields, Fields::Category { name } if name == "收件箱"));
        assert!(
            matches!(&result.imports[2].fields, Fields::Contact { display_name, primary_email: Some(address) }
            if display_name == "Alex Lee" && address == "a@example.invalid")
        );
        assert_eq!(result.imports[2].category_ids, BTreeSet::from(["cat1"]));
        Ok(())
    }

    #[test]
    fn tasks_follow_retained_parents_and_distinguish_due_instants() -> Result<(), PlanError> {
        let dated = item(
            "dated",
            Fields::Task {
                subject: "child",
                parent_id: Some("q"),
                due_unix_seconds: Some(0),
                completed: false,
            },
        );
        let mut rows = [
            task("a", " Child\u{85} ", Some("q")),
            task("b", "child", Some("p")),
            task("c", "child", Some("r")),
            task("p", "Parent", None),
            task("q", "parent", None),
            task("r", "other", None),
            dated,
        ];
        let result = plan(&rows)?;
        rows.reverse();
        assert_eq!(plan(&rows)?, result);
        assert_eq!(result.report.tasks, 5);
        assert!(result.decisions.get("q") == Some(&Duplicate { of: "p" }));
        assert!(result.decisions.get("a") == Some(&Duplicate { of: "b" }));
        let child = result.imports.iter().find(|row| row.source_id == "dated");
        assert!(matches!(
            child.map(|row| &row.fields),
            Some(Fields::Task {
                parent_id: Some("p"),
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn rejects_orphans_wrong_kinds_and_cycles_before_review() {
        let label = category("label", "Red");
        for parent in ["missing", "label"] {
            assert_eq!(
                plan(&[label, task("x", "x", Some(parent))]),
                Err(PlanError::MissingParent)
            );
        }
        let mut row = task("a", "a", None);
        row.category_ids = &["a"];
        assert_eq!(plan(&[row]), Err(PlanError::MissingCategory));
        row.category_ids = &["missing"];
        assert_eq!(plan(&[row]), Err(PlanError::MissingCategory));
        assert_eq!(
            plan(&[task("x", "a", Some("x"))]),
            Err(PlanError::ParentCycle)
        );
        let mut a = task("a", "a", Some("b"));
        a.has_custom_properties = true;
        assert_eq!(
            plan(&[
                label,
                a,
                task("b", "b", Some("c")),
                task("c", "c", Some("a"))
            ]),
            Err(PlanError::ParentCycle)
        );
    }

    #[test]
    fn review_is_transitive_and_cannot_claim_a_key() -> Result<(), PlanError> {
        let mut parent = task("p", "same", None);
        parent.has_custom_properties = true;
        let mut label = category("red", "red");
        label.has_custom_properties = true;
        let mut user = contact("user", "name", None);
        user.category_ids = &["red"];
        let result = plan(&[
            parent,
            label,
            user,
            task("q", "same", None),
            task("child", "child", Some("p")),
            task("grandchild", "child", Some("child")),
        ])?;
        assert_eq!(result.report.manual_review, 5);
        assert_eq!(result.imports.len(), 1);
        assert_eq!(result.imports[0].source_id, "q");
        for id in ["p", "red"] {
            assert!(result.decisions.get(id) == Some(&ManualReview(UnsupportedCustomProperty)));
        }
        for id in ["user", "child", "grandchild"] {
            assert!(result.decisions.get(id) == Some(&ManualReview(UnresolvedDependency)));
        }
        Ok(())
    }

    #[test]
    fn duplicates_cannot_discard_conflicting_data() -> Result<(), PlanError> {
        let files = [file(5), file(10)];
        let reversed = [files[1], files[0]];
        let mut changed = files;
        changed[0].sha256 = [21; 32];
        let mut first = task("a", "private", None);
        first.attachments = &files;
        let result = plan(&[
            first,
            Item {
                source_id: "b",
                attachments: &reversed,
                ..first
            },
            Item {
                source_id: "c",
                attachments: &changed,
                ..first
            },
            Item {
                source_id: "d",
                category_ids: &["label"],
                ..first
            },
            category("label", "blue"),
            contact("e", "Alex", Some("shared@example.invalid")),
            contact("f", "Lee", Some("shared@example.invalid")),
        ])?;
        assert!(result.decisions.get("b") == Some(&Duplicate { of: "a" }));
        for id in ["c", "d", "f"] {
            assert!(result.decisions.get(id) == Some(&ManualReview(ConflictingDuplicate)));
        }
        assert_eq!(result.report.attachments, 2);
        assert_eq!(result.report.attachment_bytes, 15);
        let imported = result.imports.iter().find(|row| row.source_id == "a");
        assert_eq!(
            imported
                .and_then(|row| row.attachments.first())
                .map(|file| file.name.as_str()),
            Some("private.txt")
        );
        Ok(())
    }

    #[test]
    fn rejects_zero_attachment_digest_before_dedup_or_review() {
        let files = [
            file(5),
            Attachment {
                sha256: [0; 32],
                ..file(7)
            },
        ];
        let first = task("a", "same", None);
        for has_custom_properties in [false, true] {
            let other = Item {
                source_id: "b",
                attachments: &files,
                has_custom_properties,
                ..first
            };
            assert_eq!(
                plan(&[first, other]),
                Err(PlanError::InvalidAttachmentDigest)
            );
        }
    }

    #[test]
    fn attachment_limits_apply_before_dedup_or_quarantine() -> Result<(), PlanError> {
        let max = MAX_ATTACHMENT_BYTES as u64;
        let mut row = task("a", "task", None);
        let full = [file(max), file(max)];
        row.attachments = &full;
        assert_eq!(
            plan(&[row])?.report.attachment_bytes,
            MAX_TOTAL_ATTACHMENT_BYTES as u64
        );
        let many = [file(1); MAX_ATTACHMENTS];
        row.attachments = &many;
        assert_eq!(plan(&[row])?.report.attachments, MAX_ATTACHMENTS);
        for files in [
            vec![file(1); MAX_ATTACHMENTS + 1],
            vec![file(max + 1)],
            vec![file(max), file(max), file(1)],
            vec![file(u64::MAX)],
        ] {
            for has_custom_properties in [false, true] {
                let other = Item {
                    source_id: "b",
                    attachments: &files,
                    has_custom_properties,
                    ..row
                };
                assert_eq!(plan(&[row, other]), Err(PlanError::AttachmentLimit));
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_identity_and_size_limits_fail_closed() {
        let row = task("id", "title", None);
        assert_eq!(plan(&[]), Err(PlanError::EmptyInventory));
        assert_eq!(plan(&[row, row]), Err(PlanError::DuplicateId));
        assert_eq!(
            plan(&vec![row; MAX_ITEMS + 1]),
            Err(PlanError::LimitExceeded)
        );
        assert_eq!(
            plan(&[category("id", &"a".repeat(MAX_CATEGORY_BYTES + 1))]),
            Err(PlanError::LimitExceeded)
        );
        assert_eq!(
            plan(&[task("id", " \n\u{202d}", None)]),
            Err(PlanError::InvalidText)
        );
        for id in ["", " id", "x\n", "x\u{2066}"] {
            assert_eq!(plan(&[category(id, "label")]), Err(PlanError::InvalidId));
        }
        for address in ["", "a@", "a@b@c", "a b@c", "a\n@b"] {
            assert_eq!(
                plan(&[contact("id", "name", Some(address))]),
                Err(PlanError::InvalidEmail)
            );
        }
    }

    #[test]
    fn deepest_allowed_chain_is_iterative_and_parent_first() -> Result<(), PlanError> {
        let ids: Vec<_> = (0..MAX_ITEMS).map(|n| n.to_string()).collect();
        let mut rows = Vec::new();
        let mut parent = None;
        for id in &ids {
            rows.push(task(id, "repeated subject", parent));
            parent = Some(id.as_str());
        }
        rows.reverse();
        let result = plan(&rows)?;
        assert_eq!(result.report.tasks, MAX_ITEMS);
        assert!(result
            .imports
            .iter()
            .map(|row| row.source_id)
            .eq(ids.iter().map(String::as_str)));
        Ok(())
    }

    #[test]
    fn repeated_references_consume_raw_count_and_byte_budgets() {
        let id = "x".repeat(4096);
        let label = category(&id, "label");
        let mut row = task("item", "task", None);
        let too_many = vec![id.as_str(); MAX_MAIL_CATEGORIES + 1];
        row.category_ids = &too_many;
        assert_eq!(plan(&[label, row]), Err(PlanError::LimitExceeded));

        let ids: Vec<_> = (0..64).map(|n| n.to_string()).collect();
        let refs = vec![id.as_str(); MAX_MAIL_CATEGORIES];
        let mut rows = vec![label];
        for source_id in &ids {
            rows.push(Item {
                source_id,
                category_ids: &refs,
                ..row
            });
        }
        assert_eq!(plan(&rows), Err(PlanError::LimitExceeded));
    }

    #[test]
    fn diagnostics_expose_only_aggregate_counts() -> Result<(), PlanError> {
        let files = [file(7)];
        let mut row = task("private-id", "private subject", None);
        row.attachments = &files;
        let result = plan(&[
            row,
            category("private-tag", "private category"),
            contact(
                "private-contact",
                "private name",
                Some("private@example.invalid"),
            ),
            Item {
                source_id: "private-copy",
                ..row
            },
            Item {
                source_id: "private-review",
                has_custom_properties: true,
                ..row
            },
        ])?;
        assert_eq!(result.report.sign_off_summary(),
            "categories=1 contacts=1 tasks=1 duplicates=1 ManualReview=1 attachments=1 attachment_bytes=7");
        assert!(!format!("{result:?}").contains("private"));
        Ok(())
    }
}
