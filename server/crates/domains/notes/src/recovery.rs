//! Synthetic single-page recovery. The caller supplies trusted history and a
//! fresh, complete access snapshot for each operation. Never accept either
//! from an end user. Mail metadata and attachment bytes stay at their sources.
#![forbid(unsafe_code)]

use crate::canonical::{
    normalize_title, search_text, validate_content, NotesError, FILES_MAX, SEARCH_SNIPPET_MAX,
};
use crate::notes_workspace_facade::{MAX_GRANTS, MAX_MAIL_REFS};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageId {
    PrivateOriginal([u8; 16]),
    SharedCopy([u8; 16]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageKey {
    pub owner: i64,
    pub section: [u8; 16],
    pub page: PageId,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    Reader,
    Editor,
}

/// Additional principals on a shared copy. The owner always has edit rights.
pub type Grants = BTreeMap<i64, Role>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    Open,
    Locked,
    UnlockedFor(i64),
}

/// Effective restrictions at the time of the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    Clear,
    Retention,
    LegalHold,
}

pub struct LiveAccess {
    pub key: PageKey,
    pub actor: i64,
    pub protection: Protection,
    pub grants: Grants,
    pub policy: Policy,
    /// Reference IDs independently authorized for this actor and page.
    pub readable_mail: BTreeSet<[u8; 16]>,
}

/// A deleted revision retains its last payload for explicit history access.
#[derive(Clone)]
pub struct Revision {
    pub number: i64,
    pub deleted: bool,
    pub grants: Grants,
    pub policy: Policy,
    pub title: String,
    pub body: Value,
    pub attachments: Vec<[u8; 16]>,
    pub mail_refs: Vec<[u8; 16]>,
}

#[derive(Clone)]
struct Snapshot {
    revision: Revision,
    search_text: String,
    restored_from: Option<i64>,
}

/// All read surfaces share this projection. Never cache a resolved projection.
#[derive(Debug, PartialEq)]
pub struct PageView<'a> {
    pub number: i64,
    pub deleted: bool,
    pub restored_from: Option<i64>,
    pub title: &'a str,
    pub body: &'a Value,
    pub preview: String,
    pub search_text: &'a str,
    pub attachments: &'a [[u8; 16]],
    pub mail_refs: Vec<[u8; 16]>,
}

#[derive(Debug, PartialEq)]
pub struct Comparison<'a> {
    pub before: PageView<'a>,
    pub after: PageView<'a>,
}

impl Comparison<'_> {
    /// Ignore revision metadata and never signal changes to hidden references.
    pub fn content_changed(&self) -> bool {
        self.before.title != self.after.title
            || self.before.body != self.after.body
            || self.before.attachments != self.after.attachments
            || self.before.mail_refs != self.after.mail_refs
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    InvalidHistory,
    InvalidContent(NotesError),
    Unavailable,
    Forbidden,
    AccessExpansion,
    PolicyBlocked(Policy),
    StaleRevision,
    AlreadyCurrent,
    RevisionOverflow,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHistory => f.write_str("invalid page history"),
            Self::InvalidContent(error) => write!(f, "invalid page content ({error:?})"),
            Self::Unavailable => f.write_str("page or revision unavailable"),
            Self::Forbidden => f.write_str("restore not permitted"),
            Self::AccessExpansion => f.write_str("restore would expand access"),
            Self::PolicyBlocked(policy) => write!(f, "restore blocked by {policy:?}"),
            Self::StaleRevision => f.write_str("page revision changed"),
            Self::AlreadyCurrent => f.write_str("revision already current"),
            Self::RevisionOverflow => f.write_str("revision limit reached"),
        }
    }
}

impl std::error::Error for RecoveryError {}

impl PageKey {
    fn valid_grants(self, grants: &Grants) -> bool {
        grants.len() <= MAX_GRANTS
            && (grants.is_empty() || matches!(self.page, PageId::SharedCopy(_)))
            && grants.keys().all(|&id| id > 0 && id != self.owner)
    }

    fn role(self, actor: i64, grants: &Grants) -> Option<Role> {
        if actor == self.owner {
            Some(Role::Editor)
        } else {
            grants.get(&actor).copied()
        }
    }
}

impl Snapshot {
    fn project(&self, access: &LiveAccess) -> PageView<'_> {
        let revision = &self.revision;
        PageView {
            number: revision.number,
            deleted: revision.deleted,
            restored_from: self.restored_from,
            title: &revision.title,
            body: &revision.body,
            preview: self.search_text.chars().take(SEARCH_SNIPPET_MAX).collect(),
            search_text: &self.search_text,
            attachments: &revision.attachments,
            mail_refs: revision
                .mail_refs
                .iter()
                .copied()
                .filter(|id| access.readable_mail.contains(id))
                .collect(),
        }
    }
}

pub struct PageHistory {
    key: PageKey,
    revisions: BTreeMap<i64, Snapshot>,
}

fn valid_references(ids: &[[u8; 16]], limit: usize) -> bool {
    let mut seen = BTreeSet::new();
    ids.len() <= limit && ids.iter().all(|&id| id != [0; 16] && seen.insert(id))
}

impl PageHistory {
    /// Load one page in strictly increasing revision order. Gaps are allowed.
    pub fn load(key: PageKey, revisions: Vec<Revision>) -> Result<Self, RecoveryError> {
        let page = match key.page {
            PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
        };
        if key.owner <= 0 || key.section == [0; 16] || page == [0; 16] || revisions.is_empty() {
            return Err(RecoveryError::InvalidHistory);
        }

        let mut history = BTreeMap::new();
        let mut previous = 0;
        for mut revision in revisions {
            if revision.number <= previous
                || !key.valid_grants(&revision.grants)
                || !valid_references(&revision.attachments, FILES_MAX)
                || !valid_references(&revision.mail_refs, MAX_MAIL_REFS)
            {
                return Err(RecoveryError::InvalidHistory);
            }
            previous = revision.number;
            revision.title =
                normalize_title(&revision.title).map_err(RecoveryError::InvalidContent)?;
            validate_content(&revision.body).map_err(RecoveryError::InvalidContent)?;
            let search_text = search_text(&revision.body).map_err(RecoveryError::InvalidContent)?;
            history.insert(
                revision.number,
                Snapshot {
                    revision,
                    search_text,
                    restored_from: None,
                },
            );
        }
        Ok(Self {
            key,
            revisions: history,
        })
    }

    fn authorize(&self, access: &LiveAccess) -> Result<&Snapshot, RecoveryError> {
        let unlocked = match access.protection {
            Protection::Open => true,
            Protection::Locked => false,
            Protection::UnlockedFor(actor) => actor == access.actor,
        };
        if !unlocked
            || access.key != self.key
            || access.readable_mail.len() > MAX_MAIL_REFS
            || !self.key.valid_grants(&access.grants)
            || self.key.role(access.actor, &access.grants).is_none()
        {
            return Err(RecoveryError::Unavailable);
        }
        self.revisions
            .last_key_value()
            .map(|(_, head)| head)
            .filter(|s| self.key.role(access.actor, &s.revision.grants).is_some())
            .ok_or(RecoveryError::Unavailable)
    }

    fn readable(&self, access: &LiveAccess, number: i64) -> Result<&Snapshot, RecoveryError> {
        self.revisions
            .get(&number)
            .filter(|s| self.key.role(access.actor, &s.revision.grants).is_some())
            .ok_or(RecoveryError::Unavailable)
    }

    /// Title, preview, index text and attachments disappear together on delete or lock.
    pub fn current<'a>(&'a self, access: &'a LiveAccess) -> Result<PageView<'a>, RecoveryError> {
        let head = self.authorize(access)?;
        if head.revision.deleted {
            return Err(RecoveryError::Unavailable);
        }
        Ok(head.project(access))
    }

    /// A cache key names a revision, never a grant. Re-project even on a hit.
    pub fn cached<'a>(
        &'a self,
        access: &'a LiveAccess,
        number: i64,
    ) -> Result<PageView<'a>, RecoveryError> {
        let view = self.current(access)?;
        if view.number != number {
            return Err(RecoveryError::Unavailable);
        }
        Ok(view)
    }

    pub fn compare<'a>(
        &'a self,
        access: &'a LiveAccess,
        before: i64,
        after: i64,
    ) -> Result<Comparison<'a>, RecoveryError> {
        self.authorize(access)?;
        let before = self.readable(access, before)?;
        let after = self.readable(access, after)?;
        Ok(Comparison {
            before: before.project(access),
            after: after.project(access),
        })
    }

    /// Append only after all checks pass. Never replay an old grant or accept
    /// a destination, replacement payload or ACL from the restore request.
    pub fn restore(
        &mut self,
        access: &LiveAccess,
        expected_head: i64,
        source: i64,
    ) -> Result<i64, RecoveryError> {
        let head = &self.authorize(access)?.revision;
        let snapshot = self.readable(access, source)?;
        let original = &snapshot.revision;
        if head.number != expected_head {
            return Err(RecoveryError::StaleRevision);
        }
        if source == head.number && !head.deleted {
            return Err(RecoveryError::AlreadyCurrent);
        }
        for grants in [&access.grants, &head.grants, &original.grants] {
            if self.key.role(access.actor, grants) != Some(Role::Editor) {
                return Err(RecoveryError::Forbidden);
            }
        }
        for policy in [access.policy, head.policy, original.policy] {
            if policy != Policy::Clear {
                return Err(RecoveryError::PolicyBlocked(policy));
            }
        }
        // Check every recipient, including promotions from reader to editor.
        for (&id, &role) in &access.grants {
            if head.grants.get(&id) < Some(&role) || original.grants.get(&id) < Some(&role) {
                return Err(RecoveryError::AccessExpansion);
            }
        }
        if original
            .mail_refs
            .iter()
            .any(|id| !access.readable_mail.contains(id))
        {
            return Err(RecoveryError::Forbidden);
        }

        let next = head
            .number
            .checked_add(1)
            .ok_or(RecoveryError::RevisionOverflow)?;
        let mut restored = snapshot.clone();
        restored.revision.number = next;
        restored.revision.deleted = false;
        restored.revision.grants.clone_from(&access.grants);
        restored.restored_from = Some(source);
        self.revisions.insert(next, restored);
        Ok(next)
    }
}
