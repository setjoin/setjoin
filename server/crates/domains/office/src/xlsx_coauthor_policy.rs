//! C16 in-memory policy for a pinned workbook. The host supplies authenticated
//! authors, live access and stable sheet IDs. No package mutation or persistence.
#![forbid(unsafe_code)]

use crate::coauthor::DocumentId;
use setjoin_contracts::ids::ActorId;
use setjoin_spreadsheet::{
    collab::{MAX_REPLIES, MAX_TEXT_BYTES},
    CellAddr,
};
use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkbookId {
    pub tenant_id: i64,
    pub document: DocumentId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub sheet_id: u32,
    pub address: CellAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    Formula(Arc<str>),
    Value(Arc<str>),
    Clear,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellEdit {
    /// Always taken from the active session, including on commit.
    pub author: ActorId,
    pub cell: Cell,
    /// Workbook version seen when the author started editing.
    pub base: u64,
    pub content: Content,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidSheet,
    RevisionConflict,
    VersionExhausted,
    CellConflict {
        pending: Box<CellEdit>,
        proposed: Box<CellEdit>,
    },
    PendingCells,
    NoMatchingDraft,
    InvalidTransition,
    InvalidComment,
    ReplyLimit,
}

fn next(version: u64) -> Result<u64, Error> {
    version.checked_add(1).ok_or(Error::VersionExhausted)
}

struct Sheet {
    /// Any committed edit on this sheet invalidates a sheet-wide proposal.
    revision: u64,
    /// The last sheet-wide edit invalidates every earlier cell base.
    cell_floor: u64,
    cells: BTreeMap<CellAddr, u64>,
    pending: BTreeMap<CellAddr, CellEdit>,
}

pub struct WorkbookPolicy {
    id: WorkbookId,
    version: u64,
    sheets: BTreeMap<u32, Sheet>,
}

impl WorkbookPolicy {
    pub fn new(id: WorkbookId, version: u64, sheet_ids: &[u32]) -> Result<Self, Error> {
        if id.tenant_id <= 0 {
            return Err(Error::WrongScope);
        }
        let mut sheets = BTreeMap::new();
        for &sheet_id in sheet_ids {
            if sheet_id == 0 {
                return Err(Error::InvalidSheet);
            }
            let Entry::Vacant(entry) = sheets.entry(sheet_id) else {
                return Err(Error::InvalidSheet);
            };
            entry.insert(Sheet {
                revision: version,
                cell_floor: version,
                cells: BTreeMap::new(),
                pending: BTreeMap::new(),
            });
        }
        if sheets.is_empty() {
            return Err(Error::InvalidSheet);
        }
        Ok(Self {
            id,
            version,
            sheets,
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    fn sheet(&mut self, id: WorkbookId, sheet_id: u32) -> Result<&mut Sheet, Error> {
        if id != self.id {
            return Err(Error::WrongScope);
        }
        self.sheets.get_mut(&sheet_id).ok_or(Error::InvalidSheet)
    }

    /// An exact retry is harmless. A different proposal preserves both
    /// drafts for recovery and leaves the original reservation intact.
    pub fn stage_cell(&mut self, id: WorkbookId, edit: &CellEdit) -> Result<(), Error> {
        let version = self.version;
        let sheet = self.sheet(id, edit.cell.sheet_id)?;
        let addr = edit.cell.address;
        let revision = sheet.cells.get(&addr).copied().unwrap_or(sheet.cell_floor);
        if edit.base < revision || edit.base > version {
            return Err(Error::RevisionConflict);
        }
        if let Some(pending) = sheet.pending.get(&addr) {
            if pending != edit {
                return Err(Error::CellConflict {
                    pending: Box::new(pending.clone()),
                    proposed: Box::new(edit.clone()),
                });
            }
            return Ok(());
        }
        next(version)?;
        sheet.pending.insert(addr, edit.clone());
        Ok(())
    }

    /// Return the active author's draft for recovery without committing it.
    pub fn withdraw_cell(
        &mut self,
        id: WorkbookId,
        author: ActorId,
        cell: Cell,
    ) -> Result<CellEdit, Error> {
        let sheet = self.sheet(id, cell.sheet_id)?;
        match sheet.pending.entry(cell.address) {
            Entry::Occupied(entry) if entry.get().author == author => Ok(entry.remove()),
            _ => Err(Error::NoMatchingDraft),
        }
    }

    /// Only the exact staged edit can commit. While reserved, neither a
    /// peer's cell edit nor a sheet-wide change can advance this cell.
    pub fn commit_cell(&mut self, id: WorkbookId, edit: &CellEdit) -> Result<u64, Error> {
        let version = self.version;
        let sheet = self.sheet(id, edit.cell.sheet_id)?;
        let addr = edit.cell.address;
        if sheet.pending.get(&addr) != Some(edit) {
            return Err(Error::NoMatchingDraft);
        }
        let revision = next(version)?;
        sheet.pending.remove(&addr);
        sheet.cells.insert(addr, revision);
        sheet.revision = revision;
        self.version = revision;
        Ok(revision)
    }

    pub fn edit_sheet(&mut self, id: WorkbookId, sheet_id: u32, base: u64) -> Result<u64, Error> {
        let version = self.version;
        let sheet = self.sheet(id, sheet_id)?;
        if base < sheet.revision || base > version {
            return Err(Error::RevisionConflict);
        }
        if !sheet.pending.is_empty() {
            return Err(Error::PendingCells);
        }
        let revision = next(version)?;
        sheet.cells.clear();
        sheet.cell_floor = revision;
        sheet.revision = revision;
        self.version = revision;
        Ok(revision)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadKey {
    pub workbook: WorkbookId,
    pub cell: Cell,
    pub root_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    Open,
    Resolved,
    Reopened,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Comment {
    pub author: ActorId,
    pub text: String,
}

impl Comment {
    fn validate(&self) -> Result<(), Error> {
        if self.text.len() > MAX_TEXT_BYTES || self.text.trim().is_empty() {
            return Err(Error::InvalidComment);
        }
        Ok(())
    }
}

pub enum ThreadAction {
    Reply(Comment),
    Resolve,
    Reopen,
}

/// A thread has its own revision sequence. Message zero is the root and
/// every subsequent message replies directly to that root.
pub struct CommentThread {
    key: ThreadKey,
    state: ThreadState,
    revision: u64,
    messages: Vec<Comment>,
}

impl CommentThread {
    pub fn open(key: ThreadKey, root: Comment) -> Result<Self, Error> {
        if key.workbook.tenant_id <= 0 || key.cell.sheet_id == 0 || key.root_id == 0 {
            return Err(Error::WrongScope);
        }
        root.validate()?;
        Ok(Self {
            key,
            state: ThreadState::Open,
            revision: 1,
            messages: vec![root],
        })
    }

    pub fn state(&self) -> ThreadState {
        self.state
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn messages(&self) -> &[Comment] {
        &self.messages
    }

    /// Resolve the target from the active workbook and the requested root.
    /// A resolved thread requires an explicit reopen before another reply.
    pub fn apply(
        &mut self,
        target: ThreadKey,
        base: u64,
        action: ThreadAction,
    ) -> Result<u64, Error> {
        if target != self.key {
            return Err(Error::WrongScope);
        }
        if base != self.revision {
            return Err(Error::RevisionConflict);
        }
        let revision = next(base)?;
        use ThreadState::{Open, Reopened, Resolved};
        match (self.state, action) {
            (Open | Reopened, ThreadAction::Resolve) => self.state = Resolved,
            (Resolved, ThreadAction::Reopen) => self.state = Reopened,
            (Open | Reopened, ThreadAction::Reply(reply)) => {
                reply.validate()?;
                if self.messages.len() > MAX_REPLIES {
                    return Err(Error::ReplyLimit);
                }
                self.messages.push(reply);
            }
            _ => return Err(Error::InvalidTransition),
        }
        self.revision = revision;
        Ok(revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{Generation, MailboxId, NodeId, SpaceId};

    fn workbook() -> WorkbookId {
        WorkbookId {
            tenant_id: 1,
            document: DocumentId {
                account_id: MailboxId::new(2).unwrap(),
                space_id: SpaceId::new(3).unwrap(),
                node_id: NodeId::new(4).unwrap(),
                epoch: Generation(5),
            },
        }
    }

    fn cell(address: &str) -> Cell {
        Cell {
            sheet_id: 7,
            address: CellAddr::from_a1(address).unwrap(),
        }
    }

    fn formula(base: u64) -> CellEdit {
        CellEdit {
            author: ActorId::new(11).unwrap(),
            cell: cell("A1"),
            base,
            content: Content::Formula("=SUM(B1:B9)".into()),
        }
    }

    #[test]
    fn a_peer_cannot_replace_or_commit_an_uncommitted_formula() {
        let id = workbook();
        let mut book = WorkbookPolicy::new(id, 8, &[7]).unwrap();
        let original = formula(8);
        assert_eq!(book.stage_cell(id, &original), Ok(()));
        assert_eq!(book.stage_cell(id, &original), Ok(()));
        for content in [
            Content::Formula("=B1".into()),
            Content::Value("42".into()),
            Content::Clear,
            original.content.clone(),
        ] {
            let peer = CellEdit {
                author: ActorId::new(12).unwrap(),
                content,
                ..original.clone()
            };
            assert_eq!(
                book.stage_cell(id, &peer),
                Err(Error::CellConflict {
                    pending: Box::new(original.clone()),
                    proposed: Box::new(peer.clone()),
                })
            );
            assert_eq!(book.commit_cell(id, &peer), Err(Error::NoMatchingDraft));
        }
        assert_eq!(book.edit_sheet(id, 7, 8), Err(Error::PendingCells));
        assert_eq!(book.version(), 8);
        assert_eq!(book.commit_cell(id, &original), Ok(9));
        assert_eq!(book.stage_cell(id, &original), Err(Error::RevisionConflict));
        assert_eq!(book.commit_cell(id, &original), Err(Error::NoMatchingDraft));
        assert_eq!(book.version(), 9);
    }

    #[test]
    fn only_the_author_in_the_original_workbook_can_withdraw_a_draft() {
        let id = workbook();
        let other = WorkbookId { tenant_id: 2, ..id };
        let mut book = WorkbookPolicy::new(id, 8, &[7]).unwrap();
        let edit = formula(8);
        assert_eq!(book.stage_cell(id, &edit), Ok(()));
        assert_eq!(book.stage_cell(other, &edit), Err(Error::WrongScope));
        assert_eq!(book.commit_cell(other, &edit), Err(Error::WrongScope));
        assert_eq!(
            book.withdraw_cell(other, edit.author, edit.cell),
            Err(Error::WrongScope)
        );
        assert_eq!(
            book.withdraw_cell(id, ActorId::new(12).unwrap(), edit.cell),
            Err(Error::NoMatchingDraft)
        );
        assert_eq!(book.withdraw_cell(id, edit.author, edit.cell), Ok(edit));
        assert_eq!(book.edit_sheet(id, 7, 8), Ok(9));
    }

    #[test]
    fn disjoint_commits_advance_one_clock_and_sheet_edits_fence_older_cells() {
        let id = workbook();
        let mut book = WorkbookPolicy::new(id, 10, &[7, 8]).unwrap();
        let first = formula(10);
        let second = CellEdit {
            author: ActorId::new(12).unwrap(),
            cell: cell("C1"),
            content: Content::Value("3".into()),
            ..first.clone()
        };
        assert_eq!(book.stage_cell(id, &first), Ok(()));
        assert_eq!(book.stage_cell(id, &second), Ok(()));
        assert_eq!(book.commit_cell(id, &first), Ok(11));
        assert_eq!(book.edit_sheet(id, 8, 10), Ok(12));
        assert_eq!(book.commit_cell(id, &second), Ok(13));
        assert_eq!(book.edit_sheet(id, 7, 12), Err(Error::RevisionConflict));
        assert_eq!(book.edit_sheet(id, 7, 14), Err(Error::RevisionConflict));
        assert_eq!(book.edit_sheet(id, 7, 13), Ok(14));
        for base in [13, 15] {
            assert_eq!(
                book.stage_cell(id, &formula(base)),
                Err(Error::RevisionConflict)
            );
        }
        assert_eq!(book.stage_cell(id, &formula(14)), Ok(()));
        assert_eq!(book.commit_cell(id, &formula(14)), Ok(15));
    }

    #[test]
    fn version_exhaustion_never_wraps_or_removes_a_pending_edit() {
        let id = workbook();
        let mut book = WorkbookPolicy::new(id, u64::MAX - 1, &[7, 8]).unwrap();
        let edit = formula(u64::MAX - 1);
        assert_eq!(book.stage_cell(id, &edit), Ok(()));
        assert_eq!(book.edit_sheet(id, 8, edit.base), Ok(u64::MAX));
        assert_eq!(book.commit_cell(id, &edit), Err(Error::VersionExhausted));
        assert_eq!(book.edit_sheet(id, 7, u64::MAX), Err(Error::PendingCells));
        assert_eq!(
            book.edit_sheet(id, 8, u64::MAX),
            Err(Error::VersionExhausted)
        );
        assert_eq!(book.version(), u64::MAX);
    }

    fn key() -> ThreadKey {
        ThreadKey {
            workbook: workbook(),
            cell: cell("A1"),
            root_id: 9,
        }
    }

    fn comment(author: i64, text: &str) -> Comment {
        Comment {
            author: ActorId::new(author).unwrap(),
            text: text.into(),
        }
    }

    #[test]
    fn replies_require_an_open_or_explicitly_reopened_thread() {
        use ThreadAction::{Reopen, Reply, Resolve};
        let key = key();
        let mut thread = CommentThread::open(key, comment(11, "Check sum")).unwrap();
        assert_eq!(thread.state(), ThreadState::Open);
        assert_eq!(thread.apply(key, 1, Reopen), Err(Error::InvalidTransition));
        assert_eq!(thread.apply(key, 1, Reply(comment(12, "Checked"))), Ok(2));
        assert_eq!(thread.apply(key, 1, Resolve), Err(Error::RevisionConflict));
        assert_eq!(thread.apply(key, 2, Resolve), Ok(3));
        assert_eq!(thread.state(), ThreadState::Resolved);
        assert_eq!(thread.apply(key, 3, Resolve), Err(Error::InvalidTransition));
        assert_eq!(
            thread.apply(key, 3, Reply(comment(12, "More"))),
            Err(Error::InvalidTransition)
        );
        assert_eq!(thread.apply(key, 3, Reopen), Ok(4));
        assert_eq!(thread.state(), ThreadState::Reopened);
        assert_eq!(thread.apply(key, 4, Reply(comment(11, "Add B10"))), Ok(5));
        assert_eq!(thread.apply(key, 5, Resolve), Ok(6));
        assert_eq!(
            thread.messages(),
            &[
                comment(11, "Check sum"),
                comment(12, "Checked"),
                comment(11, "Add B10"),
            ]
        );
    }

    #[test]
    fn rejected_replies_do_not_consume_a_revision_or_a_reply_slot() {
        let key = key();
        let mut thread = CommentThread::open(key, comment(11, "Root")).unwrap();
        for invalid in ["  ".to_owned(), "x".repeat(MAX_TEXT_BYTES + 1)] {
            let reply = ThreadAction::Reply(comment(12, &invalid));
            assert_eq!(thread.apply(key, 1, reply), Err(Error::InvalidComment));
        }
        for base in 1..=MAX_REPLIES as u64 {
            let reply = ThreadAction::Reply(comment(12, "Reply"));
            assert_eq!(thread.apply(key, base, reply), Ok(base + 1));
        }
        let revision = thread.revision();
        let extra = ThreadAction::Reply(comment(12, "Extra"));
        assert_eq!(thread.apply(key, revision, extra), Err(Error::ReplyLimit));
        assert_eq!(thread.revision(), revision);
        assert_eq!(thread.messages().len(), MAX_REPLIES + 1);
    }

    #[test]
    fn replies_cannot_cross_tenants_workbooks_epochs_cells_or_roots() {
        let key = key();
        let mut thread = CommentThread::open(key, comment(11, "Root")).unwrap();
        let mut tenant = key;
        tenant.workbook.tenant_id += 1;
        let mut workbook = key;
        workbook.workbook.document.node_id = NodeId::new(50).unwrap();
        let mut epoch = key;
        epoch.workbook.document.epoch = Generation(6);
        let mut anchor = key;
        anchor.cell = cell("A2");
        let mut root = key;
        root.root_id += 1;
        for foreign in [tenant, workbook, epoch, anchor, root] {
            let reply = ThreadAction::Reply(comment(12, "Wrong thread"));
            assert_eq!(thread.apply(foreign, 1, reply), Err(Error::WrongScope));
        }
        assert_eq!(thread.revision(), 1);
        assert_eq!(thread.messages(), &[comment(11, "Root")]);
    }
}
