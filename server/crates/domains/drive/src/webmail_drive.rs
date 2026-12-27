//! W13 (#903). One in-memory panel per selection. The adapter supplies the
//! authenticated scope, complete authorized observations and fresh permission
//! (including retention) for the exact action. These plans confer no authority.
//! Keep tickets with their originating requests, including across retries.
#![forbid(unsafe_code)]

mod access;
mod admin;
mod operations;
#[cfg(test)]
mod tests;

pub use access::*;
pub use admin::*;
pub use operations::*;
use std::collections::BTreeSet;
use std::sync::Arc;

pub const MAX_ROWS: usize = 512;
pub const MAX_TEXT_BYTES: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text(Arc<str>);

impl Text {
    pub fn new(value: &str) -> Result<Self, Error> {
        if value.len() > MAX_TEXT_BYTES
            || value.trim().is_empty()
            || value.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        Ok(Self(value.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn unique<T, K: Ord>(rows: &[T], key: impl Fn(&T) -> K) -> bool {
    let mut seen = BTreeSet::new();
    rows.len() <= MAX_ROWS && rows.iter().all(|row| seen.insert(key(row)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Stale,
    Denied,
    Revoked,
    Busy,
    Unavailable,
    Conflict,
    TooShort,
    Changed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant: i64,
    pub actor: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Node {
    pub space: i64,
    pub id: i64,
}

impl Node {
    fn valid(self) -> bool {
        self.space > 0 && self.id > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub node: Node,
    pub name: Text,
    pub folder: bool,
}

#[derive(Debug)]
pub struct Child {
    pub parent: Option<i64>,
    pub item: Item,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Spaces,
    /// An absent parent denotes the space root.
    Folder {
        space: i64,
        parent: Option<i64>,
    },
    Versions(Node),
    Trash(i64),
    Search {
        space: Option<i64>,
        query: Text,
    },
    Access(Node),
    Locks(i64),
    Members(Text),
    Audit(Member),
    Default(Rule),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub scope: Scope,
    pub target: Target,
}

#[derive(Debug)]
pub enum Page {
    Spaces(Vec<i64>),
    Folder { writable: bool, rows: Vec<Child> },
    Versions(Vec<i64>),
    Trash(Vec<Item>),
    Search(Vec<Item>),
    Access(Access),
    Locks(Vec<Lock>),
    Members(Vec<Member>),
    Audit(Vec<AuditRow>),
    Default(Fallback),
}

fn items(rows: &[Item], space: Option<i64>) -> bool {
    unique(rows, |item| item.node)
        && rows
            .iter()
            .all(|item| item.node.valid() && space.is_none_or(|s| s == item.node.space))
}

impl Page {
    fn matches(&self, target: &Target) -> bool {
        match (target, self) {
            (Target::Spaces, Self::Spaces(ids)) | (Target::Versions(_), Self::Versions(ids)) => {
                unique(ids, |id| *id) && ids.iter().all(|id| *id > 0)
            }
            (Target::Folder { space, parent }, Self::Folder { rows, .. }) => {
                unique(rows, |row| row.item.node)
                    && rows.iter().all(|row| {
                        let node = row.item.node;
                        node.valid()
                            && node.space == *space
                            && row.parent == *parent
                            && Some(node.id) != *parent
                    })
            }
            (Target::Trash(space), Self::Trash(rows)) => items(rows, Some(*space)),
            (Target::Search { space, .. }, Self::Search(rows)) => items(rows, *space),
            (Target::Access(node), Self::Access(access)) => access.valid(*node),
            (Target::Locks(space), Self::Locks(rows)) => valid_locks(*space, rows),
            (Target::Members(_), Self::Members(rows)) => valid_members(rows),
            (Target::Audit(member), Self::Audit(rows)) => {
                unique(rows, |row| row.id)
                    && rows
                        .iter()
                        .all(|row| row.id > 0 && row.user_id == member.id)
            }
            (Target::Default(rule), Self::Default(next)) => next.valid(rule),
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Read(Arc<Selection>);

impl Read {
    pub fn selection(&self) -> &Selection {
        &self.0
    }
}

#[derive(Debug)]
pub enum State {
    Idle,
    Loading,
    Failed(Error),
    Ready(Page),
    Revoked,
}

#[derive(Debug)]
pub struct Panel {
    scope: Scope,
    read: Option<Read>,
    state: State,
    dialog: Option<Dialog>,
}

impl Panel {
    pub fn new(scope: Scope) -> Result<Self, Error> {
        if scope.tenant <= 0 || scope.actor <= 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            scope,
            read: None,
            state: State::Idle,
            dialog: None,
        })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn current(&self) -> Option<&Read> {
        self.read.as_ref()
    }

    pub fn clear(&mut self) {
        self.read = None;
        self.dialog = None;
        if !matches!(self.state, State::Revoked) {
            self.state = State::Idle;
        }
    }

    pub fn revoke(&mut self) {
        self.clear();
        self.state = State::Revoked;
    }

    pub fn start(&mut self, target: Target) -> Result<Read, Error> {
        let valid = match &target {
            Target::Spaces | Target::Members(_) => true,
            Target::Folder { space, parent } => *space > 0 && parent.is_none_or(|id| id > 0),
            Target::Versions(node) | Target::Access(node) => node.valid(),
            Target::Trash(id) | Target::Locks(id) => *id > 0,
            Target::Search { space, .. } => space.is_none_or(|id| id > 0),
            Target::Audit(_) => false, // Only from a verified member lookup.
            Target::Default(rule) => rule.valid_target(),
        };
        if !valid {
            self.clear();
            return Err(Error::Invalid);
        }
        self.load(target)
    }

    fn load(&mut self, target: Target) -> Result<Read, Error> {
        if matches!(self.state, State::Revoked) {
            return Err(Error::Revoked);
        }
        let read = Read(Arc::new(Selection {
            scope: self.scope,
            target,
        }));
        self.read = Some(read.clone());
        self.state = State::Loading;
        self.dialog = None;
        Ok(read)
    }

    pub fn retry(&mut self) -> Result<Read, Error> {
        if !matches!(self.state, State::Failed(_)) {
            return Err(Error::Stale);
        }
        let target = self
            .current()
            .ok_or(Error::Stale)?
            .selection()
            .target
            .clone();
        self.load(target)
    }

    fn check_read(&self, read: &Read) -> Result<(), Error> {
        if self
            .current()
            .is_some_and(|current| Arc::ptr_eq(&current.0, &read.0))
        {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }

    /// Observed context comes from the scoped response, including for empty pages.
    pub fn finish(
        &mut self,
        read: &Read,
        observed: &Selection,
        result: Result<Page, Error>,
    ) -> Result<(), Error> {
        self.check_read(read)?;
        let result = if observed == read.selection() {
            result
        } else {
            Err(Error::Invalid)
        };
        if matches!(result, Err(Error::Revoked)) {
            self.revoke();
            return Err(Error::Revoked);
        }
        if !matches!(self.state, State::Loading) {
            return Err(Error::Stale);
        }
        let result = result.and_then(|page| {
            if page.matches(&observed.target) {
                Ok(page)
            } else {
                Err(Error::Invalid)
            }
        });
        match result {
            Ok(page) => {
                self.state = State::Ready(page);
                Ok(())
            }
            Err(error) => {
                self.state = State::Failed(error);
                Err(error)
            }
        }
    }

    pub fn select_member(&mut self, read: &Read, selected: &Member) -> Result<Read, Error> {
        self.check_read(read)?;
        if !matches!(&self.state, State::Ready(Page::Members(rows)) if rows.contains(selected)) {
            return Err(Error::Invalid);
        }
        self.load(Target::Audit(selected.clone()))
    }
}
