use super::{
    signature_html, Access, Defaults, Error, Item, Kind, Requests, Row, RulePreview, Scope, Ticket,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Loading,
    Failed,
    Empty,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    New,
    Switch(i64),
    Back,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Ask,
    Cancel,
    Discard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impact {
    RemovesItem,
    StopsRule,
    ClearsDefaults(Defaults),
}

/// The original row binds confirmation to the exact item reviewed.
#[derive(Debug, PartialEq, Eq)]
pub struct Review<'a> {
    row: Row<'a>,
    pub label: String,
    pub impact: Impact,
    pub undoable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Load,
    Save,
    Delete,
    Undo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub kind: Kind,
    pub operation: Operation,
    pub id: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Feedback<'a> {
    pub request: Request,
    pub name: &'a str,
    pub success: bool,
}

pub struct Editor<'a> {
    requests: Requests<Request>,
    kind: Kind,
    phase: Phase,
    rows: Vec<Row<'a>>,
    draft: Option<Row<'a>>,
    baseline: Option<Row<'a>>,
    undo: Option<Row<'a>>,
}

impl<'a> Editor<'a> {
    pub fn new(scope: Scope, kind: Kind) -> Result<Self, Error> {
        Ok(Self {
            requests: Requests::new(scope)?,
            kind,
            phase: Phase::Loading,
            rows: Vec::new(),
            draft: None,
            baseline: None,
            undo: None,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn rows(&self) -> &[Row<'a>] {
        &self.rows
    }

    pub fn draft(&self) -> Option<Row<'a>> {
        self.draft
    }

    /// Eligible organizing actions in the same priority and ID order as the list.
    pub fn rule_previews(&self, scope: Scope) -> Result<Vec<RulePreview<'a>>, Error> {
        self.requests.scope.check(scope)?;
        if self.kind != Kind::Rule || !matches!(self.phase, Phase::Ready | Phase::Empty) {
            return Err(Error::ReadOnly);
        }
        Ok(self
            .rows
            .iter()
            .filter_map(|row| match row.item {
                Item::Rule(rule) => rule.preview(row.id),
                _ => None,
            })
            .collect())
    }

    fn find(&self, id: i64) -> Option<Row<'a>> {
        self.rows.iter().copied().find(|row| row.id == id)
    }

    fn capacity(&self) -> usize {
        if self.kind == Kind::Signature {
            100
        } else {
            256
        }
    }

    fn ready(&self, access: Access) -> Result<(), Error> {
        self.requests.scope.write(access)?;
        self.requests.idle()?;
        if !matches!(self.phase, Phase::Empty | Phase::Ready) {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    fn refresh_view(&mut self) {
        self.rows.sort_by_key(|row| match row.item {
            Item::Step { position, .. } => (i64::from(position), row.name, row.id),
            Item::Template { .. } => (0, row.name, row.id),
            Item::Signature(_) => (0, "", row.id),
            Item::Rule(rule) => (i64::from(rule.priority), "", row.id),
        });
        self.phase = if self.rows.is_empty() {
            Phase::Empty
        } else {
            Phase::Ready
        };
    }

    pub fn load(&mut self, scope: Scope) -> Result<Ticket<Request>, Error> {
        self.requests.scope.check(scope)?;
        let ticket = self.requests.begin(Request {
            kind: self.kind,
            operation: Operation::Load,
            id: None,
        })?;
        self.phase = Phase::Loading;
        Ok(ticket)
    }

    /// None represents a failed read. Validate the entire response before replacing cached rows.
    pub fn loaded(
        &mut self,
        ticket: Ticket<Request>,
        rows: Option<&[Row<'a>]>,
    ) -> Result<(), Error> {
        if ticket.request.operation != Operation::Load {
            return Err(Error::Stale);
        }
        self.requests.consume(ticket)?;
        self.phase = Phase::Failed;
        let Some(rows) = rows else { return Ok(()) };
        if rows.len() > self.capacity() {
            return Err(Error::Limit);
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut new_mail = false;
        let mut reply = false;
        for row in rows {
            row.check(self.requests.scope, self.kind)?;
            if !ids.insert(row.id)
                || (matches!(self.kind, Kind::Template | Kind::Signature)
                    && !names.insert(row.name.trim()))
            {
                return Err(Error::Conflict);
            }
            if let Item::Signature(sig) = row.item {
                if (new_mail && sig.defaults.new_mail) || (reply && sig.defaults.reply) {
                    return Err(Error::Conflict);
                }
                new_mail |= sig.defaults.new_mail;
                reply |= sig.defaults.reply;
            }
        }
        self.rows = rows.to_vec();
        self.undo = None;
        self.refresh_view();
        Ok(())
    }

    pub fn navigate(
        &mut self,
        scope: Scope,
        to: Destination,
        choice: Decision,
    ) -> Result<Option<Destination>, Error> {
        self.requests.scope.check(scope)?;
        self.requests.idle()?;
        if choice == Decision::Cancel {
            return Ok(None);
        }
        if self.draft.is_some() && choice != Decision::Discard {
            return Err(Error::Dirty);
        }
        if let Destination::Switch(id) = to {
            self.find(id).ok_or(Error::Invalid)?;
        }
        self.draft = None;
        self.baseline = None;
        Ok(Some(to))
    }

    /// A new draft has a unique synthetic ID. A refresh cannot silently rebase an edit.
    pub fn edit(&mut self, access: Access, mut row: Row<'a>) -> Result<(), Error> {
        self.ready(access)?;
        row.check_draft(self.requests.scope, self.kind)?;
        if self.draft.is_some_and(|old| old.id != row.id) {
            return Err(Error::Dirty);
        }
        let existing = self.find(row.id);
        if self.kind == Kind::Rule {
            for candidate in [existing, Some(row)].into_iter().flatten() {
                if candidate.controls(access)?.read_only.is_some() {
                    return Err(Error::ReadOnly);
                }
            }
            // Recreation evidence covers only the exact snapshot that was read.
            // A changed program needs a fresh verified read before offering undo.
            if existing != Some(row) || (self.draft.is_some() && existing != self.baseline) {
                if let Item::Rule(ref mut rule) = row.item {
                    rule.restore_verified = false;
                }
            }
        }
        if self.draft.is_none() {
            self.baseline = existing;
        }
        self.draft = Some(row);
        Ok(())
    }

    fn check_save(&self, row: Row<'a>) -> Result<(), Error> {
        row.check(self.requests.scope, self.kind)?;
        if self.find(row.id) != self.baseline {
            return Err(Error::Conflict);
        }
        if self.baseline.is_none() && self.rows.len() >= self.capacity() {
            return Err(Error::Limit);
        }
        // Name/alias upserts cannot rename an existing record in place.
        if matches!(self.kind, Kind::Template | Kind::Signature)
            && (self.baseline.is_some_and(|old| old.name != row.name)
                || self
                    .rows
                    .iter()
                    .any(|other| other.id != row.id && other.name.trim() == row.name.trim()))
        {
            return Err(Error::Conflict);
        }
        if let Item::Signature(sig) = row.item {
            let stored = self.baseline.and_then(|old| match old.item {
                Item::Signature(s) => Some(s),
                _ => None,
            });
            if signature_html(stored, sig.plain)? != sig.html {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    pub fn review(&self, access: Access, id: i64) -> Result<Review<'a>, Error> {
        self.ready(access)?;
        let row = self.find(id).ok_or(Error::Invalid)?;
        let impact = match row.item {
            Item::Rule(_) => Impact::StopsRule,
            Item::Signature(s) => Impact::ClearsDefaults(s.defaults),
            _ => Impact::RemovesItem,
        };
        Ok(Review {
            row,
            label: format!("Delete {:?} {} #{id}", self.kind, row.name),
            impact,
            undoable: self.kind == Kind::Rule && row.controls(access)?.can_undo,
        })
    }

    pub fn save(&mut self, access: Access) -> Result<Ticket<Request>, Error> {
        self.ready(access)?;
        let row = self.draft.ok_or(Error::Invalid)?;
        self.check_save(row)?;
        self.begin(Operation::Save, row.id)
    }

    /// Dropping a review cancels it. Only independently restorable rules skip confirmation.
    pub fn delete(
        &mut self,
        access: Access,
        review: &Review<'a>,
        confirmed: bool,
    ) -> Result<Ticket<Request>, Error> {
        let current = self.review(access, review.row.id)?;
        if current != *review {
            return Err(Error::Stale);
        }
        if self.draft.is_some_and(|draft| draft.id == current.row.id) {
            return Err(Error::Dirty);
        }
        if !current.undoable && !confirmed {
            return Err(Error::ConfirmationRequired);
        }
        self.begin(Operation::Delete, current.row.id)
    }

    pub fn undo(&mut self, access: Access) -> Result<Ticket<Request>, Error> {
        self.ready(access)?;
        let row = self.undo.ok_or(Error::Invalid)?;
        if self.find(row.id).is_some() || self.draft.is_some_and(|draft| draft.id == row.id) {
            return Err(Error::Conflict);
        }
        self.begin(Operation::Undo, row.id)
    }

    fn begin(&mut self, operation: Operation, id: i64) -> Result<Ticket<Request>, Error> {
        self.requests.begin(Request {
            kind: self.kind,
            operation,
            id: Some(id),
        })
    }

    pub fn finish(
        &mut self,
        access: Access,
        ticket: Ticket<Request>,
        success: bool,
    ) -> Result<Feedback<'a>, Error> {
        self.requests.scope.check(access.scope)?;
        let request = ticket.request;
        let id = request.id.ok_or(Error::Stale)?;
        self.requests.consume(ticket)?;
        if let Err(error) = self.requests.scope.write(access) {
            if success {
                self.phase = Phase::Failed;
            }
            return Err(error);
        }
        let row = match request.operation {
            Operation::Save => self.draft,
            Operation::Delete => self.find(id),
            Operation::Undo => self.undo,
            Operation::Load => None,
        }
        .ok_or(Error::Stale)?;
        if success {
            let recover = request.operation == Operation::Delete
                && self.kind == Kind::Rule
                && row.controls(access)?.can_undo;
            self.undo = recover.then_some(row);
            self.rows.retain(|other| other.id != id);
            if request.operation == Operation::Save {
                self.draft = None;
                self.baseline = None;
                if let Item::Signature(sig) = row.item {
                    for other in &mut self.rows {
                        if let Item::Signature(ref mut old) = other.item {
                            old.defaults.new_mail &= !sig.defaults.new_mail;
                            old.defaults.reply &= !sig.defaults.reply;
                        }
                    }
                }
            }
            if request.operation != Operation::Delete {
                self.rows.push(row);
            }
            self.refresh_view();
        }
        Ok(Feedback {
            request,
            name: row.name,
            success,
        })
    }
}
