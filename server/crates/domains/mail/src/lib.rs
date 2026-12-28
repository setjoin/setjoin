//! W15 (#905) in-memory checks on decoded fixtures. No dispatch or persistence.
#![forbid(unsafe_code)]

pub mod delegation_sentcopy_policy;
mod editor;
mod items;
pub mod welcome;

pub use editor::*;
pub use items::*;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Scope,
    Permission,
    Invalid,
    Limit,
    Busy,
    Stale,
    ReadOnly,
    Conflict,
    Dirty,
    ConfirmationRequired,
    InvalidSelection,
    UnsupportedField,
}

/// Session is a positive, unique editor instance ID supplied by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant: i64,
    pub user: i64,
    pub mailbox: i64,
    pub session: i64,
}

/// Independent current grants. The welcome editor requires the admin grant.
#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub scope: Scope,
    pub writable: bool,
    pub welcome_admin: bool,
}

impl Scope {
    fn check(self, other: Self) -> Result<(), Error> {
        if self != other
            || self.tenant <= 0
            || self.user <= 0
            || self.mailbox <= 0
            || self.session <= 0
        {
            return Err(Error::Scope);
        }
        Ok(())
    }

    fn write(self, access: Access) -> Result<(), Error> {
        self.check(access.scope)?;
        if !access.writable {
            return Err(Error::Permission);
        }
        Ok(())
    }
}

const BODY_BYTES: usize = 65_536;

fn text(value: &str, limit: usize) -> Result<(), Error> {
    if value.len() > limit {
        return Err(Error::Limit);
    }
    if value.contains('\0') {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn label(value: &str) -> Result<(), Error> {
    text(value, 320)?;
    if value.trim().is_empty() || value.trim().chars().any(char::is_control) {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Compare the complete synthetic receipt key before consuming a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket<T> {
    pub scope: Scope,
    pub sequence: u64,
    pub request: T,
}

struct Requests<T> {
    scope: Scope,
    sequence: u64,
    pending: Option<Ticket<T>>,
}

impl<T: Copy + Eq> Requests<T> {
    fn new(scope: Scope) -> Result<Self, Error> {
        scope.check(scope)?;
        Ok(Self {
            scope,
            sequence: 0,
            pending: None,
        })
    }

    fn idle(&self) -> Result<(), Error> {
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    fn begin(&mut self, request: T) -> Result<Ticket<T>, Error> {
        self.idle()?;
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Limit)?;
        let ticket = Ticket {
            scope: self.scope,
            sequence: self.sequence,
            request,
        };
        self.pending = Some(ticket);
        Ok(ticket)
    }

    fn consume(&mut self, ticket: Ticket<T>) -> Result<(), Error> {
        self.scope.check(ticket.scope)?;
        if self.pending != Some(ticket) {
            return Err(Error::Stale);
        }
        self.pending = None;
        Ok(())
    }
}
