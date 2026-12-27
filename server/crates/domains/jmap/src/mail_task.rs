//! A08 (#979) synthetic model for one personal follow-up and its single linked task.
//! Keep the same plan across reconnects. The reducers own durable deduplication,
//! multi-task flag reconciliation and delivery. No network or storage operations.
#![forbid(unsafe_code)]

use setjoin_contracts::go_time::parse_rfc3339_jiff;

pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_BODY_BYTES: usize = 16_384;
const MAX_TIMESTAMP_BYTES: usize = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidText,
    InvalidTime,
    InvalidTransition,
}

/// An absolute instant at the database's microsecond resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(i64);

impl Instant {
    pub fn parse(raw: &str) -> Result<Self, Error> {
        if raw.len() > MAX_TIMESTAMP_BYTES {
            return Err(Error::InvalidTime);
        }
        let (local, _, utc) = parse_rfc3339_jiff(raw).ok_or(Error::InvalidTime)?;
        if local.year() < 1
            || utc.to_zoned(jiff::tz::TimeZone::UTC).year() < 1
            || utc.subsec_nanosecond().checked_rem(1_000) != Some(0)
        {
            return Err(Error::InvalidTime);
        }
        Ok(Self(utc.as_microsecond()))
    }

    pub fn unix_micros(self) -> i64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub owner_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskKey {
    pub scope: Scope,
    pub id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageKey {
    pub scope: Scope,
    pub id: i64,
    pub received_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskAccess {
    Denied,
    Read,
    Write,
}

/// Fresh, trusted permissions for this actor and task on each call. Supply
/// live_mail only after checking entitlement and the live partitioned row.
#[derive(Clone, Copy)]
pub struct Access {
    pub task: TaskKey,
    pub actor_id: i64,
    pub tasks: TaskAccess,
    pub calendar: bool,
    pub live_mail: Option<MessageKey>,
}

impl Access {
    fn owner(self) -> bool {
        self.actor_id == self.task.scope.owner_id
    }

    fn require_writer(self) -> Result<(), Error> {
        if !self.owner() || self.tasks != TaskAccess::Write {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Open,
    Completed,
    Cancelled,
}

/// The caller supplies task-owned text. No mail subject, preview or URL is stored.
pub struct Draft<'a> {
    pub title: &'a str,
    pub body: &'a str,
    pub due_at: Instant,
    pub reminder_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agenda<'a> {
    pub title: &'a str,
    pub status: Status,
    pub due_at: Instant,
    pub reminder_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailFlag {
    pub flagged: bool,
    pub due_at: Option<Instant>,
    pub reminder_at: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Views<'a> {
    pub task: Agenda<'a>,
    pub body: &'a str,
    pub linked_message: Option<MessageKey>,
    pub calendar: Option<Agenda<'a>>,
    pub mail: Option<MailFlag>,
}

/// A task occurrence is independent of the device, display offset and mail link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Firing {
    pub task: TaskKey,
    pub scheduled_at: Instant,
}

#[derive(Clone, Copy)]
enum Reminder {
    Pending { at: Instant, from: Option<Firing> },
    Fired { key: Firing, observed_at: Instant },
}

pub struct FollowUp<'a> {
    task: TaskKey,
    source: MessageKey,
    title: &'a str,
    body: &'a str,
    due_at: Instant,
    status: Status,
    reminder: Option<Reminder>,
}

impl<'a> FollowUp<'a> {
    pub fn track(access: Access, source: MessageKey, draft: Draft<'a>) -> Result<Self, Error> {
        access.require_writer()?;
        let scope = access.task.scope;
        if scope.tenant_id <= 0
            || scope.mailbox_id <= 0
            || scope.owner_id <= 0
            || access.task.id <= 0
            || source.scope != scope
            || source.id <= 0
            || access.live_mail != Some(source)
        {
            return Err(Error::Denied);
        }
        if draft.title.len() > MAX_TITLE_BYTES
            || draft.body.len() > MAX_BODY_BYTES
            || draft.title.trim().is_empty()
            || draft.title.chars().any(char::is_control)
            || draft.body.contains('\0')
        {
            return Err(Error::InvalidText);
        }
        if draft.reminder_at.is_some_and(|at| at > draft.due_at) {
            return Err(Error::InvalidTime);
        }
        Ok(Self {
            task: access.task,
            source,
            title: draft.title,
            body: draft.body,
            due_at: draft.due_at,
            status: Status::Open,
            reminder: draft
                .reminder_at
                .map(|at| Reminder::Pending { at, from: None }),
        })
    }

    fn check(&self, access: Access) -> Result<(), Error> {
        if access.actor_id <= 0 || access.task != self.task || access.tasks == TaskAccess::Denied {
            return Err(Error::Denied);
        }
        // A shared task reader must not be able to probe the private link by
        // comparing the results for different messages in the same mailbox.
        if access.live_mail.is_some_and(|key| {
            key.scope != self.task.scope || key.id <= 0 || (access.owner() && key != self.source)
        }) {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn views(&self, access: Access) -> Result<Views<'a>, Error> {
        self.check(access)?;
        let task = Agenda {
            title: self.title,
            status: self.status,
            due_at: self.due_at,
            reminder_at: match self.reminder {
                Some(Reminder::Pending { at, .. }) => Some(at),
                Some(Reminder::Fired { key, .. }) => Some(key.scheduled_at),
                None => None,
            },
        };
        let linked_message = access.live_mail.filter(|_| access.owner());
        let flagged = self.status == Status::Open;
        Ok(Views {
            task,
            body: self.body,
            linked_message,
            calendar: access.calendar.then_some(task),
            mail: linked_message.map(|_| MailFlag {
                flagged,
                due_at: flagged.then_some(self.due_at),
                reminder_at: task.reminder_at,
            }),
        })
    }

    /// Both views consume the same pending occurrence, including after reconnect.
    pub fn take_due(&mut self, access: Access, now: Instant) -> Result<Option<Firing>, Error> {
        self.check(access)?;
        access.require_writer()?;
        let Some(Reminder::Pending { at, .. }) = self.reminder else {
            return Ok(None);
        };
        if now < at {
            return Ok(None);
        }
        let key = Firing {
            task: self.task,
            scheduled_at: at,
        };
        self.reminder = Some(Reminder::Fired {
            key,
            observed_at: now,
        });
        Ok(Some(key))
    }

    /// A snooze can pass the deadline. It never moves the deadline itself.
    pub fn snooze(
        &mut self,
        access: Access,
        firing: Firing,
        now: Instant,
        until: Instant,
    ) -> Result<(), Error> {
        self.check(access)?;
        access.require_writer()?;
        match self.reminder {
            Some(Reminder::Pending {
                at,
                from: Some(key),
            }) if key == firing && at == until => Ok(()),
            Some(Reminder::Fired { key, observed_at }) if key == firing => {
                if now < observed_at || until <= now {
                    return Err(Error::InvalidTime);
                }
                self.reminder = Some(Reminder::Pending {
                    at: until,
                    from: Some(key),
                });
                Ok(())
            }
            _ => Err(Error::InvalidTransition),
        }
    }

    pub fn close(&mut self, access: Access, outcome: Status) -> Result<(), Error> {
        self.check(access)?;
        access.require_writer()?;
        if outcome == Status::Open || (self.status != Status::Open && self.status != outcome) {
            return Err(Error::InvalidTransition);
        }
        self.status = outcome;
        self.reminder = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
