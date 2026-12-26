//! Count summaries for RFC 2177 IDLE and RFC 5465 NOTIFY.
//!
//! Use one planner per authenticated session, selection and subscription.
//! Events are wakeups. Only current, readable snapshots supply wire data.
//! The caller handles IDLE/DONE framing, NOTIFY command validation and any
//! ordered EXPUNGE/VANISHED, FETCH or LIST replies. In particular, deliver
//! removals before draining here since EXISTS cannot remove messages.
#![forbid(unsafe_code)]

use std::num::NonZeroU32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum EventKind {
    MessageNew = 1,
    MessageExpunge = 2,
    FlagChange = 4,
    AnnotationChange = 8,
    MailboxName = 16,
    SubscriptionChange = 32,
}

/// Effective events after resolving the client's NOTIFY mailbox scope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventMask(u8);

impl EventMask {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(0b11_1111);

    pub fn new(events: &[EventKind]) -> Self {
        Self(events.iter().fold(0, |bits, &event| bits | event as u8))
    }

    pub fn contains(self, event: EventKind) -> bool {
        self.0 & event as u8 != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Ordinary IDLE watches message changes in the selected folder only.
    Idle,
    /// Applies during IDLE too. An empty mask suppresses all summaries.
    Notify(EventMask),
}

/// The authenticated recipient, mailbox and folder tag used by MailboxChanges.
/// Display names are neither identities nor evidence of access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FolderKey {
    pub user_id: i64,
    pub mailbox_id: i64,
    pub tag_id: i64,
}

impl FolderKey {
    fn belongs_to(self, user_id: i64) -> bool {
        self.user_id == user_id && self.mailbox_id > 0 && self.tag_id > 0
    }
}

/// Committed counters and decoded IMAP name from a fresh authorized read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mailbox<'a> {
    pub key: FolderKey,
    pub name: &'a str,
    pub messages: u32,
    pub unseen: u32,
    pub uid_next: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidCapacity,
    QueueFull,
    InvalidSnapshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enqueued {
    Ignored,
    Queued,
    Coalesced,
}

/// Hard per-session limit even if a caller requests an excessive capacity.
pub const MAX_PENDING: usize = 1024;

pub struct Planner {
    user_id: i64,
    selected: Option<FolderKey>,
    mode: Mode,
    capacity: usize,
    pending: Vec<FolderKey>,
}

impl Planner {
    pub fn new(
        user_id: i64,
        selected: Option<FolderKey>,
        mode: Mode,
        capacity: usize,
    ) -> Result<Self, Error> {
        if user_id <= 0 || selected.is_some_and(|key| !key.belongs_to(user_id)) {
            return Err(Error::InvalidScope);
        }
        if !(1..=MAX_PENDING).contains(&capacity) {
            return Err(Error::InvalidCapacity);
        }
        Ok(Self {
            user_id,
            selected,
            mode,
            capacity,
            pending: Vec::new(),
        })
    }

    /// Supply the intersection of watched and currently readable folders.
    /// Filter before testing capacity so denied events cannot evict work or
    /// trigger overflow. On QueueFull, drain and retry the new key.
    pub fn enqueue(
        &mut self,
        key: FolderKey,
        event: EventKind,
        readable: &[FolderKey],
    ) -> Result<Enqueued, Error> {
        let wanted = match self.mode {
            Mode::Idle => {
                self.selected == Some(key)
                    && matches!(
                        event,
                        EventKind::MessageNew | EventKind::MessageExpunge | EventKind::FlagChange
                    )
            }
            Mode::Notify(mask) => mask.contains(event),
        };
        if !wanted || !key.belongs_to(self.user_id) || !readable.contains(&key) {
            return Ok(Enqueued::Ignored);
        }
        if self.pending.contains(&key) {
            return Ok(Enqueued::Coalesced);
        }
        if self.pending.len() >= self.capacity {
            return Err(Error::QueueFull);
        }
        self.pending.push(key);
        Ok(Enqueued::Queued)
    }

    /// Return one complete untagged line per still-readable folder, in
    /// first-event order. Omit revoked folders, even the selection. Ambiguous
    /// or malformed snapshots fail the batch and leave it available for retry.
    pub fn drain(&mut self, readable: &[Mailbox<'_>]) -> Result<Vec<String>, Error> {
        let mut lines = Vec::new();
        for &key in &self.pending {
            let mut matches = readable.iter().filter(|mailbox| mailbox.key == key);
            let Some(mailbox) = matches.next() else {
                continue;
            };
            if matches.next().is_some() || mailbox.unseen > mailbox.messages {
                return Err(Error::InvalidSnapshot);
            }
            lines.push(if self.selected == Some(key) {
                format!("* {} EXISTS\r\n", mailbox.messages)
            } else {
                mailbox.status()?
            });
        }
        self.pending.clear();
        Ok(lines)
    }
}

impl Mailbox<'_> {
    fn status(&self) -> Result<String, Error> {
        // Bound the encoded line even when every byte needs quoting.
        if self.name.is_empty() || self.name.len() > 4096 || self.name.chars().any(char::is_control)
        {
            return Err(Error::InvalidSnapshot);
        }
        let name = self.name.replace('\\', "\\\\").replace('"', "\\\"");
        Ok(format!(
            "* STATUS \"{name}\" (MESSAGES {} UNSEEN {} UIDNEXT {})\r\n",
            self.messages, self.unseen, self.uid_next
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{Enqueued::*, EventKind::*, *};

    const INBOX: FolderKey = FolderKey {
        user_id: 11,
        mailbox_id: 21,
        tag_id: 31,
    };
    const OTHER: FolderKey = FolderKey {
        tag_id: 32,
        ..INBOX
    };
    const BOTH: &[FolderKey] = &[INBOX, OTHER];
    const EVENTS: [EventKind; 6] = [
        MessageNew,
        MessageExpunge,
        FlagChange,
        AnnotationChange,
        MailboxName,
        SubscriptionChange,
    ];

    fn snapshot(key: FolderKey, name: &str) -> Mailbox<'_> {
        Mailbox {
            key,
            name,
            messages: 8,
            unseen: 2,
            uid_next: NonZeroU32::new(45).unwrap(),
        }
    }

    #[test]
    fn notify_masks_are_independent_and_apply_to_the_selection_too() {
        for enabled in EVENTS {
            let mask = EventMask::new(&[enabled, enabled]);
            for event in EVENTS {
                assert!(EventMask::ALL.contains(event));
                assert!(!EventMask::NONE.contains(event));
                let mut plan = Planner::new(11, Some(INBOX), Mode::Notify(mask), 2).unwrap();
                for &key in BOTH {
                    let expected = if event == enabled { Queued } else { Ignored };
                    assert_eq!(plan.enqueue(key, event, BOTH), Ok(expected));
                }
            }
        }
        let mask = EventMask::new(&[MessageNew, MessageExpunge]);
        assert!(mask.contains(MessageNew) && mask.contains(MessageExpunge));
        assert!(!mask.contains(FlagChange));
    }

    #[test]
    fn ordinary_idle_is_selected_only_and_uses_absolute_counts() {
        let mut unselected = Planner::new(11, None, Mode::Idle, 1).unwrap();
        let mut plan = Planner::new(11, Some(INBOX), Mode::Idle, 1).unwrap();
        for event in EVENTS {
            assert_eq!(unselected.enqueue(INBOX, event, BOTH), Ok(Ignored));
            assert_eq!(plan.enqueue(OTHER, event, BOTH), Ok(Ignored));
        }
        for event in [AnnotationChange, MailboxName, SubscriptionChange] {
            assert_eq!(plan.enqueue(INBOX, event, BOTH), Ok(Ignored));
        }
        assert_eq!(plan.enqueue(INBOX, MessageNew, BOTH), Ok(Queued));
        for event in [MessageNew, FlagChange, MessageExpunge] {
            assert_eq!(plan.enqueue(INBOX, event, BOTH), Ok(Coalesced));
        }
        assert_eq!(
            plan.drain(&[snapshot(INBOX, "Inbox")]).unwrap(),
            ["* 8 EXISTS\r\n"]
        );
        assert!(plan.drain(&[snapshot(INBOX, "Inbox")]).unwrap().is_empty());
    }

    #[test]
    fn admission_requires_exact_user_mailbox_tag_and_read_access() {
        let foreign = FolderKey {
            user_id: 12,
            ..INBOX
        };
        let secondary = FolderKey {
            mailbox_id: 22,
            ..INBOX
        };
        let invalid = FolderKey { tag_id: 0, ..INBOX };
        let mode = Mode::Notify(EventMask::ALL);
        assert!(matches!(
            Planner::new(0, None, mode, 1),
            Err(Error::InvalidScope)
        ));
        assert!(matches!(
            Planner::new(11, Some(foreign), mode, 1),
            Err(Error::InvalidScope)
        ));
        let mut plan = Planner::new(11, Some(INBOX), mode, 1).unwrap();
        for key in [foreign, invalid] {
            assert_eq!(plan.enqueue(key, MessageNew, &[key]), Ok(Ignored));
        }
        for key in [OTHER, secondary] {
            assert_eq!(plan.enqueue(key, MessageNew, &[INBOX]), Ok(Ignored));
        }
        assert_eq!(plan.enqueue(INBOX, MessageNew, &[]), Ok(Ignored));
        assert!(plan.drain(&[snapshot(INBOX, "Inbox")]).unwrap().is_empty());
        assert_eq!(
            plan.enqueue(secondary, MessageNew, &[secondary]),
            Ok(Queued)
        );
        assert_eq!(
            plan.drain(&[snapshot(secondary, "Inbox")]).unwrap(),
            ["* STATUS \"Inbox\" (MESSAGES 8 UNSEEN 2 UIDNEXT 45)\r\n"]
        );
    }

    #[test]
    fn drain_discards_revoked_work_including_selected_counts() {
        let mut plan = Planner::new(11, Some(INBOX), Mode::Notify(EventMask::ALL), 2).unwrap();
        let inbox = snapshot(INBOX, "Inbox");
        let other = snapshot(OTHER, "Private");
        for visible in [inbox, other] {
            for &key in BOTH {
                assert_eq!(plan.enqueue(key, MessageNew, BOTH), Ok(Queued));
            }
            let expected = if visible.key == INBOX {
                "* 8 EXISTS\r\n"
            } else {
                "* STATUS \"Private\" (MESSAGES 8 UNSEEN 2 UIDNEXT 45)\r\n"
            };
            assert_eq!(plan.drain(&[visible]).unwrap(), [expected]);
            assert!(plan.drain(&[inbox, other]).unwrap().is_empty());
        }
    }

    #[test]
    fn capacity_applies_to_distinct_authorized_keys_and_allows_retry() {
        let mode = Mode::Notify(EventMask::new(&[MessageNew, MessageExpunge]));
        for limit in [0, usize::MAX] {
            assert!(matches!(
                Planner::new(11, None, mode, limit),
                Err(Error::InvalidCapacity)
            ));
        }
        let mut plan = Planner::new(11, None, mode, 1).unwrap();
        assert_eq!(plan.enqueue(INBOX, MessageNew, BOTH), Ok(Queued));
        assert_eq!(plan.enqueue(OTHER, FlagChange, BOTH), Ok(Ignored));
        assert_eq!(plan.enqueue(OTHER, MessageNew, &[INBOX]), Ok(Ignored));
        assert_eq!(plan.enqueue(OTHER, MessageNew, BOTH), Err(Error::QueueFull));
        assert_eq!(plan.enqueue(INBOX, MessageExpunge, BOTH), Ok(Coalesced));
        let empty = Mailbox {
            messages: 0,
            unseen: 0,
            ..snapshot(INBOX, "Inbox")
        };
        assert_eq!(
            plan.drain(&[empty]).unwrap(),
            ["* STATUS \"Inbox\" (MESSAGES 0 UNSEEN 0 UIDNEXT 45)\r\n"]
        );
        assert_eq!(plan.enqueue(OTHER, MessageNew, BOTH), Ok(Queued));
    }

    #[test]
    fn latest_snapshots_in_first_event_order_escape_quoted_names() {
        let mut plan = Planner::new(11, Some(INBOX), Mode::Notify(EventMask::ALL), 2).unwrap();
        assert_eq!(plan.enqueue(OTHER, SubscriptionChange, BOTH), Ok(Queued));
        assert_eq!(plan.enqueue(INBOX, MessageNew, BOTH), Ok(Queued));
        assert_eq!(plan.enqueue(OTHER, MailboxName, BOTH), Ok(Coalesced));
        let inbox = Mailbox {
            messages: u32::MAX,
            ..snapshot(INBOX, "Inbox")
        };
        let other = snapshot(OTHER, "Team \"A\"\\收件箱");
        assert_eq!(
            plan.drain(&[inbox, other]).unwrap(),
            [
                "* STATUS \"Team \\\"A\\\"\\\\收件箱\" (MESSAGES 8 UNSEEN 2 UIDNEXT 45)\r\n",
                "* 4294967295 EXISTS\r\n",
            ]
        );
    }

    #[test]
    fn malformed_or_ambiguous_snapshots_cannot_emit_partial_lines() {
        let mut plan = Planner::new(11, Some(INBOX), Mode::Notify(EventMask::ALL), 2).unwrap();
        for &key in BOTH {
            assert_eq!(plan.enqueue(key, AnnotationChange, BOTH), Ok(Queued));
        }
        let inbox = snapshot(INBOX, "Inbox");
        let other = snapshot(OTHER, "Team");
        for name in [
            "",
            "a\r",
            "b\n",
            "x\r\n* BYE",
            "x\0",
            "\t",
            "\x7f",
            "\u{85}",
            &"a".repeat(4097),
        ] {
            assert_eq!(
                plan.drain(&[inbox, snapshot(OTHER, name)]),
                Err(Error::InvalidSnapshot)
            );
        }
        assert_eq!(
            plan.drain(&[inbox, other, other]),
            Err(Error::InvalidSnapshot)
        );
        let bad = Mailbox { unseen: 9, ..other };
        assert_eq!(plan.drain(&[inbox, bad]), Err(Error::InvalidSnapshot));
        assert_eq!(plan.drain(&[inbox, other]).unwrap().len(), 2);
    }
}
