//! In-memory channel history admission (#1184, H06 Stage A). Keep one gate
//! per authorized channel across batches and retries. The server supplies
//! origin and the live timestamp independently of the source payload.
#![forbid(unsafe_code)]

use jiff::Timestamp;
use std::collections::HashSet;

const MAX_SOURCE_ID_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    pub tenant_id: i64,
    pub channel_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Imported,
    Live,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    pub channel: Channel,
    pub source_message_id: &'a str,
    pub sequence: i64,
    pub sent_at: Timestamp,
    pub origin: Origin,
    pub body: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notification {
    Mention,
    Push,
    Email,
    Webhook,
    BadgeIncrement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportError {
    InvalidChannel,
    ScopeMismatch,
    InvalidSourceId,
    InvalidSequence,
    InvalidImportTimestamp,
    InvalidLiveTimestamp,
}

/// Only a newly admitted message can produce a notification plan.
#[derive(Debug, Eq, PartialEq)]
pub struct AdmittedMessage<'a>(Message<'a>);

impl<'a> AdmittedMessage<'a> {
    pub fn message(&self) -> &Message<'a> {
        &self.0
    }

    /// Apply before any dispatch or unread counter update. A live send
    /// retains only the effects already allowed by ordinary delivery policy.
    #[must_use = "dispatch only the returned notifications"]
    pub fn notifications<'n>(&self, requested: &'n [Notification]) -> &'n [Notification] {
        match self.0.origin {
            Origin::Imported => &[],
            Origin::Live => requested,
        }
    }
}

pub struct ChannelImportGate {
    channel: Channel,
    last_sequence: i64,
    // The immutable channel fixes the tenant and channel parts of the key.
    seen: HashSet<String>,
}

impl ChannelImportGate {
    /// Supply the authorized destination and its last sequence, zero if empty.
    pub fn new(channel: Channel, last_sequence: i64) -> Result<Self, ImportError> {
        if channel.tenant_id <= 0 || channel.channel_id <= 0 {
            return Err(ImportError::InvalidChannel);
        }
        if last_sequence < 0 {
            return Err(ImportError::InvalidSequence);
        }
        Ok(Self {
            channel,
            last_sequence,
            seen: HashSet::new(),
        })
    }

    /// Pass the server's original acceptance time for a live send, including
    /// on retry. Imports preserve timestamps up to and including acceptance.
    /// A valid duplicate returns None without consuming a sequence or dispatching.
    pub fn admit<'a>(
        &mut self,
        message: Message<'a>,
        accepted_at: Timestamp,
    ) -> Result<Option<AdmittedMessage<'a>>, ImportError> {
        if message.channel != self.channel {
            return Err(ImportError::ScopeMismatch);
        }
        let source_id = message.source_message_id;
        if source_id.is_empty()
            || source_id.len() > MAX_SOURCE_ID_BYTES
            || source_id.trim() != source_id
            || source_id.chars().any(char::is_control)
        {
            return Err(ImportError::InvalidSourceId);
        }
        if message.sequence <= 0 {
            return Err(ImportError::InvalidSequence);
        }
        if message.origin == Origin::Imported && message.sent_at > accepted_at {
            return Err(ImportError::InvalidImportTimestamp);
        }
        if message.origin == Origin::Live && message.sent_at != accepted_at {
            return Err(ImportError::InvalidLiveTimestamp);
        }
        if self.seen.contains(source_id) {
            return Ok(None);
        }
        if message.sequence <= self.last_sequence {
            return Err(ImportError::InvalidSequence);
        }
        self.seen.insert(source_id.to_owned());
        self.last_sequence = message.sequence;
        Ok(Some(AdmittedMessage(message)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: Channel = Channel {
        tenant_id: 7,
        channel_id: 11,
    };
    const NOW: Timestamp = Timestamp::constant(1_800_000_000, 0);
    const ALL: [Notification; 5] = [
        Notification::Mention,
        Notification::Push,
        Notification::Email,
        Notification::Webhook,
        Notification::BadgeIncrement,
    ];

    fn historical() -> Message<'static> {
        Message {
            channel: CHANNEL,
            source_message_id: "archive:42",
            sequence: 42,
            sent_at: Timestamp::constant(1_234_567_890, 123_456_789),
            origin: Origin::Imported,
            body: "@alex please review",
        }
    }

    #[test]
    fn import_preserves_history_and_suppresses_all_effects() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        let original = historical();
        let admitted = gate.admit(original, NOW)?.expect("new import");
        assert_eq!(admitted.message().sent_at, original.sent_at);
        assert_eq!(admitted.message().body, original.body);
        assert!(admitted.notifications(&ALL).is_empty());
        for effect in ALL {
            assert!(admitted.notifications(&[effect]).is_empty());
        }
        Ok(())
    }

    #[test]
    fn origin_keeps_even_a_current_import_silent() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        let message = Message {
            sent_at: NOW,
            ..historical()
        };
        let admitted = gate.admit(message, NOW)?.expect("new import");
        assert!(admitted.notifications(&ALL).is_empty());
        Ok(())
    }

    #[test]
    fn live_preserves_only_requested_notifications() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        let live = Message {
            origin: Origin::Live,
            sent_at: NOW,
            ..historical()
        };
        let admitted = gate.admit(live, NOW)?.expect("live send");
        assert_eq!(admitted.message(), &live);
        assert_eq!(admitted.notifications(&ALL), &ALL);
        let requested = [Notification::Mention, Notification::Push];
        assert_eq!(admitted.notifications(&requested), &requested);
        Ok(())
    }

    #[test]
    fn backdated_live_rejection_does_not_reserve_the_id_or_sequence() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        let backdated = Message {
            origin: Origin::Live,
            ..historical()
        };
        assert_eq!(
            gate.admit(backdated, NOW),
            Err(ImportError::InvalidLiveTimestamp)
        );
        assert!(gate.admit(historical(), NOW)?.is_some());
        Ok(())
    }

    #[test]
    fn future_import_does_not_reserve_the_id_or_sequence() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        assert_eq!(
            gate.admit(historical(), Timestamp::UNIX_EPOCH),
            Err(ImportError::InvalidImportTimestamp)
        );
        assert!(gate.admit(historical(), NOW)?.is_some());
        Ok(())
    }

    #[test]
    fn invalid_live_replay_ids_cannot_change_state_or_notify() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        assert!(gate.admit(historical(), NOW)?.is_some());
        let seen = gate.seen.clone();
        let overlong = "x".repeat(MAX_SOURCE_ID_BYTES + 1);
        for source_message_id in [
            "",
            " archive:42",
            "archive:42 ",
            "archive:42\r\n",
            "archive:42\0",
            "archive:\t42",
            &overlong,
        ] {
            let replay = Message {
                source_message_id,
                sequence: 43,
                sent_at: NOW,
                origin: Origin::Live,
                ..historical()
            };
            assert_eq!(gate.admit(replay, NOW), Err(ImportError::InvalidSourceId));
            assert_eq!(gate.seen, seen);
            assert_eq!(gate.last_sequence, 42);
        }
        Ok(())
    }

    #[test]
    fn replay_skips_before_ordering_and_cannot_be_reissued_live() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        assert!(gate.admit(historical(), NOW)?.is_some());
        for sequence in [-1, 0] {
            let retry = Message {
                sequence,
                ..historical()
            };
            assert_eq!(gate.admit(retry, NOW), Err(ImportError::InvalidSequence));
        }
        assert_eq!(gate.admit(historical(), NOW)?, None);
        let replay = Message {
            sequence: 99,
            sent_at: NOW,
            origin: Origin::Live,
            ..historical()
        };
        assert_eq!(gate.admit(replay, NOW)?, None);
        let next = Message {
            source_message_id: "archive:43",
            sequence: 43,
            sent_at: Timestamp::UNIX_EPOCH,
            ..historical()
        };
        assert!(gate.admit(next, NOW)?.is_some());
        Ok(())
    }

    #[test]
    fn new_ids_must_advance_the_channel_sequence() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 41)?;
        let stale = Message {
            sequence: 41,
            ..historical()
        };
        assert_eq!(gate.admit(stale, NOW), Err(ImportError::InvalidSequence));
        assert!(gate.admit(historical(), NOW)?.is_some());
        for sequence in [0, 41, 42] {
            let message = Message {
                source_message_id: "another",
                sequence,
                ..historical()
            };
            assert_eq!(gate.admit(message, NOW), Err(ImportError::InvalidSequence));
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_scope_cursor_and_empty_keys() -> Result<(), ImportError> {
        let invalid = Channel {
            tenant_id: 0,
            ..CHANNEL
        };
        assert!(matches!(
            ChannelImportGate::new(invalid, 0),
            Err(ImportError::InvalidChannel)
        ));
        assert!(matches!(
            ChannelImportGate::new(CHANNEL, -1),
            Err(ImportError::InvalidSequence)
        ));
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        let blank = Message {
            source_message_id: "  ",
            ..historical()
        };
        assert_eq!(gate.admit(blank, NOW), Err(ImportError::InvalidSourceId));
        Ok(())
    }

    #[test]
    fn check_scope_before_dedup_and_keep_keys_independent() -> Result<(), ImportError> {
        let mut gate = ChannelImportGate::new(CHANNEL, 0)?;
        assert!(gate.admit(historical(), NOW)?.is_some());
        for channel in [
            Channel {
                tenant_id: 8,
                ..CHANNEL
            },
            Channel {
                channel_id: 12,
                ..CHANNEL
            },
        ] {
            let other = Message {
                channel,
                ..historical()
            };
            assert_eq!(gate.admit(other, NOW), Err(ImportError::ScopeMismatch));
            let mut authorized = ChannelImportGate::new(channel, 0)?;
            assert!(authorized.admit(other, NOW)?.is_some());
        }
        Ok(())
    }
}
