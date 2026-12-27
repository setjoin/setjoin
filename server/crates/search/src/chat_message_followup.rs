#![forbid(unsafe_code)]
//! G12 Stage A. Validate chat queries and flag changes without I/O.
//! Supply the authenticated viewer and fresh access facts at result or reminder
//! delivery time. Callers still enforce message deletion and history floors
//! through the existing scoped re-authorization path.

use crate::model::{NormalizedQuery, QueryValidationError};
use jiff::Timestamp;
use std::collections::HashMap;

/// The chat_search page cap, independent of the search engine's overfetch cap.
pub const MAX_RESULTS: usize = 200;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Viewer {
    pub tenant_id: i64,
    pub user_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageKey {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub message_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelAccess {
    ReadableMember,
    Left,
    Denied,
}

/// One current decision per authenticated viewer and channel ID. Missing
/// decisions deny access. Never populate this from indexed hits or flags.
pub type CurrentAccess = HashMap<(Viewer, i64), ChannelAccess>;

impl Viewer {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.user_id > 0
    }

    fn can_read(self, message: MessageKey, access: &CurrentAccess) -> bool {
        self.valid()
            && message.tenant_id == self.tenant_id
            && message.channel_id > 0
            && message.message_id > 0
            && access.get(&(self, message.channel_id)) == Some(&ChannelAccess::ReadableMember)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SearchError {
    InvalidScope,
    InvalidLimit,
    InvalidQuery(QueryValidationError),
}

#[derive(Debug)]
pub struct MessageSearch {
    viewer: Viewer,
    channel_id: Option<i64>,
    query: NormalizedQuery,
    limit: usize,
}

impl MessageSearch {
    /// An omitted channel searches across the viewer's readable channels.
    pub fn new(
        viewer: Viewer,
        channel_id: Option<i64>,
        raw: &str,
        limit: usize,
    ) -> Result<Self, SearchError> {
        if !viewer.valid() || channel_id.is_some_and(|id| id <= 0) {
            return Err(SearchError::InvalidScope);
        }
        if !(1..=MAX_RESULTS).contains(&limit) {
            return Err(SearchError::InvalidLimit);
        }
        let query = NormalizedQuery::parse(raw).map_err(SearchError::InvalidQuery)?;
        Ok(Self {
            viewer,
            channel_id,
            query,
            limit,
        })
    }

    pub fn query(&self) -> &NormalizedQuery {
        &self.query
    }

    /// Preserve the engine's match order and count only visible hits toward the limit.
    pub fn filter_results(
        &self,
        matches: impl IntoIterator<Item = MessageKey>,
        access: &CurrentAccess,
    ) -> Vec<MessageKey> {
        matches
            .into_iter()
            .filter(|message| {
                self.channel_id.is_none_or(|id| id == message.channel_id)
                    && self.viewer.can_read(*message, access)
            })
            .take(self.limit)
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageFlag {
    Pinned,
    SavedForLater,
    FollowUpDue { due_unix: i64 },
    Completed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionError {
    IllegalTransition,
    InvalidDueTime,
}

fn valid_due_time(due_unix: i64) -> bool {
    due_unix > 0 && Timestamp::from_second(due_unix).is_ok()
}

/// Validate one flag at a time. A pin is independent of a personal follow-up.
/// Clear either with `None`. Schedule directly or from a saved message, and
/// reschedule to a different future second. Only a scheduled follow-up can be
/// completed. Clear a completed entry before starting a new follow-up.
pub fn validate_transition(
    current: Option<MessageFlag>,
    next: Option<MessageFlag>,
    now_unix: i64,
) -> Result<(), TransitionError> {
    use MessageFlag::*;
    match (current, next) {
        (Some(_), None) => Ok(()),
        (Some(FollowUpDue { due_unix }), _) if !valid_due_time(due_unix) => {
            Err(TransitionError::InvalidDueTime)
        }
        (_, Some(FollowUpDue { due_unix }))
            if due_unix <= now_unix || !valid_due_time(due_unix) =>
        {
            Err(TransitionError::InvalidDueTime)
        }
        (None, Some(Pinned | SavedForLater | FollowUpDue { .. }))
        | (Some(SavedForLater), Some(FollowUpDue { .. }))
        | (Some(FollowUpDue { .. }), Some(Completed)) => Ok(()),
        (Some(FollowUpDue { .. }), Some(FollowUpDue { .. })) if current != next => Ok(()),
        _ => Err(TransitionError::IllegalTransition),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlaggedMessage {
    pub message: MessageKey,
    pub user_id: i64,
    pub flag: MessageFlag,
}

/// Select the viewer's due and overdue reminders from current flag state.
pub fn due_reminders<'a>(
    viewer: Viewer,
    flags: &'a [FlaggedMessage],
    access: &'a CurrentAccess,
    now_unix: i64,
) -> impl Iterator<Item = MessageKey> + 'a {
    flags.iter().filter_map(move |entry| {
        let MessageFlag::FollowUpDue { due_unix } = entry.flag else {
            return None;
        };
        (entry.user_id == viewer.user_id
            && valid_due_time(due_unix)
            && due_unix <= now_unix
            && viewer.can_read(entry.message, access))
        .then_some(entry.message)
    })
}

#[cfg(test)]
mod tests {
    use super::ChannelAccess::*;
    use super::MessageFlag::*;
    use super::*;
    use crate::model::{MAX_QUERY_BYTES, MAX_QUERY_TERMS};

    const VIEWER: Viewer = Viewer {
        tenant_id: 1,
        user_id: 2,
    };
    const MESSAGE: MessageKey = MessageKey {
        tenant_id: 1,
        channel_id: 3,
        message_id: 4,
    };
    const DUE: MessageFlag = FollowUpDue { due_unix: 101 };

    fn flagged(message: MessageKey) -> FlaggedMessage {
        FlaggedMessage {
            message,
            user_id: VIEWER.user_id,
            flag: DUE,
        }
    }

    #[test]
    fn bounds_raw_utf8_bytes_terms_and_page_size() -> Result<(), SearchError> {
        let parse = |raw: &str| MessageSearch::new(VIEWER, Some(3), raw, MAX_RESULTS);
        let exact = "é".repeat(MAX_QUERY_BYTES / 2);
        parse(&exact)?;
        assert!(matches!(
            parse(&format!(" {exact}")),
            Err(SearchError::InvalidQuery(
                QueryValidationError::TooLong { .. }
            ))
        ));

        let terms = "x ".repeat(MAX_QUERY_TERMS);
        assert_eq!(parse(&terms)?.query().terms().len(), MAX_QUERY_TERMS);
        assert!(matches!(
            parse(&format!("{terms}x")),
            Err(SearchError::InvalidQuery(
                QueryValidationError::TooManyTerms { .. }
            ))
        ));
        for raw in ["", " \t ", "abc\0def", "*foo", "/pattern/"] {
            assert!(matches!(parse(raw), Err(SearchError::InvalidQuery(_))));
        }
        for limit in [0, MAX_RESULTS + 1, usize::MAX] {
            assert!(matches!(
                MessageSearch::new(VIEWER, None, "x", limit),
                Err(SearchError::InvalidLimit)
            ));
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_scope_instead_of_broadening_it() {
        for (viewer, channel) in [
            (
                Viewer {
                    tenant_id: 0,
                    ..VIEWER
                },
                None,
            ),
            (
                Viewer {
                    user_id: -1,
                    ..VIEWER
                },
                None,
            ),
            (VIEWER, Some(0)),
            (VIEWER, Some(-1)),
        ] {
            assert!(matches!(
                MessageSearch::new(viewer, channel, "x", 1),
                Err(SearchError::InvalidScope)
            ));
        }
    }

    #[test]
    fn applies_channel_and_visibility_before_limiting_ranked_hits() -> Result<(), SearchError> {
        let access =
            CurrentAccess::from([((VIEWER, 3), ReadableMember), ((VIEWER, 5), ReadableMember)]);
        let other = MessageKey {
            channel_id: 5,
            ..MESSAGE
        };
        let later = MessageKey {
            message_id: 9,
            ..MESSAGE
        };
        let hits = [
            MessageKey {
                message_id: -1,
                ..MESSAGE
            },
            MessageKey {
                channel_id: 7,
                ..MESSAGE
            },
            other,
            MESSAGE,
            later,
        ];
        let scoped = MessageSearch::new(VIEWER, Some(3), "x", 1)?;
        assert_eq!(scoped.filter_results(hits, &access), [MESSAGE]);
        let all = MessageSearch::new(VIEWER, None, "x", 2)?;
        assert_eq!(all.filter_results(hits, &access), [other, MESSAGE]);
        Ok(())
    }

    #[test]
    fn existing_hits_and_due_flags_lose_access_on_revocation() -> Result<(), SearchError> {
        let search = MessageSearch::new(VIEWER, Some(3), "x", 1)?;
        let flags = [flagged(MESSAGE)];
        let mut access = CurrentAccess::from([((VIEWER, 3), ReadableMember)]);
        assert_eq!(search.filter_results([MESSAGE], &access), [MESSAGE]);
        assert!(due_reminders(VIEWER, &flags, &access, 101).eq([MESSAGE]));

        for decision in [Left, Denied] {
            access.insert((VIEWER, 3), decision);
            assert!(search.filter_results([MESSAGE], &access).is_empty());
            assert!(due_reminders(VIEWER, &flags, &access, 102).next().is_none());
        }
        Ok(())
    }

    #[test]
    fn tenant_user_and_channel_must_all_match() -> Result<(), SearchError> {
        let other_tenant = Viewer {
            tenant_id: 8,
            ..VIEWER
        };
        let other_user = Viewer {
            user_id: 9,
            ..VIEWER
        };
        let foreign = MessageKey {
            tenant_id: 8,
            ..MESSAGE
        };
        let mut access = CurrentAccess::from([
            ((other_tenant, 3), ReadableMember),
            ((other_user, 3), ReadableMember),
            ((VIEWER, 6), ReadableMember),
        ]);
        let search = MessageSearch::new(VIEWER, None, "x", 10)?;
        let hits = [foreign, MESSAGE];
        let flags = [
            flagged(foreign),
            FlaggedMessage {
                user_id: other_user.user_id,
                ..flagged(MESSAGE)
            },
            flagged(MESSAGE),
        ];
        assert!(search.filter_results(hits, &access).is_empty());
        assert!(due_reminders(VIEWER, &flags, &access, 101).next().is_none());
        access.insert((VIEWER, 3), ReadableMember);
        assert_eq!(search.filter_results(hits, &access), [MESSAGE]);
        assert!(due_reminders(VIEWER, &flags, &access, 101).eq([MESSAGE]));
        Ok(())
    }

    #[test]
    fn pin_and_follow_up_transitions() {
        let rescheduled = FollowUpDue { due_unix: 102 };
        for (current, next) in [
            (None, Some(Pinned)),
            (None, Some(SavedForLater)),
            (None, Some(DUE)),
            (Some(SavedForLater), Some(DUE)),
            (Some(DUE), Some(rescheduled)),
            (Some(DUE), Some(Completed)),
        ] {
            assert_eq!(validate_transition(current, next, 100), Ok(()));
        }
        for flag in [Pinned, SavedForLater, DUE, Completed] {
            assert_eq!(validate_transition(Some(flag), None, 100), Ok(()));
        }
        for (current, next) in [
            (None, None),
            (None, Some(Completed)),
            (Some(Pinned), Some(DUE)),
            (Some(SavedForLater), Some(Completed)),
            (Some(DUE), Some(Pinned)),
            (Some(DUE), Some(DUE)),
            (Some(Completed), Some(DUE)),
            (Some(Completed), Some(Completed)),
        ] {
            assert_eq!(
                validate_transition(current, next, 100),
                Err(TransitionError::IllegalTransition)
            );
        }
    }

    #[test]
    fn scheduling_requires_a_representable_future_second() {
        for due_unix in [i64::MIN, -1, 0, 99, 100, i64::MAX] {
            for current in [None, Some(SavedForLater), Some(DUE)] {
                assert_eq!(
                    validate_transition(current, Some(FollowUpDue { due_unix }), 100),
                    Err(TransitionError::InvalidDueTime)
                );
            }
        }
        let invalid = Some(FollowUpDue { due_unix: 0 });
        assert_eq!(
            validate_transition(invalid, Some(Completed), 100),
            Err(TransitionError::InvalidDueTime)
        );
        assert_eq!(validate_transition(invalid, None, 100), Ok(()));
        // An overdue reminder can still be completed or rescheduled.
        assert_eq!(validate_transition(Some(DUE), Some(Completed), 102), Ok(()));
        assert_eq!(
            validate_transition(Some(DUE), Some(FollowUpDue { due_unix: 103 }), 102),
            Ok(())
        );
    }

    #[test]
    fn reminders_start_at_due_time_and_exclude_inactive_or_invalid_flags() {
        let access = CurrentAccess::from([((VIEWER, 3), ReadableMember)]);
        let flags = [
            Pinned,
            SavedForLater,
            Completed,
            FollowUpDue { due_unix: -1 },
            FollowUpDue { due_unix: 0 },
            DUE,
        ]
        .map(|flag| FlaggedMessage {
            flag,
            ..flagged(MESSAGE)
        });
        assert!(due_reminders(VIEWER, &flags, &access, 100).next().is_none());
        for now in [101, 102] {
            assert!(due_reminders(VIEWER, &flags, &access, now).eq([MESSAGE]));
        }
    }
}
