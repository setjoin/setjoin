//! Dispatch decoded IMAP extensions against one authenticated user's snapshot.
//! The host supplies canonical mailbox names, current effective grants and
//! rows from that same snapshot. No grants or selection state are cached here.
#![forbid(unsafe_code)]

use crate::qresync_plan::{self, Checkpoint, Plan, SyncMode, UidModSeq};
use crate::quota_move::{self, Destination, MoveKind, MovePlan, SourceMessage};
use crate::shared_namespace::{self, Grant, Permission, ResponseError};
use crate::sort_thread::{self, Message, SortCriterion, ThreadNode};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug)]
pub struct Selection<'a> {
    pub mailbox: &'a str,
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum Session<'a> {
    Unauthenticated,
    Authenticated {
        selected: Option<Selection<'a>>,
        qresync_enabled: bool,
    },
}

/// The host supplies ACL entries, quota counters and message data. Only
/// decoded command arguments (such as the sequence set) come from the client.
#[derive(Clone, Copy, Debug)]
pub enum Command<'a> {
    Namespace,
    MyRights {
        mailbox: &'a str,
    },
    GetAcl {
        mailbox: &'a str,
        entries: &'a [(&'a str, Grant<'a>)],
    },
    /// The source is the complete selected mailbox in sequence order.
    Move {
        kind: MoveKind,
        set: &'a str,
        source: &'a [SourceMessage],
        destination: Destination<'a>,
    },
    /// SELECT/EXAMINE targets the requested mailbox, independent of any old
    /// selection. Supply None for missing or truncated expunge history.
    Qresync {
        mailbox: &'a str,
        cached: Checkpoint,
        current: Checkpoint,
        live: &'a [UidModSeq],
        expunged: Option<&'a [UidModSeq]>,
        known_uids: Option<&'a str>,
        sequence_match: Option<(&'a str, &'a str)>,
    },
    /// Matching messages in the selected mailbox, in any order.
    Sort {
        messages: &'a [Message<'a>],
        criteria: &'a [SortCriterion],
    },
    ThreadReferences {
        messages: &'a [Message<'a>],
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    /// Complete untagged NAMESPACE, MYRIGHTS or ACL line, including CRLF.
    Untagged(String),
    /// Recheck permissions and quota and commit atomically before replying.
    Move(MovePlan),
    Qresync(Plan),
    /// Membership UIDs, never sequence numbers.
    Sort(Vec<u32>),
    ThreadReferences(Vec<ThreadNode>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    AuthenticationRequired,
    SelectionRequired,
    ReadOnly,
    QresyncNotEnabled,
    Acl(ResponseError),
    Move(quota_move::Error),
    Qresync(qresync_plan::PlanError),
    EmptySortCriteria,
    InvalidSortUid,
    Thread(sort_thread::ThreadError),
}

/// Resolve grants for the session principal by exact mailbox name on every
/// dispatch. The resolver must return Grant::Revoked for an unknown mailbox
/// or unavailable grant. A plan never changes the selection or commits a MOVE.
pub fn dispatch<'a>(
    session: Session<'_>,
    command: Command<'_>,
    grant_for: impl Fn(&str) -> Grant<'a>,
) -> Result<Response, Error> {
    use Permission::{Expunge, Insert, Read, SetDeleted};

    let Session::Authenticated {
        selected,
        qresync_enabled,
    } = session
    else {
        return Err(Error::AuthenticationRequired);
    };
    // Match shared_namespace's exact-name rules before any ACL lookup.
    let resolve = |name: &str| {
        if name.is_empty() || name.contains(['*', '%']) || name.chars().any(char::is_control) {
            return Err(Error::Acl(ResponseError::InvalidMailbox));
        }
        Ok(grant_for(name))
    };
    // Administer and Lookup imply no access to message contents.
    let require = |name: &str, required: &[Permission]| match resolve(name)? {
        Grant::Active(rights) if required.iter().all(|p| rights.contains(p)) => Ok(()),
        _ => Err(Error::Acl(ResponseError::AccessDenied)),
    };
    let readable = || {
        let selection = selected.ok_or(Error::SelectionRequired)?;
        require(selection.mailbox, &[Read])
    };
    match command {
        Command::Namespace => Ok(Response::Untagged(
            shared_namespace::namespace_response().into(),
        )),
        Command::MyRights { mailbox } => {
            shared_namespace::myrights_response(mailbox, resolve(mailbox)?)
                .map(Response::Untagged)
                .map_err(Error::Acl)
        }
        Command::GetAcl { mailbox, entries } => {
            shared_namespace::getacl_response(mailbox, resolve(mailbox)?, entries)
                .map(Response::Untagged)
                .map_err(Error::Acl)
        }
        Command::Move {
            kind,
            set,
            source,
            destination,
        } => {
            let selection = selected.ok_or(Error::SelectionRequired)?;
            if selection.read_only {
                return Err(Error::ReadOnly);
            }
            require(selection.mailbox, &[Read, SetDeleted, Expunge])?;
            require(destination.mailbox, &[Insert])?;
            quota_move::plan_move(kind, set, source, destination)
                .map(Response::Move)
                .map_err(Error::Move)
        }
        Command::Qresync {
            mailbox,
            cached,
            current,
            live,
            expunged,
            known_uids,
            sequence_match,
        } => {
            if !qresync_enabled {
                return Err(Error::QresyncNotEnabled);
            }
            require(mailbox, &[Read])?;
            let Some(expunged) = expunged else {
                // Validate the hints against an empty snapshot at the cached
                // checkpoint. Comparing different checkpoints can skip parsing
                // on a UIDVALIDITY change or MODSEQ rollback. Discard the plan.
                qresync_plan::plan_delta(current, current, &[], SyncMode::Condstore)
                    .map_err(Error::Qresync)?;
                qresync_plan::plan_delta(
                    cached,
                    cached,
                    &[],
                    SyncMode::Qresync {
                        expunged: &[],
                        known_uids,
                        sequence_match,
                    },
                )
                .map_err(Error::Qresync)?;
                return Ok(Response::Qresync(Plan::FullResync));
            };
            let mode = SyncMode::Qresync {
                expunged,
                known_uids,
                sequence_match,
            };
            qresync_plan::plan_delta(cached, current, live, mode)
                .map(Response::Qresync)
                .map_err(Error::Qresync)
        }
        Command::Sort { messages, criteria } => {
            readable()?;
            if criteria.is_empty() {
                return Err(Error::EmptySortCriteria);
            }
            // sort_messages assumes unique UIDs. Enforce that precondition
            // without imposing a sequence order on the search result.
            let mut seen = HashSet::new();
            if messages.iter().any(|m| m.uid == 0 || !seen.insert(m.uid)) {
                return Err(Error::InvalidSortUid);
            }
            Ok(Response::Sort(sort_thread::sort_messages(
                messages, criteria,
            )))
        }
        Command::ThreadReferences { messages } => {
            readable()?;
            sort_thread::thread_references(messages)
                .map(Response::ThreadReferences)
                .map_err(Error::Thread)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qresync_plan::{Fetch, PlanError};
    use crate::quota_move::{DestinationUids, Quota, QuotaResource, QuotaRoot};
    use crate::shared_namespace::Permission::*;
    use crate::sort_thread::{SortKey, ThreadError};

    const TEAM: &str = "Shared/Team";
    const ARCHIVE: &str = "Shared/Archive";
    const READER: Grant<'_> = Grant::Active(&[Lookup, Read]);
    const MOVER: Grant<'_> = Grant::Active(&[Read, SetDeleted, Expunge]);
    const WRITER: Grant<'_> = Grant::Active(&[Insert]);
    const DENIED: Error = Error::Acl(ResponseError::AccessDenied);
    const AUTH: Session<'_> = Session::Authenticated {
        selected: None,
        qresync_enabled: false,
    };

    fn selected(read_only: bool) -> Session<'static> {
        Session::Authenticated {
            selected: Some(Selection {
                mailbox: TEAM,
                read_only,
            }),
            qresync_enabled: true,
        }
    }

    fn grants(mailbox: &str) -> Grant<'static> {
        match mailbox {
            TEAM => MOVER,
            ARCHIVE => WRITER,
            _ => Grant::Revoked,
        }
    }

    #[test]
    fn invalid_names_never_reach_the_grant_resolver() {
        for mailbox in ["", "Shared/*", "Shared/%", "Shared/Team\r\n"] {
            for command in [Command::MyRights { mailbox }, sync(mailbox, None)] {
                assert_eq!(
                    dispatch(selected(false), command, |_| panic!(
                        "unexpected ACL lookup"
                    )),
                    Err(Error::Acl(ResponseError::InvalidMailbox))
                );
            }
        }
    }

    #[test]
    fn namespace_and_acl_use_the_current_requester_not_listed_grants() {
        assert_eq!(
            dispatch(Session::Unauthenticated, Command::Namespace, grants),
            Err(Error::AuthenticationRequired)
        );
        assert_eq!(
            dispatch(AUTH, Command::Namespace, grants),
            Ok(Response::Untagged(
                "* NAMESPACE ((\"\" \"/\")) NIL ((\"Shared/\" \"/\"))\r\n".into()
            ))
        );
        let rights = Command::MyRights { mailbox: TEAM };
        assert_eq!(
            dispatch(AUTH, rights, grants),
            Ok(Response::Untagged(
                "* MYRIGHTS \"Shared/Team\" rte\r\n".into()
            ))
        );
        assert_eq!(dispatch(AUTH, rights, |_| Grant::Revoked), Err(DENIED));
        let admin = Grant::Active(&[Administer]);
        let entries = [
            ("owner", admin),
            ("reader", READER),
            ("former", Grant::Revoked),
        ];
        let acl = Command::GetAcl {
            mailbox: TEAM,
            entries: &entries,
        };
        assert_eq!(dispatch(AUTH, acl, grants), Err(DENIED));
        assert_eq!(
            dispatch(AUTH, acl, |_| admin),
            Ok(Response::Untagged(
                "* ACL \"Shared/Team\" \"owner\" a \"reader\" lr\r\n".into()
            ))
        );
        assert_eq!(
            dispatch(
                AUTH,
                Command::GetAcl {
                    mailbox: TEAM,
                    entries: &[("same", READER), ("same", Grant::Revoked)],
                },
                |_| admin
            ),
            Err(Error::Acl(ResponseError::DuplicateIdentifier))
        );
    }

    fn transfer<'a>(kind: MoveKind, set: &'a str, roots: &'a [QuotaRoot<'a>]) -> Command<'a> {
        Command::Move {
            kind,
            set,
            source: &[
                SourceMessage {
                    uid: 5,
                    deleted: false,
                    storage: 2,
                    annotation_storage: 0,
                },
                SourceMessage {
                    uid: 7,
                    deleted: true,
                    storage: 10,
                    annotation_storage: 0,
                },
                SourceMessage {
                    uid: 9,
                    deleted: false,
                    storage: 3,
                    annotation_storage: 0,
                },
            ],
            destination: Destination {
                mailbox: ARCHIVE,
                uid_validity: 42,
                uids: DestinationUids::Consecutive(30),
                quota_roots: roots,
            },
        }
    }

    #[test]
    fn move_checks_both_mailboxes_before_examining_the_set() {
        let cmd = transfer(MoveKind::Move, "0", &[]);
        assert_eq!(dispatch(AUTH, cmd, grants), Err(Error::SelectionRequired));
        assert_eq!(dispatch(selected(true), cmd, grants), Err(Error::ReadOnly));
        for (source, destination) in [
            (Grant::Revoked, WRITER),
            (Grant::Active(&[SetDeleted, Expunge]), WRITER),
            (Grant::Active(&[Read, Expunge]), WRITER),
            (Grant::Active(&[Read, SetDeleted, DeleteMailbox]), WRITER),
            (MOVER, READER),
            (MOVER, Grant::Revoked),
        ] {
            assert_eq!(
                dispatch(selected(false), cmd, |name| match name {
                    TEAM => source,
                    ARCHIVE => destination,
                    _ => Grant::Revoked,
                }),
                Err(DENIED)
            );
        }
        assert_eq!(
            dispatch(selected(false), cmd, grants),
            Err(Error::Move(quota_move::Error::InvalidSequenceSet))
        );
    }

    #[test]
    fn quota_gated_move_feeds_the_next_committed_qresync_snapshot() -> Result<(), Error> {
        let quota = Quota {
            resource: QuotaResource::Storage,
            usage: 6,
            limit: 10,
        };
        let limited = [QuotaRoot {
            name: "team",
            resources: &[quota],
        }];
        assert_eq!(
            dispatch(
                selected(false),
                transfer(MoveKind::Move, "1:*", &limited),
                grants
            ),
            Err(Error::Move(quota_move::Error::OverQuota(
                QuotaResource::Storage
            )))
        );

        let resources = [Quota { limit: 11, ..quota }];
        let roots = [QuotaRoot {
            name: "team",
            resources: &resources,
        }];
        let cmd = transfer(MoveKind::UidMove, "9:5,9", &roots);
        let Response::Move(plan) = dispatch(selected(false), cmd, grants)? else {
            panic!("missing MOVE plan");
        };
        assert_eq!(plan.mailbox(), ARCHIVE);
        assert_eq!(
            plan.encode_responses(),
            "* OK [COPYUID 42 5,9 30:31] MOVE completed\r\n* 1 EXPUNGE\r\n* 2 EXPUNGE\r\n"
        );
        // Simulate a commit at MODSEQ 11. The deleted row kept its membership.
        let journal: Vec<_> = plan
            .entries()
            .iter()
            .map(|entry| UidModSeq {
                uid: entry.source_uid,
                modseq: 11,
            })
            .collect();
        assert_eq!(
            dispatch(selected(false), sync(TEAM, Some(&journal)), grants),
            Ok(Response::Qresync(Plan::Delta {
                highest_modseq: 12,
                vanished_earlier: Some("* VANISHED (EARLIER) 5,9".into()),
                changed: vec![Fetch {
                    sequence: 1,
                    uid: 7,
                    modseq: 12
                }],
            }))
        );
        Ok(())
    }

    fn sync<'a>(mailbox: &'a str, expunged: Option<&'a [UidModSeq]>) -> Command<'a> {
        Command::Qresync {
            mailbox,
            cached: Checkpoint {
                uid_validity: 2,
                highest_modseq: 10,
            },
            current: Checkpoint {
                uid_validity: 2,
                highest_modseq: 12,
            },
            live: &[UidModSeq { uid: 7, modseq: 12 }],
            expunged,
            known_uids: Some("5:9"),
            sequence_match: None,
        }
    }

    #[test]
    fn qresync_checks_negotiation_target_and_history_before_releasing_a_delta() {
        assert_eq!(
            dispatch(AUTH, sync(TEAM, None), grants),
            Err(Error::QresyncNotEnabled)
        );
        let session = selected(true);
        assert_eq!(dispatch(session, sync(ARCHIVE, None), grants), Err(DENIED));
        assert_eq!(
            dispatch(session, sync(TEAM, None), grants),
            Ok(Response::Qresync(Plan::FullResync))
        );
        let enabled = Session::Authenticated {
            selected: None,
            qresync_enabled: true,
        };
        assert!(matches!(
            dispatch(enabled, sync(TEAM, Some(&[])), grants),
            Ok(Response::Qresync(Plan::Delta {
                vanished_earlier: None,
                ..
            }))
        ));
        let conflict = [UidModSeq { uid: 7, modseq: 11 }];
        assert_eq!(
            dispatch(session, sync(TEAM, Some(&conflict)), grants),
            Err(Error::Qresync(PlanError::InconsistentSnapshot))
        );
    }

    #[test]
    fn missing_history_still_requires_valid_checkpoints_and_hints() {
        let valid = Checkpoint {
            uid_validity: 2,
            highest_modseq: 10,
        };
        let check = |cached, current, known_uids, sequence_match| {
            dispatch(
                selected(true),
                Command::Qresync {
                    mailbox: TEAM,
                    cached,
                    current,
                    live: &[],
                    expunged: None,
                    known_uids,
                    sequence_match,
                },
                grants,
            )
        };
        for (bad, error) in [
            (
                Checkpoint {
                    uid_validity: 0,
                    ..valid
                },
                PlanError::InvalidUidValidity,
            ),
            (
                Checkpoint {
                    highest_modseq: 0,
                    ..valid
                },
                PlanError::InvalidModSeq,
            ),
        ] {
            assert_eq!(check(bad, valid, None, None), Err(Error::Qresync(error)));
            assert_eq!(check(valid, bad, None, None), Err(Error::Qresync(error)));
        }
        let reset = Checkpoint {
            uid_validity: 3,
            ..valid
        };
        assert_eq!(
            check(valid, reset, Some("5:*"), None),
            Err(Error::Qresync(PlanError::InvalidSet))
        );
        assert_eq!(
            check(valid, reset, Some("5:9"), Some(("1:2", "5"))),
            Err(Error::Qresync(PlanError::InvalidSequenceMatch))
        );
    }

    const BY_SIZE: &[SortCriterion] = &[SortCriterion {
        key: SortKey::Size,
        reverse: true,
    }];

    #[test]
    fn read_only_selection_allows_sort_and_references_until_revocation() {
        let messages = [
            Message {
                uid: 5,
                size: 1,
                message_id: "<first@example.org>",
                ..Message::default()
            },
            Message {
                uid: 9,
                size: 8,
                references: "<first@example.org>",
                ..Message::default()
            },
        ];
        let sort = Command::Sort {
            messages: &messages,
            criteria: BY_SIZE,
        };
        let thread = Command::ThreadReferences {
            messages: &messages,
        };
        let session = selected(true);
        assert_eq!(
            dispatch(session, sort, grants),
            Ok(Response::Sort(vec![9, 5]))
        );
        assert_eq!(
            dispatch(session, thread, grants),
            Ok(Response::ThreadReferences(vec![
                ThreadNode {
                    uid: Some(5),
                    depth: 0
                },
                ThreadNode {
                    uid: Some(9),
                    depth: 1
                },
            ]))
        );
        for command in [sort, thread] {
            assert_eq!(
                dispatch(AUTH, command, grants),
                Err(Error::SelectionRequired)
            );
            for grant in [Grant::Revoked, Grant::Active(&[Lookup, Administer])] {
                assert_eq!(dispatch(session, command, |_| grant), Err(DENIED));
            }
        }
    }

    #[test]
    fn invalid_search_inputs_never_yield_partial_results() {
        let session = selected(false);
        assert_eq!(
            dispatch(
                session,
                Command::Sort {
                    messages: &[],
                    criteria: &[]
                },
                grants
            ),
            Err(Error::EmptySortCriteria)
        );
        for uid in [0, 5] {
            let first = Message {
                uid: 5,
                ..Message::default()
            };
            let messages = &[first, Message { uid, ..first }];
            assert_eq!(
                dispatch(
                    session,
                    Command::Sort {
                        messages,
                        criteria: BY_SIZE
                    },
                    grants
                ),
                Err(Error::InvalidSortUid)
            );
            assert_eq!(
                dispatch(session, Command::ThreadReferences { messages }, grants),
                Err(Error::Thread(ThreadError::InvalidUid))
            );
        }
    }
}
