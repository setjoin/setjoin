use super::*;
use Disposition::{Inventoried, RetainAtSource};
use HistoryEvidence::SourceCount;

const fn id(value: &str) -> Id<'_> {
    Id {
        tenant_id: 7,
        value,
    }
}

const ALICE: Id<'static> = id("alice");
const BOB: Id<'static> = id("bob");
const CAROL: Id<'static> = id("carol");
const FOREIGN: Id<'static> = Id {
    tenant_id: 8,
    ..ALICE
};
const JOIN: Period<'static> = Period {
    member: ALICE,
    joined_at: 10,
    left_at: None,
};
const FILE: SourceFile<'static> = SourceFile {
    id: id("file"),
    readers: Some(&[ALICE, BOB]),
    complete: true,
};
const MESSAGE: Message<'static> = Message {
    id: id("message"),
    original_author: Some(ALICE),
    sent_at: 10,
    files: &[FILE.id],
    complete: true,
};
const STANDARD: Channel<'static> = Channel {
    id: id("general"),
    kind: ChannelKind::Standard,
    complete: true,
    history: SourceCount(1),
    messages: &[MESSAGE],
};
const PRIVATE: Channel<'static> = Channel {
    id: id("restricted"),
    kind: ChannelKind::Private(&[
        JOIN,
        Period {
            member: CAROL,
            ..JOIN
        },
    ]),
    messages: &[Message {
        id: id("second"),
        ..MESSAGE
    }],
    ..STANDARD
};
const TEAM: Team<'static> = Team {
    id: id("team"),
    members: &[
        JOIN,
        Period {
            member: BOB,
            ..JOIN
        },
        Period {
            member: CAROL,
            ..JOIN
        },
    ],
    channels: &[STANDARD],
    complete: true,
};

fn only<T>(rows: &[T]) -> &T {
    assert_eq!(rows.len(), 1);
    &rows[0]
}

fn standard_message<'r, 'a>(reports: &'r [TeamReport<'a>]) -> &'r MessageReport<'a> {
    only(&only(&only(reports).standard).messages)
}

#[test]
fn separates_channels_and_intersects_each_reference_with_its_own_roster() -> Result<(), Error> {
    let team = Team {
        channels: &[PRIVATE, STANDARD],
        ..TEAM
    };
    let other = Team {
        id: id("other"),
        channels: &[],
        ..TEAM
    };
    let reports = verify(7, &[team, other], &[FILE])?;
    assert_eq!(reports.len(), 2);
    let first = &reports[0];
    assert_eq!(first.id, team.id);
    assert_eq!(first.disposition, Inventoried);
    assert_eq!(first.members, TEAM.members);
    assert_eq!(reports[1].id, other.id);
    assert!(reports[1].standard.is_empty() && reports[1].private.is_empty());
    let standard = only(&first.standard);
    let private = only(&first.private);
    assert_eq!(standard.id, STANDARD.id);
    assert_eq!(standard.members, team.members);
    assert_eq!(private.id, PRIVATE.id);
    assert_eq!(private.members.len(), 2);
    for (channel, expected) in [(standard, &[ALICE, BOB][..]), (private, &[ALICE][..])] {
        assert_eq!(channel.state, MessageState::Collected);
        assert_eq!(channel.verified_message_count(), Some(1));
        let file = only(&only(&channel.messages).files);
        assert_eq!(file.id, FILE.id);
        assert_eq!(file.original_readers, FILE.readers);
        assert_eq!(file.eligible_readers, expected);
        assert_eq!(file.disposition, Inventoried);
    }
    Ok(())
}

#[test]
fn message_records_only_historical_attribution_even_for_an_active_author() -> Result<(), Error> {
    let reports = verify(7, &[TEAM], &[FILE])?;
    let message = standard_message(&reports);
    assert_eq!(message.id, MESSAGE.id);
    assert_eq!(message.sent_at, MESSAGE.sent_at);
    // Exhaustive so adding an authority-bearing variant requires revisiting this test.
    let provenance = match message.author {
        Attribution::Historical(id) => Some(id),
        Attribution::Unknown => None,
    };
    assert_eq!(provenance, Some(ALICE));
    assert_eq!(message.disposition, Inventoried);
    Ok(())
}

#[test]
fn only_authoritative_zero_proves_empty_history() -> Result<(), Error> {
    for (history, state, disposition) in [
        (
            HistoryEvidence::Unreadable,
            MessageState::Unreadable,
            RetainAtSource,
        ),
        (
            HistoryEvidence::NotCollected,
            MessageState::NotCollected,
            RetainAtSource,
        ),
        (
            HistoryEvidence::Partial,
            MessageState::Partial,
            RetainAtSource,
        ),
        (
            SourceCount(usize::MAX),
            MessageState::Partial,
            RetainAtSource,
        ),
        (SourceCount(0), MessageState::VerifiedEmpty, Inventoried),
    ] {
        let channels = [Channel {
            history,
            messages: &[],
            ..PRIVATE
        }];
        let reports = verify(
            7,
            &[Team {
                channels: &channels,
                ..TEAM
            }],
            &[],
        )?;
        let team = only(&reports);
        let channel = only(&team.private);
        assert_eq!(channel.state, state);
        assert_eq!(
            channel.verified_message_count(),
            (state == MessageState::VerifiedEmpty).then_some(0)
        );
        assert_eq!(channel.disposition, disposition);
        assert_eq!(team.disposition, disposition);
    }
    Ok(())
}

#[test]
fn truncated_history_preserves_known_references_and_retains_the_channel() -> Result<(), Error> {
    let channels = [
        Channel {
            history: SourceCount(2),
            ..STANDARD
        },
        PRIVATE,
    ];
    let reports = verify(
        7,
        &[Team {
            channels: &channels,
            ..TEAM
        }],
        &[FILE],
    )?;
    let team = only(&reports);
    let channel = only(&team.standard);
    assert_eq!(channel.state, MessageState::Partial);
    assert_eq!(channel.verified_message_count(), None);
    assert_eq!(only(&channel.messages).id, MESSAGE.id);
    assert_eq!(channel.disposition, RetainAtSource);
    assert_eq!(team.disposition, RetainAtSource);
    assert_eq!(only(&team.private).disposition, Inventoried);
    Ok(())
}

#[test]
fn contradictory_history_is_invalid() {
    for history in [
        SourceCount(0),
        HistoryEvidence::Unreadable,
        HistoryEvidence::NotCollected,
    ] {
        let team = Team {
            channels: &[Channel {
                history,
                ..STANDARD
            }],
            ..TEAM
        };
        assert_eq!(verify(7, &[team], &[]), Err(Error::InconsistentHistory));
    }
}

#[test]
fn unsorted_periods_keep_gaps_and_exclude_leavers_at_the_exact_boundary() -> Result<(), Error> {
    let members = [
        Period {
            member: BOB,
            joined_at: 30,
            ..JOIN
        },
        JOIN,
        Period {
            member: BOB,
            left_at: Some(20),
            ..JOIN
        },
    ];
    for (sent_at, present) in [
        (10, true),
        (19, true),
        (20, false),
        (29, false),
        (30, true),
        (u64::MAX, true),
    ] {
        let messages = [Message { sent_at, ..MESSAGE }];
        let channels = [Channel {
            messages: &messages,
            ..STANDARD
        }];
        let team = Team {
            members: &members,
            channels: &channels,
            ..TEAM
        };
        let reports = verify(7, &[team], &[FILE])?;
        assert_eq!(only(&reports).members, members);
        let file = only(&standard_message(&reports).files);
        assert_eq!(file.eligible_readers.contains(&BOB), present);
    }
    Ok(())
}

#[test]
fn invalid_overlapping_and_duplicate_periods_fail() {
    for end in [9, 10] {
        let team = Team {
            members: &[Period {
                left_at: Some(end),
                ..JOIN
            }],
            ..TEAM
        };
        assert_eq!(verify(7, &[team], &[]), Err(Error::InvalidPeriod));
    }
    for later in [10, 15, 20] {
        let members = [
            JOIN,
            Period {
                joined_at: later,
                ..JOIN
            },
        ];
        assert_eq!(
            verify(
                7,
                &[Team {
                    members: &members,
                    ..TEAM
                }],
                &[]
            ),
            Err(Error::InvalidPeriod)
        );
    }
    let members = [
        Period {
            left_at: Some(20),
            ..JOIN
        },
        Period {
            joined_at: 19,
            ..JOIN
        },
    ];
    let channels = [Channel {
        kind: ChannelKind::Private(&members),
        ..STANDARD
    }];
    assert_eq!(
        verify(
            7,
            &[Team {
                channels: &channels,
                ..TEAM
            }],
            &[]
        ),
        Err(Error::InvalidPeriod)
    );
}

#[test]
fn private_period_can_span_adjacent_team_periods_but_never_a_gap() -> Result<(), Error> {
    let channels = [Channel {
        kind: ChannelKind::Private(&[JOIN]),
        ..STANDARD
    }];
    for rejoin in [20, 21] {
        let members = [
            Period {
                joined_at: rejoin,
                ..JOIN
            },
            Period {
                left_at: Some(20),
                ..JOIN
            },
        ];
        let team = Team {
            members: &members,
            channels: &channels,
            ..TEAM
        };
        let result = verify(7, &[team], &[FILE]);
        if rejoin == 20 {
            assert_eq!(only(&result?).disposition, Inventoried);
        } else {
            assert_eq!(result, Err(Error::OutsideMembership));
        }
    }
    Ok(())
}

#[test]
fn rejects_authors_before_join_at_leave_or_only_in_the_parent_team() {
    let kind = ChannelKind::Private(&[Period {
        left_at: Some(20),
        ..JOIN
    }]);
    for (sent_at, author) in [(9, ALICE), (20, ALICE), (10, BOB)] {
        let messages = [Message {
            sent_at,
            original_author: Some(author),
            ..MESSAGE
        }];
        let channels = [Channel {
            kind,
            messages: &messages,
            ..STANDARD
        }];
        let team = Team {
            channels: &channels,
            ..TEAM
        };
        assert_eq!(verify(7, &[team], &[FILE]), Err(Error::OutsideMembership));
    }
}

#[test]
fn partial_coverage_still_rejects_authors_excluded_by_a_complete_roster() {
    for (channel, team_complete, sent_at, author) in [
        (STANDARD, true, 9, ALICE),
        (PRIVATE, true, 9, ALICE),
        (PRIVATE, false, 10, BOB),
    ] {
        let messages = [Message {
            sent_at,
            original_author: Some(author),
            ..MESSAGE
        }];
        let team = Team {
            complete: team_complete,
            channels: &[Channel {
                complete: !team_complete,
                messages: &messages,
                ..channel
            }],
            ..TEAM
        };
        assert_eq!(verify(7, &[team], &[FILE]), Err(Error::OutsideMembership));
    }
}

#[test]
fn incomplete_private_roster_cannot_exclude_a_team_member_or_project_readers() -> Result<(), Error>
{
    let team = Team {
        channels: &[Channel {
            complete: false,
            messages: &[Message {
                original_author: Some(BOB),
                ..MESSAGE
            }],
            ..PRIVATE
        }],
        ..TEAM
    };
    let reports = verify(7, &[team], &[FILE])?;
    let message = only(&only(&only(&reports).private).messages);
    assert_eq!(message.disposition, RetainAtSource);
    assert!(only(&message.files).eligible_readers.is_empty());
    Ok(())
}

#[test]
fn private_period_must_end_no_later_than_team_membership() -> Result<(), Error> {
    let members = [Period {
        left_at: Some(20),
        ..JOIN
    }];
    for left_at in [Some(20), Some(21), None] {
        let private = [Period { left_at, ..JOIN }];
        let channels = [Channel {
            kind: ChannelKind::Private(&private),
            ..STANDARD
        }];
        let team = Team {
            members: &members,
            channels: &channels,
            ..TEAM
        };
        let result = verify(7, &[team], &[FILE]);
        if left_at == Some(20) {
            assert_eq!(only(&result?).disposition, Inventoried);
        } else {
            assert_eq!(result, Err(Error::OutsideMembership));
        }
    }
    Ok(())
}

#[test]
fn missing_unknown_and_incomplete_files_retain_the_entire_path() -> Result<(), Error> {
    for catalog in [
        &[][..],
        &[SourceFile {
            readers: None,
            ..FILE
        }],
        &[SourceFile {
            complete: false,
            ..FILE
        }],
    ] {
        let reports = verify(7, &[TEAM], catalog)?;
        let message = standard_message(&reports);
        let file = only(&message.files);
        assert_eq!(file.id, FILE.id);
        assert!(file.eligible_readers.is_empty());
        assert_eq!(file.disposition, RetainAtSource);
        assert_eq!(message.disposition, RetainAtSource);
        assert_eq!(only(&only(&reports).standard).disposition, RetainAtSource);
        assert_eq!(only(&reports).disposition, RetainAtSource);
    }
    Ok(())
}

#[test]
fn explicitly_empty_acl_has_no_readers_and_does_not_inherit_the_team() -> Result<(), Error> {
    let file = SourceFile {
        readers: Some(&[]),
        ..FILE
    };
    let reports = verify(7, &[TEAM], &[file])?;
    let reference = only(&standard_message(&reports).files);
    assert_eq!(reference.original_readers, Some(&[][..]));
    assert!(reference.eligible_readers.is_empty());
    assert_eq!(reference.disposition, Inventoried);
    Ok(())
}

#[test]
fn incomplete_rosters_messages_and_missing_authors_cannot_project_readers() -> Result<(), Error> {
    let incomplete = [Message {
        complete: false,
        ..MESSAGE
    }];
    let unknown = [Message {
        original_author: None,
        ..MESSAGE
    }];
    let teams = [
        Team {
            complete: false,
            members: &[],
            ..TEAM
        },
        Team {
            channels: &[Channel {
                complete: false,
                ..STANDARD
            }],
            ..TEAM
        },
        Team {
            channels: &[Channel {
                messages: &incomplete,
                ..STANDARD
            }],
            ..TEAM
        },
        Team {
            channels: &[Channel {
                messages: &unknown,
                ..STANDARD
            }],
            ..TEAM
        },
    ];
    for team in teams {
        let reports = verify(7, &[team], &[FILE])?;
        assert_eq!(only(&reports).disposition, RetainAtSource);
        if team.complete && only(team.channels).complete {
            let channel = only(&only(&reports).standard);
            assert_eq!(channel.state, MessageState::Partial);
            assert_eq!(channel.verified_message_count(), None);
        }
        let message = standard_message(&reports);
        assert_eq!(message.disposition, RetainAtSource);
        let file = only(&message.files);
        assert_eq!(file.disposition, RetainAtSource);
        assert!(file.eligible_readers.is_empty());
    }
    Ok(())
}

#[test]
fn every_identity_is_bound_to_the_independent_tenant_even_on_incomplete_rows() {
    for tenant in [-1, 0, 8] {
        assert_eq!(verify(tenant, &[TEAM], &[]), Err(Error::InvalidTenant));
    }
    let foreign_members = [Period {
        member: FOREIGN,
        ..JOIN
    }];
    let messages = [
        Message {
            id: FOREIGN,
            ..MESSAGE
        },
        Message {
            original_author: Some(FOREIGN),
            ..MESSAGE
        },
        Message {
            files: &[FOREIGN],
            complete: false,
            ..MESSAGE
        },
    ];
    for message in messages {
        let channels = [Channel {
            messages: &[message],
            ..STANDARD
        }];
        let team = Team {
            channels: &channels,
            complete: false,
            ..TEAM
        };
        assert_eq!(verify(7, &[team], &[]), Err(Error::InvalidTenant));
    }
    for team in [
        Team {
            id: FOREIGN,
            ..TEAM
        },
        Team {
            members: &foreign_members,
            ..TEAM
        },
        Team {
            channels: &[Channel {
                id: FOREIGN,
                ..STANDARD
            }],
            ..TEAM
        },
        Team {
            channels: &[Channel {
                kind: ChannelKind::Private(&foreign_members),
                ..PRIVATE
            }],
            ..TEAM
        },
    ] {
        assert_eq!(verify(7, &[team], &[]), Err(Error::InvalidTenant));
    }
    for file in [
        SourceFile {
            id: FOREIGN,
            ..FILE
        },
        SourceFile {
            readers: Some(&[FOREIGN]),
            complete: false,
            ..FILE
        },
    ] {
        assert_eq!(verify(7, &[TEAM], &[file]), Err(Error::InvalidTenant));
    }
}

#[test]
fn source_ids_are_bounded_in_bytes_and_never_trimmed() -> Result<(), Error> {
    let exact = "é".repeat(MAX_ID_BYTES / 2);
    let over = format!("{exact}x");
    let valid = Team {
        id: id(&exact),
        ..TEAM
    };
    assert_eq!(only(&verify(7, &[valid], &[FILE])?).id, valid.id);
    for value in [
        "",
        " ",
        " leading",
        "trailing ",
        "a\0b",
        "a\nb",
        "a\tb",
        &over,
    ] {
        let file = SourceFile {
            id: id(value),
            ..FILE
        };
        assert_eq!(verify(7, &[TEAM], &[file]), Err(Error::InvalidId));
    }
    Ok(())
}

#[test]
fn rejects_ambiguous_objects_including_conflicting_acls_and_reparented_channels() {
    let duplicate = Err(Error::DuplicateId);
    assert_eq!(verify(7, &[TEAM, TEAM], &[FILE]), duplicate);
    let other = Team {
        id: id("other"),
        ..TEAM
    };
    assert_eq!(verify(7, &[TEAM, other], &[FILE]), duplicate);
    let channels = [
        STANDARD,
        Channel {
            messages: &[MESSAGE],
            ..PRIVATE
        },
    ];
    assert_eq!(
        verify(
            7,
            &[Team {
                channels: &channels,
                ..TEAM
            }],
            &[FILE]
        ),
        duplicate
    );
    let files = [
        FILE,
        SourceFile {
            readers: Some(&[CAROL]),
            ..FILE
        },
    ];
    assert_eq!(verify(7, &[TEAM], &files), duplicate);
    let readers = SourceFile {
        readers: Some(&[BOB, BOB]),
        ..FILE
    };
    assert_eq!(verify(7, &[TEAM], &[readers]), duplicate);
    let messages = [Message {
        files: &[FILE.id, FILE.id],
        ..MESSAGE
    }];
    let channels = [Channel {
        messages: &messages,
        ..STANDARD
    }];
    assert_eq!(
        verify(
            7,
            &[Team {
                channels: &channels,
                ..TEAM
            }],
            &[FILE]
        ),
        duplicate
    );
}

#[test]
fn aggregate_budget_charges_repeated_reader_work_and_is_inclusive() -> Result<(), Error> {
    // Six fixed rows, 256 readers, 253 messages with one link and 256 checks each.
    let names: Vec<_> = (0..256).map(|i| i.to_string()).collect();
    let readers: Vec<_> = names.iter().map(|name| id(name)).collect();
    let file = SourceFile {
        readers: Some(&readers),
        ..FILE
    };
    let messages: Vec<_> = readers
        .iter()
        .take(253)
        .map(|&id| Message { id, ..MESSAGE })
        .collect();
    let channels = [Channel {
        messages: &messages,
        history: SourceCount(messages.len()),
        ..STANDARD
    }];
    let team = Team {
        channels: &channels,
        ..TEAM
    };
    assert_eq!(
        6 + readers.len() + messages.len() * (2 + readers.len()),
        MAX_ROWS
    );
    assert_eq!(only(&verify(7, &[team], &[file])?).disposition, Inventoried);
    let extra = SourceFile {
        id: id("extra"),
        readers: None,
        ..FILE
    };
    assert_eq!(
        verify(7, &[team], &[file, extra]),
        Err(Error::LimitExceeded)
    );
    Ok(())
}

#[test]
fn oversized_nested_input_fails_before_sorting_or_duplicate_checks() {
    let members = vec![JOIN; MAX_ROWS + 1];
    let team = Team {
        members: &members,
        ..TEAM
    };
    assert_eq!(verify(7, &[team], &[]), Err(Error::LimitExceeded));
}
