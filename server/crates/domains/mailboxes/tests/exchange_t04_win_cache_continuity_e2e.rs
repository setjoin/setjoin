//! T04 (#11) Windows Classic cache preflight. All observations are synthetic.
//! These checks provide no device, isolated-client or rollout sign-off.

use setjoin_http_wire::mapi_ics_sync_state::{
    ConflictKind, CounterRange, Error as SyncError, MessageId, OstChange, OstOperation, SyncScope,
    SyncState, WatermarkError,
};
use setjoin_http_wire::outlook_ltsc_interop::{
    verify_continuity, verify_direct, Auth, AuthEvidence, CacheContinuity as Cache, Continuity,
    DirectTrial, Error, Observation, ProfileContinuity as Profile, Reopen, Scope, Transport,
    EXCHANGE_SE_CU, OUTLOOK_BUILD,
};
use setjoin_mailboxes::classic_sync::{
    compare, Attempt, ComparisonError, Content, Error as TraceError, Folders, Frame, Message,
    Objects, Outcome, Path, Reply, Run, Sample, Scope as Mailbox, Source, Step::*, View,
};

const AUTH: AuthEvidence = AuthEvidence {
    autodiscover: Auth::Basic,
    emsmdb: Auth::Ntlm,
    nspi: Auth::Negotiate,
};
const STORE: Scope<'static> = Scope {
    outlook_build: OUTLOOK_BUILD,
    exchange_cu: EXCHANGE_SE_CU,
    auth: Some(AUTH),
    account: [1; 16],
    store: [2; 16],
};
const RESUME: Reopen = Reopen {
    same_profile: Some(true),
    admin_adjusted: false,
    cache_unsupported: false,
    same_ost: true,
    delta_sync_completed: true,
    full_redownload: false,
};

#[test]
fn fresh_direct_access_supplies_neither_profile_nor_ost_history() -> Result<(), Error> {
    let direct = DirectTrial {
        fresh_isolated_profile: true,
        transport: Transport::MapiHttp,
        autodiscover: Observation::Success(STORE),
        mailbox: Observation::Success(STORE),
        directory: Observation::Success(STORE),
    };
    assert!(verify_direct(STORE, direct)?.passed());
    assert_eq!(
        verify_continuity(STORE, STORE, Reopen::default())?,
        Continuity {
            profile_continuity: Profile::NotRun,
            cache_continuity: Cache::NotRun,
        }
    );
    Ok(())
}

#[test]
fn both_sides_require_pinned_versions_and_complete_store_evidence() {
    let check = |scope, error| {
        assert_eq!(verify_continuity(scope, scope, RESUME), Err(error));
        assert_eq!(verify_continuity(scope, STORE, RESUME), Err(error));
        assert_eq!(verify_continuity(STORE, scope, RESUME), Err(error));
    };
    check(
        Scope {
            outlook_build: "unknown",
            ..STORE
        },
        Error::UnsupportedBuild,
    );
    check(
        Scope {
            exchange_cu: "",
            ..STORE
        },
        Error::UnsupportedCu,
    );
    check(
        Scope {
            account: [0; 16],
            ..STORE
        },
        Error::MissingEvidence,
    );
    check(
        Scope {
            store: [0; 16],
            ..STORE
        },
        Error::MissingEvidence,
    );
    check(
        Scope {
            auth: None,
            ..STORE
        },
        Error::MissingEvidence,
    );
}

#[test]
fn full_download_cannot_mask_identity_store_or_auth_drift() {
    let redownload = Reopen {
        full_redownload: true,
        ..RESUME
    };
    for trial in [RESUME, redownload] {
        let check = |after, error| {
            assert_eq!(verify_continuity(STORE, after, trial), Err(error));
        };
        check(
            Scope {
                account: [3; 16],
                ..STORE
            },
            Error::IdentityMismatch,
        );
        check(
            Scope {
                store: [4; 16],
                ..STORE
            },
            Error::StoreMismatch,
        );
        for auth in [
            AuthEvidence {
                autodiscover: Auth::OAuth,
                ..AUTH
            },
            AuthEvidence {
                emsmdb: Auth::OAuth,
                ..AUTH
            },
            AuthEvidence {
                nspi: Auth::OAuth,
                ..AUTH
            },
        ] {
            check(
                Scope {
                    auth: Some(auth),
                    ..STORE
                },
                Error::AuthMismatch,
            );
        }
    }
}

const SAMPLE: Sample = Sample {
    id: 11,
    settings_sha256: [1; 32],
    incoming: Content {
        message_sha256: [2; 32],
        attachment_sha256: [3; 32],
    },
    outgoing: Content {
        message_sha256: [4; 32],
        attachment_sha256: [5; 32],
    },
};
const FOLDERS: Folders = Folders {
    inbox: 10,
    archive: 11,
    sent: 12,
};
const ORIGINAL: Message = Message {
    id: 21,
    folder: FOLDERS.inbox,
    read: false,
    content: SAMPLE.incoming,
};
const READ: Message = Message {
    read: true,
    ..ORIGINAL
};
const MOVED: Message = Message {
    folder: FOLDERS.archive,
    ..READ
};
const SENT: Message = Message {
    id: 22,
    folder: FOLDERS.sent,
    read: true,
    content: SAMPLE.outgoing,
};
const DELIVERED: Message = Message {
    id: 23,
    content: SAMPLE.outgoing,
    ..ORIGINAL
};
const SEEN: Message = Message {
    read: true,
    ..DELIVERED
};
const FILED: Message = Message {
    folder: FOLDERS.archive,
    ..SEEN
};

// Each copy has its own journal. The OST misses a read while disconnected
// and a move while expired. Retries must leave the committed population intact.
fn trace(scope: Mailbox) -> [Frame<'static>; 13] {
    const JOURNAL: [&[Message]; 9] = [
        &[],
        &[ORIGINAL],
        &[READ],
        &[MOVED],
        &[MOVED, SENT, DELIVERED],
        &[MOVED, SENT, SEEN],
        &[MOVED, SENT, FILED],
        &[SENT, FILED],
        &[SENT],
    ];
    let view = |from: usize, through: usize| View {
        scope,
        folders: FOLDERS,
        from: from as u64,
        through: through as u64,
        messages: JOURNAL[through],
    };
    let row = |step, session, reply: Option<Reply>, count, server, classic| Frame {
        step,
        session,
        attempt: reply.map(|reply| Attempt {
            scope,
            request: 30,
            content: SAMPLE.outgoing,
            reply,
        }),
        submissions: count,
        deliveries: count,
        server,
        setjoin: server,
        classic,
    };
    let accepted = Some(Reply::Accepted(31));
    let replay = Some(Reply::Replayed(31));
    let denied = Some(Reply::SessionExpired);
    [
        row(Baseline, 1, None, 0, view(0, 0), view(0, 0)),
        row(Receive, 1, None, 0, view(0, 1), view(0, 1)),
        row(ClassicRead, 1, None, 0, view(1, 2), view(1, 2)),
        row(ClassicMove, 1, None, 0, view(2, 3), view(2, 3)),
        row(ClassicSend, 1, accepted, 1, view(3, 4), view(3, 4)),
        row(
            SetjoinReadWhileDisconnected,
            1,
            None,
            1,
            view(4, 5),
            view(4, 4),
        ),
        row(ReconnectAndRetry, 2, replay, 1, view(5, 5), view(4, 5)),
        row(ExpiredRetry, 2, denied, 1, view(5, 5), view(5, 5)),
        row(SetjoinMoveWhileExpired, 2, None, 1, view(5, 6), view(5, 5)),
        row(ReauthenticateAndRetry, 3, replay, 1, view(6, 6), view(5, 6)),
        row(ClassicDelete, 3, None, 1, view(6, 7), view(6, 7)),
        row(SetjoinDelete, 3, None, 1, view(7, 8), view(7, 8)),
        row(RepeatAfterDelete, 3, replay, 1, view(8, 8), view(8, 8)),
    ]
}

const REFERENCE: Mailbox = Mailbox {
    tenant: 1,
    mailbox: 2,
    copy: 1,
};
const CANDIDATE: Mailbox = Mailbox {
    copy: 2,
    ..REFERENCE
};

fn run<'a>(scope: Mailbox, frames: &'a [Frame<'a>], trial: Reopen) -> Run<'a> {
    let mut store = STORE;
    store.store[..8].copy_from_slice(&scope.copy.to_le_bytes());
    Run {
        scope,
        build_id: 42,
        sample: SAMPLE,
        objects: Objects {
            folders: FOLDERS,
            incoming: ORIGINAL.id,
            sent: SENT.id,
            delivered: DELIVERED.id,
        },
        path: Path::DirectClassicMapiHttp,
        continuity: verify_continuity(store, store, trial).expect("matching synthetic store"),
        frames,
    }
}

#[test]
fn profile_actions_and_cache_transfer_are_independent_even_when_both_traces_converge() {
    let left = trace(REFERENCE);
    let right = trace(CANDIDATE);
    let reference = run(REFERENCE, &left, RESUME);
    for (same_profile, admin_adjusted, profile, incremental_outcome) in [
        (Some(true), false, Profile::Preserved, Outcome::Usable),
        (
            Some(true),
            true,
            Profile::AdminAdjusted,
            Outcome::AdministratorRequired,
        ),
        (Some(false), true, Profile::Rebuilt, Outcome::Pending),
        (None, true, Profile::NotRun, Outcome::Pending),
    ] {
        let trial = Reopen {
            same_profile,
            admin_adjusted,
            ..RESUME
        };
        let replaced = Reopen {
            same_ost: false,
            ..trial
        };
        let incomplete = Reopen {
            delta_sync_completed: false,
            ..trial
        };
        let unsupported = Reopen {
            cache_unsupported: true,
            ..trial
        };
        // A full transfer takes precedence even after a completed delta.
        let full = Reopen {
            full_redownload: true,
            ..trial
        };
        let both = Reopen {
            full_redownload: true,
            ..unsupported
        };
        for (reopen, cache, outcome) in [
            (trial, Cache::Incremental, incremental_outcome),
            (replaced, Cache::NotRun, Outcome::Pending),
            (incomplete, Cache::NotRun, Outcome::Pending),
            (unsupported, Cache::Unsupported, Outcome::Pending),
            (full, Cache::FullRedownload, Outcome::Pending),
            (both, Cache::FullRedownload, Outcome::Pending),
        ] {
            let candidate = run(CANDIDATE, &right, reopen);
            assert_eq!(
                candidate.continuity,
                Continuity {
                    profile_continuity: profile,
                    cache_continuity: cache,
                }
            );
            assert_eq!(
                compare(&reference, &candidate),
                Ok(outcome),
                "{profile:?} / {cache:?}"
            );
        }
    }
}

#[test]
fn cache_flags_cannot_replace_observations_or_conceal_a_skipped_delta() {
    let left = trace(REFERENCE);
    let mut right = trace(CANDIDATE);
    let reference = run(REFERENCE, &left, RESUME);
    let unsupported = Reopen {
        cache_unsupported: true,
        ..RESUME
    };
    assert_eq!(
        compare(&reference, &run(CANDIDATE, &[], RESUME)),
        Ok(Outcome::Pending)
    );
    let mut missing = run(CANDIDATE, &[], unsupported);
    assert_eq!(compare(&reference, &missing), Ok(Outcome::Unsupported));
    let mut complete = run(CANDIDATE, &right, RESUME);
    for path in [
        Path::ModelOnly,
        Path::Unobserved,
        Path::Imap,
        Path::EwsOnly,
        Path::Proxy,
    ] {
        missing.path = path;
        complete.path = path;
        assert_eq!(
            compare(&reference, &missing),
            Ok(Outcome::Pending),
            "{path:?}"
        );
        assert_eq!(
            compare(&reference, &complete),
            Ok(Outcome::Pending),
            "{path:?}"
        );
    }
    assert_eq!(
        compare(&reference, &run(CANDIDATE, &right[..12], unsupported)),
        Err(ComparisonError::Candidate(TraceError::IncompleteScript))
    );

    // The final contents match, but Classic skipped the interval containing the move.
    right[9].classic.from = right[9].classic.through;
    for trial in [RESUME, unsupported, Reopen::default()] {
        assert_eq!(
            compare(&reference, &run(CANDIDATE, &right, trial)),
            Err(ComparisonError::Candidate(TraceError::Position(
                ReauthenticateAndRetry,
                Source::Classic
            )))
        );
    }
}

#[test]
fn offline_edit_conflict_preserves_the_checkpoint_until_reconciliation() -> Result<(), SyncError> {
    let scope = SyncScope {
        tenant_id: CANDIDATE.tenant,
        mailbox_id: CANDIDATE.mailbox,
        folder_id: FOLDERS.inbox,
    };
    let replica = [7; 16];
    let range = |first, last| CounterRange {
        replica,
        first,
        last,
    };
    let item = range(DELIVERED.id, DELIVERED.id);
    let floor = SyncState::new(scope, &[range(1, 4), range(6, 6)], &[item], &[])?;
    let saved = floor.checkpoint()?;
    for bytes in [&[][..], &saved[..saved.len() - 1]] {
        assert_eq!(
            SyncState::restore(scope, bytes, &floor),
            Err(SyncError::ResetRequired)
        );
    }
    let archive = SyncScope {
        folder_id: FOLDERS.archive,
        ..scope
    };
    assert_eq!(
        SyncState::restore(archive, &saved, &floor),
        Err(SyncError::InvalidWatermark(WatermarkError::WrongScope))
    );

    let mut resumed = SyncState::restore(scope, &saved, &floor)?;
    let removed = SyncState::new(scope, &[range(1, 6)], &[], &[item])?;
    let edit = OstChange {
        item: MessageId {
            replica,
            counter: DELIVERED.id,
        },
        operation: OstOperation::Edit,
        base_key: &[7; 17],
        floor_key: &[7; 17],
        current_key: None,
    };
    let conflict = SyncError::ConflictDetected {
        item: edit.item,
        kind: ConflictKind::EditVsDelete,
    };
    assert_eq!(resumed.advance(removed.clone(), &[edit]), Err(conflict));
    assert_eq!(resumed.checkpoint()?, saved);

    // After separate resolution, filling a gap is progress even at the same high watermark.
    let delta = resumed.advance(removed, &[])?;
    assert_eq!(delta.unseen_changes.ranges(), &[range(5, 5)]);
    assert_eq!(delta.removed_ids.ranges(), &[item]);
    assert!(delta.added_ids.ranges().is_empty());
    assert_eq!(resumed.retired_ids().ranges(), &[item]);
    assert_eq!(
        SyncState::restore(scope, &saved, &resumed),
        Err(SyncError::InvalidWatermark(WatermarkError::FloorMismatch))
    );
    assert_eq!(
        SyncState::restore(scope, &resumed.checkpoint()?, &resumed)?,
        resumed
    );
    Ok(())
}
