//! A10 (#1014) synthetic observations exercise the offline verifier only.

use setjoin_http_wire::outlook_ltsc_interop::{
    verify_continuity, Auth, AuthEvidence, CacheContinuity, Continuity, ProfileContinuity, Reopen,
    Scope as StoreScope, EXCHANGE_SE_CU, OUTLOOK_BUILD,
};
use setjoin_mailboxes::classic_sync::{
    compare, verify, Attempt, ComparisonError, Content, Error, Folders, Frame, Message, Objects,
    Outcome, Path, Reply, Run, Sample, Scope, Source, Step::*, View,
};

const SAMPLE: Sample = Sample {
    id: 1014,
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

struct Mailbox {
    scope: Scope,
    objects: Objects,
    journal: [Vec<Message>; 9],
}

impl Mailbox {
    fn new(copy: u64) -> Self {
        let scope = Scope {
            tenant: 7,
            mailbox: 19,
            copy,
        };
        let base = copy * 100;
        let folders = Folders {
            inbox: base + 1,
            archive: base + 2,
            sent: base + 3,
        };
        let incoming = Message {
            id: base + 4,
            folder: folders.inbox,
            read: false,
            content: SAMPLE.incoming,
        };
        let read = Message {
            read: true,
            ..incoming
        };
        let moved = Message {
            folder: folders.archive,
            ..read
        };
        let sent = Message {
            id: base + 5,
            folder: folders.sent,
            read: true,
            content: SAMPLE.outgoing,
        };
        let delivered = Message {
            id: base + 6,
            content: SAMPLE.outgoing,
            ..incoming
        };
        let seen = Message {
            read: true,
            ..delivered
        };
        let archived = Message {
            folder: folders.archive,
            ..seen
        };
        Self {
            scope,
            objects: Objects {
                folders,
                incoming: incoming.id,
                sent: sent.id,
                delivered: delivered.id,
            },
            // Baseline followed by the eight committed changes, independent of retries.
            journal: [
                vec![],
                vec![incoming],
                vec![read],
                vec![moved],
                vec![sent, delivered, moved],
                vec![seen, moved, sent],
                vec![archived, sent, moved],
                vec![sent, archived],
                vec![sent],
            ],
        }
    }

    fn frames(&self, start: u64) -> [Frame<'_>; 13] {
        let view = |from: usize, through: usize| View {
            scope: self.scope,
            folders: self.objects.folders,
            from: start + from as u64,
            through: start + through as u64,
            messages: &self.journal[through],
        };
        let row = |step, session, reply: Option<Reply>, count, server, classic| Frame {
            step,
            session,
            attempt: reply.map(|reply| Attempt {
                scope: self.scope,
                request: 40 + self.scope.copy,
                content: SAMPLE.outgoing,
                reply,
            }),
            submissions: count,
            deliveries: count,
            server,
            setjoin: server,
            classic,
        };
        let receipt = 70 + self.scope.copy;
        let send = Some(Reply::Accepted(receipt));
        let retry = Some(Reply::Replayed(receipt));
        let expired = Some(Reply::SessionExpired);
        // Server and Setjoin advance together. Classic consumes each missed
        // delta on its next authenticated session, while the server stays idle.
        [
            row(Baseline, 1, None, 0, view(0, 0), view(0, 0)),
            row(Receive, 1, None, 0, view(0, 1), view(0, 1)),
            row(ClassicRead, 1, None, 0, view(1, 2), view(1, 2)),
            row(ClassicMove, 1, None, 0, view(2, 3), view(2, 3)),
            row(ClassicSend, 1, send, 1, view(3, 4), view(3, 4)),
            row(
                SetjoinReadWhileDisconnected,
                1,
                None,
                1,
                view(4, 5),
                view(4, 4),
            ),
            row(ReconnectAndRetry, 2, retry, 1, view(5, 5), view(4, 5)),
            row(ExpiredRetry, 2, expired, 1, view(5, 5), view(5, 5)),
            row(SetjoinMoveWhileExpired, 2, None, 1, view(5, 6), view(5, 5)),
            row(ReauthenticateAndRetry, 3, retry, 1, view(6, 6), view(5, 6)),
            row(ClassicDelete, 3, None, 1, view(6, 7), view(6, 7)),
            row(SetjoinDelete, 3, None, 1, view(7, 8), view(7, 8)),
            row(RepeatAfterDelete, 3, retry, 1, view(8, 8), view(8, 8)),
        ]
    }

    fn run<'a>(&self, frames: &'a [Frame<'a>]) -> Run<'a> {
        Run {
            scope: self.scope,
            build_id: 300 + self.scope.copy,
            sample: SAMPLE,
            objects: self.objects,
            path: Path::DirectClassicMapiHttp,
            continuity: Continuity {
                profile_continuity: ProfileContinuity::Preserved,
                cache_continuity: CacheContinuity::Incremental,
            },
            frames,
        }
    }
}

#[test]
fn independent_journals_converge_even_at_the_last_representable_position() {
    let reference = Mailbox::new(1);
    let candidate = Mailbox::new(2);
    let left = reference.frames(0);
    let mut right = candidate.frames(u64::MAX - 8);
    let mut reordered = candidate.journal[5].clone();
    reordered.reverse();
    right[6].classic.messages = &reordered;
    let r = reference.run(&left);
    let c = candidate.run(&right);
    assert_eq!(verify(&r), Ok(()));
    assert_eq!(verify(&c), Ok(()));
    assert_eq!(compare(&r, &c), Ok(Outcome::Usable));
    assert_eq!(compare(&r, &r), Err(ComparisonError::IncomparableCopies));

    let mut different = c;
    different.sample.settings_sha256 = [9; 32];
    assert_eq!(
        compare(&r, &different),
        Err(ComparisonError::IncomparableCopies)
    );
}

#[test]
fn classic_freezes_during_each_outage_then_consumes_exactly_the_missing_change() {
    let mailbox = Mailbox::new(1);
    let trace = mailbox.frames(90);
    for (offline, resume) in [(5usize, 6usize), (8, 9)] {
        let mut frames = trace;
        frames[offline].classic.messages = trace[offline].server.messages;
        assert_eq!(
            verify(&mailbox.run(&frames)),
            Err(Error::Population(trace[offline].step, Source::Classic))
        );

        let mut frames = trace;
        frames[resume].classic = trace[resume].server;
        assert_eq!(
            verify(&mailbox.run(&frames)),
            Err(Error::Position(trace[resume].step, Source::Classic))
        );

        let mut frames = trace;
        frames[resume].classic.messages = trace[offline].classic.messages;
        assert_eq!(
            verify(&mailbox.run(&frames)),
            Err(Error::Population(trace[resume].step, Source::Classic))
        );
    }
}

#[test]
fn replay_requires_a_live_session_and_the_original_receipt_even_after_deletion() {
    let mailbox = Mailbox::new(2);
    let trace = mailbox.frames(40);
    let mut frames = trace;
    frames[7].attempt = trace[6].attempt;
    assert_eq!(
        verify(&mailbox.run(&frames)),
        Err(Error::Submission(ExpiredRetry))
    );

    for index in [6usize, 9] {
        let mut frames = trace;
        frames[index].session = trace[index - 1].session;
        assert_eq!(
            verify(&mailbox.run(&frames)),
            Err(Error::Session(trace[index].step))
        );
    }

    let original = trace[4].attempt.expect("initial send");
    for index in [6usize, 9, 12] {
        let step = trace[index].step;
        let retry = trace[index].attempt.expect("scripted retry");
        for changed in [
            original,
            Attempt {
                reply: Reply::Replayed(99),
                ..retry
            },
            Attempt {
                request: retry.request + 1,
                ..retry
            },
            Attempt {
                content: SAMPLE.incoming,
                ..retry
            },
        ] {
            let mut frames = trace;
            frames[index].attempt = Some(changed);
            assert_eq!(verify(&mailbox.run(&frames)), Err(Error::Submission(step)));
        }
        for (submissions, deliveries) in [(2, 1), (1, 2)] {
            let mut frames = trace;
            frames[index].submissions = submissions;
            frames[index].deliveries = deliveries;
            assert_eq!(verify(&mailbox.run(&frames)), Err(Error::Counts(step)));
        }
    }

    // The archived recipient copy cannot stand in for the retained sent copy.
    let mut frames = trace;
    frames[11].server.messages = &mailbox.journal[7][1..];
    assert_eq!(
        verify(&mailbox.run(&frames)),
        Err(Error::Population(SetjoinDelete, Source::Server))
    );

    let mut frames = trace;
    frames[12].setjoin.messages = trace[10].setjoin.messages;
    assert_eq!(
        verify(&mailbox.run(&frames)),
        Err(Error::Population(RepeatAfterDelete, Source::Setjoin))
    );
}

#[test]
fn comparison_attributes_invalid_evidence_before_classifying_client_support() {
    let reference = Mailbox::new(1);
    let candidate = Mailbox::new(2);
    let mut left = reference.frames(10);
    let mut right = candidate.frames(20);
    left[8].setjoin.scope = candidate.scope;
    assert_eq!(
        compare(&reference.run(&left), &candidate.run(&right)),
        Err(ComparisonError::Reference(Error::WrongScope(
            SetjoinMoveWhileExpired,
            Source::Setjoin
        )))
    );

    let left = reference.frames(10);
    let r = reference.run(&left);
    let mut damaged = candidate.journal[6].clone();
    damaged[0].content.attachment_sha256 = SAMPLE.incoming.attachment_sha256;
    right[9].classic.messages = &damaged;
    let mut c = candidate.run(&right);
    c.path = Path::ModelOnly;
    assert_eq!(
        compare(&r, &c),
        Err(ComparisonError::Candidate(Error::Population(
            ReauthenticateAndRetry,
            Source::Classic
        )))
    );
    let right = candidate.frames(20);
    let mut c = candidate.run(&right[..12]);
    c.path = Path::ModelOnly;
    assert_eq!(
        compare(&r, &c),
        Err(ComparisonError::Candidate(Error::IncompleteScript))
    );
}

#[test]
fn only_direct_observations_can_distinguish_unsupported_cache_from_missing_evidence() {
    let reference = Mailbox::new(1);
    let candidate = Mailbox::new(2);
    let left = reference.frames(10);
    let right = candidate.frames(20);
    let r = reference.run(&left);
    let mut c = candidate.run(&right);
    for path in [
        Path::ModelOnly,
        Path::Imap,
        Path::EwsOnly,
        Path::Proxy,
        Path::Unobserved,
    ] {
        c.path = path;
        assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
        assert_eq!(compare(&c, &r), Ok(Outcome::Pending));
    }

    let mut c = candidate.run(&[]);
    c.continuity.cache_continuity = CacheContinuity::NotRun;
    assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
    c.continuity.cache_continuity = CacheContinuity::Unsupported;
    assert_eq!(compare(&r, &c), Ok(Outcome::Unsupported));
    assert_eq!(compare(&c, &r), Ok(Outcome::Pending));
    c.path = Path::ModelOnly;
    assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
}

#[test]
fn reopening_the_same_store_requires_incremental_cache_evidence_on_both_sides() {
    let reference = Mailbox::new(1);
    let candidate = Mailbox::new(2);
    let left = reference.frames(10);
    let right = candidate.frames(20);
    let r = reference.run(&left);
    let mut c = candidate.run(&right);
    let store = StoreScope {
        outlook_build: OUTLOOK_BUILD,
        exchange_cu: EXCHANGE_SE_CU,
        auth: Some(AuthEvidence {
            autodiscover: Auth::Negotiate,
            emsmdb: Auth::Negotiate,
            nspi: Auth::Negotiate,
        }),
        account: [1; 16],
        store: [2; 16],
    };
    let resumed = Reopen {
        same_profile: Some(true),
        same_ost: true,
        delta_sync_completed: true,
        ..Reopen::default()
    };
    for (trial, outcome) in [
        (resumed, Outcome::Usable),
        (
            Reopen {
                admin_adjusted: true,
                ..resumed
            },
            Outcome::AdministratorRequired,
        ),
        (
            Reopen {
                full_redownload: true,
                ..resumed
            },
            Outcome::Pending,
        ),
        (
            Reopen {
                same_ost: false,
                ..resumed
            },
            Outcome::Pending,
        ),
        (
            Reopen {
                same_profile: Some(false),
                ..resumed
            },
            Outcome::Pending,
        ),
    ] {
        c.continuity = verify_continuity(store, store, trial).expect("same synthetic store");
        assert_eq!(compare(&r, &c), Ok(outcome));
        if outcome != Outcome::Usable {
            assert_eq!(compare(&c, &r), Ok(Outcome::Pending));
        }
    }
}
