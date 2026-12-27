//! A10 (#1014) offline comparison of two isolated, synthetic mailbox runs.
//! Collectors map each client's identifiers and checkpoints into its own
//! backend's journal. Never compare raw IDs or wire tokens between backends.
//! The caller owns authorization, provenance and retention of the observations.
#![forbid(unsafe_code)]

use setjoin_http_wire::outlook_ltsc_interop::{CacheContinuity, Continuity, ProfileContinuity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: i64,
    pub mailbox: i64,
    /// Globally unique isolated copy, even when both backends reuse local IDs.
    pub copy: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Content {
    pub message_sha256: [u8; 32],
    /// Digest of the single attachment after downloading its bytes.
    pub attachment_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub id: u64,
    /// Common role, language, region and configuration manifest.
    pub settings_sha256: [u8; 32],
    pub incoming: Content,
    pub outgoing: Content,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Folders {
    pub inbox: u64,
    pub archive: u64,
    pub sent: u64,
}

/// Stable keys resolved within one mailbox, including the two distinct
/// copies produced by sending to the isolated mailbox itself.
#[derive(Clone, Copy)]
pub struct Objects {
    pub folders: Folders,
    pub incoming: u64,
    pub sent: u64,
    pub delivered: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    pub id: u64,
    pub folder: u64,
    pub read: bool,
    pub content: Content,
}

#[derive(Clone, Copy)]
pub struct View<'a> {
    pub scope: Scope,
    pub folders: Folders,
    /// Normalized journal ordinals, one per committed script change.
    pub from: u64,
    pub through: u64,
    /// Complete live population across the three folders, including duplicates.
    pub messages: &'a [Message],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Accepted(u64),
    Replayed(u64),
    SessionExpired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attempt {
    pub scope: Scope,
    pub request: u64,
    pub content: Content,
    pub reply: Reply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Baseline,
    Receive,
    ClassicRead,
    ClassicMove,
    ClassicSend,
    SetjoinReadWhileDisconnected,
    ReconnectAndRetry,
    ExpiredRetry,
    SetjoinMoveWhileExpired,
    ReauthenticateAndRetry,
    ClassicDelete,
    SetjoinDelete,
    RepeatAfterDelete,
}

use Step::*;

pub const SCRIPT: [Step; 13] = [
    Baseline,
    Receive,
    ClassicRead,
    ClassicMove,
    ClassicSend,
    SetjoinReadWhileDisconnected,
    ReconnectAndRetry,
    ExpiredRetry,
    SetjoinMoveWhileExpired,
    ReauthenticateAndRetry,
    ClassicDelete,
    SetjoinDelete,
    RepeatAfterDelete,
];

#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub step: Step,
    /// Last Classic session, retained while disconnected or expired.
    pub session: u64,
    pub attempt: Option<Attempt>,
    /// Cumulative server and isolated recipient counts for the outbound sample.
    pub submissions: u32,
    pub deliveries: u32,
    pub server: View<'a>,
    pub classic: View<'a>,
    pub setjoin: View<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Path {
    /// Collector-confirmed native Windows Classic in an approved isolated run.
    DirectClassicMapiHttp,
    ModelOnly,
    Imap,
    EwsOnly,
    Proxy,
    Unobserved,
}

#[derive(Clone, Copy)]
pub struct Run<'a> {
    pub scope: Scope,
    pub build_id: u64,
    pub sample: Sample,
    pub objects: Objects,
    pub path: Path,
    pub continuity: Continuity,
    pub frames: &'a [Frame<'a>],
}

/// Interpretation of supplied observations only. No rollout authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pending,
    Usable,
    AdministratorRequired,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Server,
    Classic,
    Setjoin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidManifest,
    IncompleteScript,
    WrongStep(Step),
    Session(Step),
    Submission(Step),
    Counts(Step),
    WrongScope(Step, Source),
    Position(Step, Source),
    Population(Step, Source),
}

fn distinct(a: u64, b: u64, c: u64) -> bool {
    a != 0 && b != 0 && c != 0 && a != b && a != c && b != c
}

impl Run<'_> {
    fn validate_manifest(&self) -> Result<(), Error> {
        let ids = self.objects;
        let f = ids.folders;
        let sample = self.sample;
        if self.scope.tenant <= 0
            || self.scope.mailbox <= 0
            || self.scope.copy == 0
            || self.build_id == 0
            || sample.id == 0
            || sample.settings_sha256 == [0; 32]
            || sample.incoming == sample.outgoing
            || !distinct(f.inbox, f.archive, f.sent)
            || !distinct(ids.incoming, ids.sent, ids.delivered)
        {
            return Err(Error::InvalidManifest);
        }
        for content in [sample.incoming, sample.outgoing] {
            if content.message_sha256 == [0; 32] || content.attachment_sha256 == [0; 32] {
                return Err(Error::InvalidManifest);
            }
        }
        Ok(())
    }

    fn check_evidence(&self) -> Result<(), Error> {
        if self.frames.is_empty() {
            self.validate_manifest()
        } else {
            verify(self)
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    position: u64,
    incoming: Option<Message>,
    sent: Option<Message>,
    delivered: Option<Message>,
}

impl Snapshot {
    fn apply(&mut self, run: &Run<'_>, step: Step) -> Result<(), Error> {
        let ids = run.objects;
        let inbox = ids.folders.inbox;
        let archive = ids.folders.archive;
        match step {
            Receive => {
                self.incoming = Some(Message {
                    id: ids.incoming,
                    folder: inbox,
                    read: false,
                    content: run.sample.incoming,
                });
            }
            ClassicRead => self.incoming.as_mut().ok_or(Error::WrongStep(step))?.read = true,
            ClassicMove => self.incoming.as_mut().ok_or(Error::WrongStep(step))?.folder = archive,
            ClassicSend => {
                self.sent = Some(Message {
                    id: ids.sent,
                    folder: ids.folders.sent,
                    read: true,
                    content: run.sample.outgoing,
                });
                self.delivered = Some(Message {
                    id: ids.delivered,
                    folder: inbox,
                    read: false,
                    content: run.sample.outgoing,
                });
            }
            SetjoinReadWhileDisconnected => {
                self.delivered.as_mut().ok_or(Error::WrongStep(step))?.read = true;
            }
            SetjoinMoveWhileExpired => {
                self.delivered
                    .as_mut()
                    .ok_or(Error::WrongStep(step))?
                    .folder = archive;
            }
            ClassicDelete => self.incoming = None,
            SetjoinDelete => self.delivered = None,
            Baseline
            | ReconnectAndRetry
            | ExpiredRetry
            | ReauthenticateAndRetry
            | RepeatAfterDelete => return Ok(()),
        }
        self.position = self
            .position
            .checked_add(1)
            .ok_or(Error::Position(step, Source::Server))?;
        Ok(())
    }

    fn check(
        &self,
        run: &Run<'_>,
        step: Step,
        source: Source,
        from: u64,
        view: View<'_>,
    ) -> Result<(), Error> {
        if view.scope != run.scope || view.folders != run.objects.folders {
            return Err(Error::WrongScope(step, source));
        }
        if view.from != from || view.through != self.position {
            return Err(Error::Position(step, source));
        }
        // Expected identities are distinct. Exact cardinality plus membership
        // therefore excludes extras and duplicates, regardless of view order.
        let expected = [self.incoming, self.sent, self.delivered];
        if view.messages.len() != expected.iter().flatten().count()
            || !expected
                .iter()
                .flatten()
                .all(|item| view.messages.contains(item))
        {
            return Err(Error::Population(step, source));
        }
        Ok(())
    }
}

/// Check the trace independently of client qualification. The original
/// submission receipt survives both session changes and deletion of its
/// delivered copy. An expired session must fail even for an exact replay.
pub fn verify(run: &Run<'_>) -> Result<(), Error> {
    run.validate_manifest()?;
    if run.frames.len() != SCRIPT.len() {
        return Err(Error::IncompleteScript);
    }
    let first = run.frames.first().ok_or(Error::IncompleteScript)?;
    let mut session = first.session;
    let mut replay = None;
    let mut server = Snapshot {
        position: first.server.from,
        ..Snapshot::default()
    };
    let mut classic = server;
    for (step, frame) in SCRIPT.into_iter().zip(run.frames) {
        if frame.step != step {
            return Err(Error::WrongStep(step));
        }
        let reconnect = matches!(step, ReconnectAndRetry | ReauthenticateAndRetry);
        if frame.session == 0
            || (frame.session != session) != reconnect
            || (reconnect && frame.session == first.session)
        {
            return Err(Error::Session(step));
        }
        session = frame.session;

        let expected = match step {
            ClassicSend => {
                let attempt = frame.attempt.ok_or(Error::Submission(step))?;
                let Reply::Accepted(receipt) = attempt.reply else {
                    return Err(Error::Submission(step));
                };
                if attempt.scope != run.scope
                    || attempt.request == 0
                    || receipt == 0
                    || attempt.content != run.sample.outgoing
                {
                    return Err(Error::Submission(step));
                }
                replay = Some(Attempt {
                    reply: Reply::Replayed(receipt),
                    ..attempt
                });
                Some(attempt)
            }
            ExpiredRetry => replay.map(|attempt| Attempt {
                reply: Reply::SessionExpired,
                ..attempt
            }),
            ReconnectAndRetry | ReauthenticateAndRetry | RepeatAfterDelete => replay,
            _ => None,
        };
        if frame.attempt != expected {
            return Err(Error::Submission(step));
        }
        let count = u32::from(replay.is_some());
        if frame.submissions != count || frame.deliveries != count {
            return Err(Error::Counts(step));
        }

        let from = server.position;
        server.apply(run, step)?;
        server.check(run, step, Source::Server, from, frame.server)?;
        server.check(run, step, Source::Setjoin, from, frame.setjoin)?;
        let saved = classic.position;
        if !matches!(step, SetjoinReadWhileDisconnected | SetjoinMoveWhileExpired) {
            classic = server;
        }
        classic.check(run, step, Source::Classic, saved, frame.classic)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComparisonError {
    IncomparableCopies,
    Reference(Error),
    Candidate(Error),
}

/// Only direct Windows Classic observations can support a client result.
/// Keep profile and OST findings separate in the original continuity record.
/// A full download supplies no evidence of incremental recovery.
pub fn compare(reference: &Run<'_>, candidate: &Run<'_>) -> Result<Outcome, ComparisonError> {
    if reference.scope.copy == candidate.scope.copy || reference.sample != candidate.sample {
        return Err(ComparisonError::IncomparableCopies);
    }
    reference
        .check_evidence()
        .map_err(ComparisonError::Reference)?;
    candidate
        .check_evidence()
        .map_err(ComparisonError::Candidate)?;
    if reference.path != Path::DirectClassicMapiHttp
        || candidate.path != Path::DirectClassicMapiHttp
        || reference.frames.is_empty()
        || reference.continuity.cache_continuity != CacheContinuity::Incremental
        || reference.continuity.profile_continuity != ProfileContinuity::Preserved
    {
        return Ok(Outcome::Pending);
    }
    if candidate.frames.is_empty() {
        return Ok(match candidate.continuity.cache_continuity {
            CacheContinuity::Unsupported => Outcome::Unsupported,
            _ => Outcome::Pending,
        });
    }
    if candidate.continuity.cache_continuity != CacheContinuity::Incremental {
        return Ok(Outcome::Pending);
    }
    Ok(match candidate.continuity.profile_continuity {
        ProfileContinuity::Preserved => Outcome::Usable,
        ProfileContinuity::AdminAdjusted => Outcome::AdministratorRequired,
        ProfileContinuity::Rebuilt | ProfileContinuity::NotRun => Outcome::Pending,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REF: Scope = Scope {
        tenant: 1,
        mailbox: 2,
        copy: 3,
    };
    const LOCAL: Scope = Scope {
        tenant: 4,
        mailbox: 5,
        copy: 6,
    };
    const SAMPLE: Sample = Sample {
        id: 42,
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
    const SEED: Message = Message {
        id: 20,
        folder: 10,
        read: false,
        content: SAMPLE.incoming,
    };
    const READ: Message = Message { read: true, ..SEED };
    const MOVED: Message = Message { folder: 11, ..READ };
    const SENT: Message = Message {
        id: 21,
        folder: 12,
        read: true,
        content: SAMPLE.outgoing,
    };
    const COPY: Message = Message {
        id: 22,
        folder: 10,
        read: false,
        content: SAMPLE.outgoing,
    };
    const SEEN: Message = Message { read: true, ..COPY };
    const ARCHIVED: Message = Message { folder: 11, ..SEEN };
    const SEND: Attempt = Attempt {
        scope: LOCAL,
        request: 30,
        content: SAMPLE.outgoing,
        reply: Reply::Accepted(31),
    };
    const RETRY: Attempt = Attempt {
        reply: Reply::Replayed(31),
        ..SEND
    };
    const DENIED: Attempt = Attempt {
        reply: Reply::SessionExpired,
        ..SEND
    };

    // Independent observations, including stale OST contents during both outages.
    fn trace<'a>(scope: Scope) -> [Frame<'a>; 13] {
        let view = |from, through, messages: &'static [Message]| View {
            scope,
            folders: FOLDERS,
            from,
            through,
            messages,
        };
        let row = |step, session, attempt: Option<Attempt>, count, server, classic| Frame {
            step,
            session,
            attempt: attempt.map(|a| Attempt { scope, ..a }),
            submissions: count,
            deliveries: count,
            server,
            classic,
            setjoin: server,
        };
        let empty = view(10, 10, &[]);
        let receive = view(10, 11, &[SEED]);
        let read = view(11, 12, &[READ]);
        let moved = view(12, 13, &[MOVED]);
        let send = view(13, 14, &[MOVED, COPY, SENT]);
        let offline = view(14, 14, &[MOVED, SENT, COPY]);
        let seen = view(14, 15, &[MOVED, SENT, SEEN]);
        let idle = view(15, 15, &[MOVED, SENT, SEEN]);
        let archived = view(15, 16, &[MOVED, SENT, ARCHIVED]);
        let resumed = view(16, 16, &[MOVED, SENT, ARCHIVED]);
        let deleted = view(16, 17, &[SENT, ARCHIVED]);
        let remaining = view(17, 18, &[SENT]);
        let end = view(18, 18, &[SENT]);
        [
            row(Baseline, 1, None, 0, empty, empty),
            row(Receive, 1, None, 0, receive, receive),
            row(ClassicRead, 1, None, 0, read, read),
            row(ClassicMove, 1, None, 0, moved, moved),
            row(ClassicSend, 1, Some(SEND), 1, send, send),
            row(SetjoinReadWhileDisconnected, 1, None, 1, seen, offline),
            row(ReconnectAndRetry, 2, Some(RETRY), 1, idle, seen),
            row(ExpiredRetry, 2, Some(DENIED), 1, idle, idle),
            row(SetjoinMoveWhileExpired, 2, None, 1, archived, idle),
            row(ReauthenticateAndRetry, 3, Some(RETRY), 1, resumed, archived),
            row(ClassicDelete, 3, None, 1, deleted, deleted),
            row(SetjoinDelete, 3, None, 1, remaining, remaining),
            row(RepeatAfterDelete, 3, Some(RETRY), 1, end, end),
        ]
    }

    fn run<'a>(scope: Scope, frames: &'a [Frame<'a>]) -> Run<'a> {
        Run {
            scope,
            frames,
            build_id: scope.copy,
            sample: SAMPLE,
            objects: Objects {
                folders: FOLDERS,
                incoming: 20,
                sent: 21,
                delivered: 22,
            },
            path: Path::DirectClassicMapiHttp,
            continuity: Continuity {
                profile_continuity: ProfileContinuity::Preserved,
                cache_continuity: CacheContinuity::Incremental,
            },
        }
    }

    #[test]
    fn direct_pair_requires_incremental_evidence_and_preserves_admin_result() {
        let reference = trace(REF);
        let local = trace(LOCAL);
        let r = run(REF, &reference);
        let mut c = run(LOCAL, &local);
        assert_eq!(compare(&r, &c), Ok(Outcome::Usable));
        c.continuity.profile_continuity = ProfileContinuity::AdminAdjusted;
        assert_eq!(compare(&r, &c), Ok(Outcome::AdministratorRequired));
        c.continuity.profile_continuity = ProfileContinuity::Rebuilt;
        assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
        c.continuity.profile_continuity = ProfileContinuity::Preserved;
        c.continuity.cache_continuity = CacheContinuity::FullRedownload;
        assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
        c.frames = &[];
        c.continuity.cache_continuity = CacheContinuity::NotRun;
        assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
        c.continuity.cache_continuity = CacheContinuity::Unsupported;
        assert_eq!(compare(&r, &c), Ok(Outcome::Unsupported));
    }

    #[test]
    fn substitutes_and_model_checks_cannot_establish_native_results() {
        let reference = trace(REF);
        let local = trace(LOCAL);
        let r = run(REF, &reference);
        let mut c = run(LOCAL, &local);
        for path in [
            Path::ModelOnly,
            Path::Imap,
            Path::EwsOnly,
            Path::Proxy,
            Path::Unobserved,
        ] {
            c.path = path;
            assert_eq!(verify(&c), Ok(()));
            assert_eq!(compare(&r, &c), Ok(Outcome::Pending));
        }
    }

    #[test]
    fn requires_independent_copies_of_one_sample_and_complete_reference() {
        let mut reference = trace(REF);
        let local = trace(LOCAL);
        let c = run(LOCAL, &local);
        let mismatch = Err(ComparisonError::IncomparableCopies);
        assert_eq!(compare(&c, &c), mismatch);
        let mut other = run(REF, &reference);
        other.sample.settings_sha256 = [8; 32];
        assert_eq!(compare(&other, &c), mismatch);
        reference[1].server.messages = &[];
        assert_eq!(
            compare(&run(REF, &reference), &c),
            Err(ComparisonError::Reference(Error::Population(
                Receive,
                Source::Server
            )))
        );
    }

    #[test]
    fn rejects_scope_and_folder_substitution_even_with_equal_contents() {
        for scope in [
            Scope { tenant: 9, ..LOCAL },
            Scope {
                mailbox: 9,
                ..LOCAL
            },
            Scope { copy: 9, ..LOCAL },
        ] {
            let mut frames = trace(LOCAL);
            frames[6].classic.scope = scope;
            assert_eq!(
                verify(&run(LOCAL, &frames)),
                Err(Error::WrongScope(ReconnectAndRetry, Source::Classic))
            );
        }
        let mut frames = trace(LOCAL);
        frames[3].setjoin.folders.archive = 99;
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::WrongScope(ClassicMove, Source::Setjoin))
        );
    }

    #[test]
    fn wrong_identity_read_state_location_or_attachment_breaks_convergence() {
        for item in [
            Message { id: 91, ..MOVED },
            Message {
                read: false,
                ..MOVED
            },
            READ,
            Message {
                content: Content {
                    attachment_sha256: [7; 32],
                    ..MOVED.content
                },
                ..MOVED
            },
        ] {
            let messages = [item];
            let mut frames = trace(LOCAL);
            frames[3].setjoin.messages = &messages;
            assert_eq!(
                verify(&run(LOCAL, &frames)),
                Err(Error::Population(ClassicMove, Source::Setjoin))
            );
        }
    }

    #[test]
    fn equal_totals_cannot_hide_duplicates_or_lost_mail_and_retry_cannot_resurrect() {
        let mut frames = trace(LOCAL);
        frames[6].classic.messages = &[MOVED, SENT, SENT];
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Population(ReconnectAndRetry, Source::Classic))
        );
        let mut frames = trace(LOCAL);
        frames[12].server.messages = &[SENT, ARCHIVED];
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Population(RepeatAfterDelete, Source::Server))
        );
    }

    #[test]
    fn reconnect_must_consume_the_delta_from_the_last_saved_position() {
        let mut frames = trace(LOCAL);
        frames[5].classic.through = 15;
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Position(
                SetjoinReadWhileDisconnected,
                Source::Classic
            ))
        );
        let mut frames = trace(LOCAL);
        frames[6].classic.from = 15;
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Position(ReconnectAndRetry, Source::Classic))
        );
        let mut frames = trace(LOCAL);
        frames[9].classic.through = 15;
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Position(ReauthenticateAndRetry, Source::Classic))
        );
    }

    #[test]
    fn expired_session_cannot_replay_or_return_as_new() {
        let mut frames = trace(LOCAL);
        frames[7].attempt = Some(RETRY);
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Submission(ExpiredRetry))
        );
        for stale in [0, 1, 2] {
            let mut frames = trace(LOCAL);
            frames[9].session = stale;
            assert_eq!(
                verify(&run(LOCAL, &frames)),
                Err(Error::Session(ReauthenticateAndRetry))
            );
        }
    }

    #[test]
    fn repeated_send_binds_key_content_receipt_and_both_counts() {
        for attempt in [
            SEND,
            Attempt {
                scope: REF,
                ..RETRY
            },
            Attempt {
                request: 99,
                ..RETRY
            },
            Attempt {
                content: SAMPLE.incoming,
                ..RETRY
            },
            Attempt {
                reply: Reply::Replayed(90),
                ..RETRY
            },
        ] {
            let mut frames = trace(LOCAL);
            frames[6].attempt = Some(attempt);
            assert_eq!(
                verify(&run(LOCAL, &frames)),
                Err(Error::Submission(ReconnectAndRetry))
            );
        }
        for (submissions, deliveries) in [(0, 1), (1, 0), (2, 1), (1, 2)] {
            let mut frames = trace(LOCAL);
            frames[9].submissions = submissions;
            frames[9].deliveries = deliveries;
            assert_eq!(
                verify(&run(LOCAL, &frames)),
                Err(Error::Counts(ReauthenticateAndRetry))
            );
        }
    }

    #[test]
    fn bounds_manifest_script_population_and_journal() {
        let mut frames = trace(LOCAL);
        let mut invalid = run(LOCAL, &frames);
        invalid.objects.delivered = invalid.objects.sent;
        assert_eq!(verify(&invalid), Err(Error::InvalidManifest));
        assert_eq!(
            verify(&run(LOCAL, &frames[..12])),
            Err(Error::IncompleteScript)
        );
        frames[4].classic.messages = &[SENT; 4];
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Population(ClassicSend, Source::Classic))
        );
        let mut frames = trace(LOCAL);
        let first = &mut frames[0];
        for view in [&mut first.server, &mut first.setjoin, &mut first.classic] {
            view.from = u64::MAX;
            view.through = u64::MAX;
        }
        assert_eq!(
            verify(&run(LOCAL, &frames)),
            Err(Error::Position(Receive, Source::Server))
        );
    }
}
