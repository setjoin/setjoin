//! A14 (#981) compares synthetic evidence from independent mailbox copies offline.

use setjoin_mailboxes::standard_client_mail::{
    compare, Client, Error, Failure, Field, Flags, Operation, Policy, PopAccess, Protocol, Record,
    Recovery, Run, Scenario, Scope, Value, View, MAX_CLIENTS,
};
use Operation::*;
use Protocol::{Imap, Pop3, SmtpSubmission};

const POLICY: Policy = Policy {
    scope: Scope {
        tenant: 3,
        user: 5,
        mailbox: 7,
        generation: 11,
    },
    imap: true,
    pop: PopAccess::AllowDelete,
    smtp_submission: true,
};

const VIEW: View = View {
    flags: Flags {
        seen: true,
        flagged: false,
        deleted: false,
    },
    folders_sha256: [3; 32],
    messages: 4,
    unseen: 1,
    sent_copies: 1,
    sent_message_sha256: [4; 32],
};

fn run(protocol: Protocol, operation: Operation, copy_id: u64) -> Run {
    Run {
        scenario: Scenario {
            scope: POLICY.scope,
            sample_id: 19,
            input_sha256: [1; 32],
            profile_sha256: [2; 32],
            protocol,
            operation,
        },
        copy_id,
        build_id: 100 + copy_id,
    }
}

fn pair(protocol: Protocol, operation: Operation, value: Value<'_>) -> [Record<'_>; 2] {
    [1, 2].map(|copy| Record {
        run: run(protocol, operation, copy),
        result: Ok(value),
    })
}

#[test]
fn protocol_support_precedes_account_switches() {
    let disabled = Policy {
        imap: false,
        pop: PopAccess::Disabled,
        smtp_submission: false,
        ..POLICY
    };
    let mailbox = &[Imap, Pop3][..];
    let imap_only = &[Imap][..];
    for (op, supported) in [
        (Subscription, imap_only),
        (ReadFlags, imap_only),
        (WriteFlags, imap_only),
        (Folders, imap_only),
        (Append, imap_only),
        (Reconnect, imap_only),
        (Status, mailbox),
        (Receive, mailbox),
        (DownloadAttachment, mailbox),
        (Delete, mailbox),
        (ReadBounce, mailbox),
        (Submit, &[SmtpSubmission][..]),
    ] {
        for protocol in [Imap, Pop3, SmtpSubmission] {
            let (enabled, blocked) = if supported.contains(&protocol) {
                (Ok(()), Err(Error::Disabled))
            } else {
                (Err(Error::Unsupported), Err(Error::Unsupported))
            };
            assert_eq!(
                POLICY.plan(POLICY.scope, protocol, op),
                enabled,
                "{protocol:?} {op:?}"
            );
            assert_eq!(
                disabled.plan(POLICY.scope, protocol, op),
                blocked,
                "{protocol:?} {op:?}"
            );
        }
    }
}

#[test]
fn submission_receipt_cannot_stand_in_for_mailbox_evidence() {
    let message = Value::Message(VIEW.sent_message_sha256);
    let attachment = Value::Attachment([5; 32]);
    let bounce = Value::Bounce([6; 32]);
    for (protocol, op, expected, wrong_kind) in [
        (SmtpSubmission, Submit, message, bounce),
        (Imap, Append, message, attachment),
        (Imap, Receive, message, bounce),
        (Pop3, Receive, message, attachment),
        (Imap, DownloadAttachment, attachment, message),
        (Pop3, DownloadAttachment, attachment, message),
        (Imap, ReadBounce, bounce, message),
        (Pop3, ReadBounce, bounce, message),
    ] {
        let [reference, mut candidate] = pair(protocol, op, expected);
        assert_eq!(compare(&POLICY, &reference, &candidate), Ok(()));
        candidate.result = Ok(wrong_kind);
        assert_eq!(
            compare(&POLICY, &reference, &candidate),
            Err(Error::InvalidEvidence)
        );
    }
    let [reference, mut candidate] = pair(Imap, Receive, message);
    candidate.run.scenario.protocol = Pop3;
    assert_eq!(
        compare(&POLICY, &reference, &candidate),
        Err(Error::DifferentScenario)
    );
}

#[test]
fn missing_digests_are_invalid_and_changed_digests_report_the_step() {
    for (protocol, op, value) in [
        (
            SmtpSubmission,
            Submit,
            Value::Message as fn([u8; 32]) -> Value<'static>,
        ),
        (Imap, Folders, Value::Folders),
        (Pop3, DownloadAttachment, Value::Attachment),
        (Imap, ReadBounce, Value::Bounce),
    ] {
        let [reference, mut candidate] = pair(protocol, op, value([1; 32]));
        candidate.result = Ok(value([0; 32]));
        assert_eq!(
            compare(&POLICY, &reference, &candidate),
            Err(Error::InvalidEvidence)
        );
        candidate.result = Ok(value([2; 32]));
        assert_eq!(
            compare(&POLICY, &reference, &candidate),
            Err(Error::Difference(op))
        );
    }
}

#[test]
fn pop_delete_requires_write_access_and_a_committed_update() {
    let read_only = Policy {
        pop: PopAccess::ReadOnly,
        ..POLICY
    };
    let expunged = Value::Expunged { remaining: 0 };
    let committed = Value::PopUpdate { remaining: 0 };
    let [imap, other] = pair(Imap, Delete, expunged);
    assert_eq!(compare(&read_only, &imap, &other), Ok(()));

    let [reference, mut candidate] = pair(Pop3, Delete, committed);
    assert_eq!(
        compare(&read_only, &reference, &candidate),
        Err(Error::DeleteForbidden)
    );
    assert_eq!(compare(&POLICY, &reference, &candidate), Ok(()));
    candidate.result = Ok(expunged);
    assert_eq!(
        compare(&POLICY, &reference, &candidate),
        Err(Error::InvalidEvidence)
    );
    candidate.result = Err(Failure::UnknownCommit);
    assert_eq!(
        compare(&POLICY, &reference, &candidate),
        Err(Error::RecoveryRequired(Recovery::ReconcileBeforeRetry))
    );
    candidate.result = Ok(Value::PopUpdate { remaining: 1 });
    assert_eq!(
        compare(&POLICY, &reference, &candidate),
        Err(Error::Difference(Delete))
    );
}

#[test]
fn status_distinguishes_zero_unseen_from_an_absent_count() {
    let read_only = Policy {
        pop: PopAccess::ReadOnly,
        ..POLICY
    };
    for messages in [0, 1, u32::MAX] {
        for (protocol, unseen) in [(Imap, Some(messages)), (Pop3, None)] {
            let [reference, mut candidate] =
                pair(protocol, Status, Value::Status { messages, unseen });
            assert_eq!(compare(&read_only, &reference, &candidate), Ok(()));
            candidate.result = Ok(Value::Status {
                messages,
                unseen: if protocol == Imap { None } else { Some(0) },
            });
            assert_eq!(
                compare(&read_only, &reference, &candidate),
                Err(Error::InvalidEvidence)
            );
        }
    }
    let [reference, candidate] = pair(
        Imap,
        Status,
        Value::Status {
            messages: 0,
            unseen: Some(1),
        },
    );
    assert_eq!(
        compare(&POLICY, &reference, &candidate),
        Err(Error::InvalidEvidence)
    );
}

#[test]
fn same_build_requires_distinct_copies_of_the_same_scenario() {
    let [reference, mut candidate] = pair(Imap, ReadFlags, Value::Flags(VIEW.flags));
    candidate.run.build_id = reference.run.build_id;
    assert_eq!(compare(&POLICY, &reference, &candidate), Ok(()));
    let mut reused = candidate;
    reused.run.copy_id = reference.run.copy_id;
    reused.run.build_id += 1;
    assert_eq!(
        compare(&POLICY, &reference, &reused),
        Err(Error::ReusedCopy)
    );

    let case = candidate.run.scenario;
    for scenario in [
        Scenario {
            operation: WriteFlags,
            ..case
        },
        Scenario {
            sample_id: 20,
            ..case
        },
        Scenario {
            input_sha256: [8; 32],
            ..case
        },
        Scenario {
            profile_sha256: [9; 32],
            ..case
        },
    ] {
        candidate.run.scenario = scenario;
        assert_eq!(
            compare(&POLICY, &reference, &candidate),
            Err(Error::DifferentScenario)
        );
    }
}

#[test]
fn invalid_or_stale_scope_takes_precedence_over_missing_evidence() {
    let [reference, mut candidate] = pair(Imap, Folders, Value::Folders(VIEW.folders_sha256));
    candidate.result = Err(Failure::MissingEvidence);
    let scope = POLICY.scope;
    for invalid in [
        Scope { tenant: 0, ..scope },
        Scope { user: -1, ..scope },
        Scope {
            mailbox: 0,
            ..scope
        },
        Scope {
            generation: -1,
            ..scope
        },
    ] {
        candidate.run.scenario.scope = invalid;
        assert_eq!(
            compare(&POLICY, &reference, &candidate),
            Err(Error::InvalidScope)
        );
    }
    candidate.run.scenario.scope = Scope {
        generation: scope.generation + 1,
        ..scope
    };
    assert_eq!(
        compare(&POLICY, &reference, &candidate),
        Err(Error::ScopeMismatch)
    );
}

#[test]
fn matching_failures_never_establish_a_successful_submission() {
    let [reference, mut candidate] = pair(
        SmtpSubmission,
        Submit,
        Value::Message(VIEW.sent_message_sha256),
    );
    for (failure, expected) in [
        (
            Failure::AuthenticationDenied,
            Error::RecoveryRequired(Recovery::Reauthenticate),
        ),
        (
            Failure::QuotaExceeded,
            Error::RecoveryRequired(Recovery::FreeSpaceAndRecheckQuota),
        ),
        (
            Failure::UnknownCommit,
            Error::RecoveryRequired(Recovery::ReconcileBeforeRetry),
        ),
        (Failure::MissingEvidence, Error::Pending),
    ] {
        candidate.result = Err(failure);
        assert_eq!(compare(&POLICY, &reference, &candidate), Err(expected));
        let failed = Record {
            result: Err(failure),
            ..reference
        };
        assert_eq!(compare(&POLICY, &failed, &candidate), Err(expected));
        let successful = Record {
            result: reference.result,
            ..candidate
        };
        assert_eq!(compare(&POLICY, &failed, &successful), Err(Error::Pending));
    }
}

fn roster(copy: u64, count: u64) -> Vec<Client> {
    (1..=count)
        .map(|id| Client {
            run: run(Imap, Reconnect, copy),
            id,
            previous_session: copy * 100 + 2 * id,
            current_session: copy * 100 + 2 * id + 1,
            view: VIEW,
        })
        .collect()
}

fn reconnect(reference: &[Client], candidate: &[Client]) -> Result<(), Error> {
    let [before, after] = [(1, reference), (2, candidate)].map(|(copy, clients)| Record {
        run: run(Imap, Reconnect, copy),
        result: Ok(Value::Reconnected(clients)),
    });
    compare(&POLICY, &before, &after)
}

#[test]
fn reconnect_bounds_apply_to_each_copy_and_slots_match_in_any_order() {
    assert_eq!(MAX_CLIENTS, 8);
    for count in 2..=8 {
        let reference = roster(1, count);
        let mut candidate = roster(2, count);
        candidate.reverse();
        assert_eq!(reconnect(&reference, &candidate), Ok(()));
        candidate[0].id = 9;
        assert_eq!(
            reconnect(&reference, &candidate),
            Err(Error::Difference(Reconnect))
        );
    }
    assert_eq!(
        reconnect(&roster(1, 2), &roster(2, 3)),
        Err(Error::Difference(Reconnect))
    );
    for count in [0, 1, 9] {
        assert_eq!(
            reconnect(&roster(1, count), &roster(2, 2)),
            Err(Error::InvalidEvidence)
        );
        assert_eq!(
            reconnect(&roster(1, 2), &roster(2, count)),
            Err(Error::InvalidEvidence)
        );
    }
}

#[test]
fn reconnect_checks_the_last_slot_against_all_earlier_sessions() {
    let reference = roster(1, 8);
    let mut candidate = roster(2, 8);
    let last = candidate[7];
    let mut sessions = vec![0];
    for client in &candidate[..7] {
        sessions.extend([client.previous_session, client.current_session]);
    }
    for session in sessions {
        for (previous_session, current_session) in [
            (session, last.current_session),
            (last.previous_session, session),
        ] {
            candidate[7] = Client {
                previous_session,
                current_session,
                ..last
            };
            assert_eq!(
                reconnect(&reference, &candidate),
                Err(Error::InvalidEvidence)
            );
        }
    }
    for invalid in [
        Client {
            id: candidate[0].id,
            ..last
        },
        Client {
            run: reference[7].run,
            ..last
        },
        Client {
            current_session: last.previous_session,
            ..last
        },
    ] {
        candidate[7] = invalid;
        assert_eq!(
            reconnect(&reference, &candidate),
            Err(Error::InvalidEvidence)
        );
    }
}

#[test]
fn reconnect_distinguishes_invalid_baselines_from_client_drift() {
    for (view, field) in [
        (
            View {
                unseen: VIEW.messages + 1,
                ..VIEW
            },
            Field::Counts,
        ),
        (
            View {
                folders_sha256: [0; 32],
                ..VIEW
            },
            Field::Folders,
        ),
        (
            View {
                sent_copies: 0,
                ..VIEW
            },
            Field::SentCopies,
        ),
        (
            View {
                sent_copies: 2,
                ..VIEW
            },
            Field::SentCopies,
        ),
        (
            View {
                sent_message_sha256: [0; 32],
                ..VIEW
            },
            Field::SentCopies,
        ),
    ] {
        let mut reference = roster(1, 2);
        let mut candidate = roster(2, 2);
        candidate[1].view = view;
        assert_eq!(
            reconnect(&reference, &candidate),
            Err(Error::ClientDrift {
                copy: 2,
                client: 2,
                field
            })
        );
        reference[0].view = view;
        assert_eq!(
            reconnect(&reference, &candidate),
            Err(Error::InvalidEvidence)
        );
    }
    let mut reference = roster(1, 2);
    reference[1].view.flags.deleted = true;
    assert_eq!(
        reconnect(&reference, &roster(2, 2)),
        Err(Error::ClientDrift {
            copy: 1,
            client: 2,
            field: Field::Flags
        })
    );
}
