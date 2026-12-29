//! A14 offline checks for one normalized synthetic operation at a time.
//! The caller supplies independently captured, redacted evidence and effective
//! policy. A local match cannot establish delivery or Outlook Classic parity.
#![forbid(unsafe_code)]

pub type Sha256 = [u8; 32];
pub const MAX_CLIENTS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: i64,
    pub user: i64,
    pub mailbox: i64,
    pub generation: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PopAccess {
    Disabled,
    ReadOnly,
    AllowDelete,
}

/// Effective settings for this account. POP access is a scenario input,
/// independent of whether a POP listener exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub scope: Scope,
    pub imap: bool,
    pub pop: PopAccess,
    pub smtp_submission: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Imap,
    Pop3,
    SmtpSubmission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Subscription,
    ReadFlags,
    WriteFlags,
    Folders,
    Status,
    Receive,
    DownloadAttachment,
    Delete,
    ReadBounce,
    Append,
    Submit,
    Reconnect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    ScopeMismatch,
    Unsupported,
    Disabled,
    DeleteForbidden,
    InvalidEvidence,
    DifferentScenario,
    ReusedCopy,
    Pending,
    RecoveryRequired(Recovery),
    Difference(Operation),
    ClientDrift {
        copy: u64,
        client: u64,
        field: Field,
    },
}

impl Policy {
    /// Check intrinsic support separately from administrator restrictions.
    /// This never grants permission to issue a command.
    pub fn plan(&self, scope: Scope, protocol: Protocol, op: Operation) -> Result<(), Error> {
        if scope.tenant <= 0 || scope.user <= 0 || scope.mailbox <= 0 || scope.generation <= 0 {
            return Err(Error::InvalidScope);
        }
        if scope != self.scope {
            return Err(Error::ScopeMismatch);
        }

        use Operation::*;
        let supported = match op {
            Status | Receive | DownloadAttachment | Delete | ReadBounce => {
                matches!(protocol, Protocol::Imap | Protocol::Pop3)
            }
            Subscription | ReadFlags | WriteFlags | Folders | Append | Reconnect => {
                protocol == Protocol::Imap
            }
            Submit => protocol == Protocol::SmtpSubmission,
        };
        if !supported {
            return Err(Error::Unsupported);
        }
        match protocol {
            Protocol::Imap if !self.imap => Err(Error::Disabled),
            Protocol::SmtpSubmission if !self.smtp_submission => Err(Error::Disabled),
            Protocol::Pop3 if self.pop == PopAccess::Disabled => Err(Error::Disabled),
            Protocol::Pop3 if op == Delete && self.pop == PopAccess::ReadOnly => {
                Err(Error::DeleteForbidden)
            }
            _ => Ok(()),
        }
    }
}

/// One logical checkpoint. The profile covers role, language, region,
/// configuration and the ordered synthetic steps, excluding build and copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scenario {
    pub scope: Scope,
    pub sample_id: u64,
    pub input_sha256: Sha256,
    pub profile_sha256: Sha256,
    pub protocol: Protocol,
    pub operation: Operation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Run {
    pub scenario: Scenario,
    pub copy_id: u64,
    pub build_id: u64,
}

impl Run {
    fn validate(self, policy: &Policy) -> Result<(), Error> {
        let case = self.scenario;
        policy.plan(case.scope, case.protocol, case.operation)?;
        if self.copy_id == 0
            || self.build_id == 0
            || case.sample_id == 0
            || case.input_sha256 == [0; 32]
            || case.profile_sha256 == [0; 32]
        {
            return Err(Error::InvalidEvidence);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flags {
    pub seen: bool,
    pub flagged: bool,
    pub deleted: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    AuthenticationDenied,
    QuotaExceeded,
    UnknownCommit,
    MissingEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    Reauthenticate,
    FreeSpaceAndRecheckQuota,
    ReconcileBeforeRetry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value<'a> {
    Subscribed(bool),
    Flags(Flags),
    /// Canonical folder paths, membership and subscriptions.
    Folders(Sha256),
    Status {
        messages: u32,
        unseen: Option<u32>,
    },
    /// Normalized message including attachment manifest for receive/append/submit.
    Message(Sha256),
    Attachment(Sha256),
    Expunged {
        remaining: u32,
    },
    /// DELE alone is provisional. Count the survivors after a successful QUIT.
    PopUpdate {
        remaining: u32,
    },
    /// Normalized delivery failure for this sample, read from the mailbox.
    Bounce(Sha256),
    Reconnected(&'a [Client]),
}

#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub run: Run,
    pub result: Result<Value<'a>, Failure>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub flags: Flags,
    pub folders_sha256: Sha256,
    pub messages: u32,
    pub unseen: u32,
    /// The reconnect fixture has one accepted owner submission.
    pub sent_copies: u32,
    pub sent_message_sha256: Sha256,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Client {
    pub run: Run,
    /// Stable synthetic client slot across the two copies.
    pub id: u64,
    /// Run-wide session identifiers, captured on either side of the disconnect.
    pub previous_session: u64,
    pub current_session: u64,
    pub view: View,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    Flags,
    Folders,
    Counts,
    SentCopies,
}

fn check_clients(run: Run, clients: &[Client], expected: View) -> Result<(), Error> {
    if !(2..=MAX_CLIENTS).contains(&clients.len()) {
        return Err(Error::InvalidEvidence);
    }
    for (index, client) in clients.iter().enumerate() {
        if client.run.scenario.scope != run.scenario.scope {
            return Err(Error::ScopeMismatch);
        }
        if client.run != run
            || client.id == 0
            || client.previous_session == 0
            || client.current_session == 0
            || client.previous_session == client.current_session
            || clients.iter().take(index).any(|other| {
                let sessions = [other.previous_session, other.current_session];
                other.id == client.id
                    || sessions.contains(&client.previous_session)
                    || sessions.contains(&client.current_session)
            })
        {
            return Err(Error::InvalidEvidence);
        }
        let view = client.view;
        let field = if view.flags != expected.flags {
            Field::Flags
        } else if view.folders_sha256 != expected.folders_sha256 {
            Field::Folders
        } else if view.messages != expected.messages || view.unseen != expected.unseen {
            Field::Counts
        } else if view.sent_copies != 1 || view.sent_message_sha256 != expected.sent_message_sha256
        {
            Field::SentCopies
        } else {
            continue;
        };
        return Err(Error::ClientDrift {
            copy: run.copy_id,
            client: client.id,
            field,
        });
    }
    Ok(())
}

fn validate_value(case: Scenario, value: Value<'_>) -> Result<(), Error> {
    use Operation::*;
    let valid = match (case.operation, value) {
        (Subscription, Value::Subscribed(_))
        | (ReadFlags | WriteFlags, Value::Flags(_))
        | (Reconnect, Value::Reconnected(_)) => true,
        (Delete, Value::Expunged { .. }) => case.protocol == Protocol::Imap,
        (Delete, Value::PopUpdate { .. }) => case.protocol == Protocol::Pop3,
        (Status, Value::Status { messages, unseen }) => match case.protocol {
            Protocol::Imap => unseen.is_some_and(|count| count <= messages),
            Protocol::Pop3 => unseen.is_none(),
            Protocol::SmtpSubmission => false,
        },
        (Receive | Append | Submit, Value::Message(hash))
        | (DownloadAttachment, Value::Attachment(hash))
        | (Folders, Value::Folders(hash))
        | (ReadBounce, Value::Bounce(hash)) => hash != [0; 32],
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidEvidence)
    }
}

/// Compare one step. Missing evidence stays pending. A failed operation never
/// matches, even if both sides report the same failure. No automatic resend.
pub fn compare(
    policy: &Policy,
    reference: &Record<'_>,
    candidate: &Record<'_>,
) -> Result<(), Error> {
    candidate.run.validate(policy)?;
    let case = reference.run.scenario;
    if case != candidate.run.scenario {
        reference.run.validate(policy)?;
        return Err(Error::DifferentScenario);
    }
    // For the same scenario, reference metadata cannot clear a recovery obligation.
    if reference.run.copy_id == candidate.run.copy_id
        && matches!(candidate.result, Ok(_) | Err(Failure::MissingEvidence))
    {
        return Err(Error::ReusedCopy);
    }
    let actual = candidate.result.map_err(|failure| {
        let recovery = match failure {
            Failure::AuthenticationDenied => Recovery::Reauthenticate,
            Failure::QuotaExceeded => Recovery::FreeSpaceAndRecheckQuota,
            Failure::UnknownCommit => Recovery::ReconcileBeforeRetry,
            Failure::MissingEvidence => return Error::Pending,
        };
        Error::RecoveryRequired(recovery)
    })?;
    reference.run.validate(policy)?;
    let expected = reference.result.map_err(|_| Error::Pending)?;
    validate_value(case, expected)?;
    validate_value(case, actual)?;

    if let (Value::Reconnected(before), Value::Reconnected(after)) = (expected, actual) {
        let view = before.first().ok_or(Error::InvalidEvidence)?.view;
        if view.unseen > view.messages
            || view.folders_sha256 == [0; 32]
            || view.sent_message_sha256 == [0; 32]
            || view.sent_copies != 1
        {
            return Err(Error::InvalidEvidence);
        }
        check_clients(reference.run, before, view)?;
        check_clients(candidate.run, after, view)?;
        if before.len() != after.len()
            || before
                .iter()
                .any(|slot| !after.iter().any(|client| client.id == slot.id))
        {
            return Err(Error::Difference(case.operation));
        }
    } else if expected != actual {
        return Err(Error::Difference(case.operation));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;
    use Protocol::*;

    const SCOPE: Scope = Scope {
        tenant: 11,
        user: 22,
        mailbox: 33,
        generation: 44,
    };
    const POLICY: Policy = Policy {
        scope: SCOPE,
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
        messages: 2,
        unseen: 1,
        sent_copies: 1,
        sent_message_sha256: [4; 32],
    };

    fn run(protocol: Protocol, operation: Operation, copy_id: u64) -> Run {
        Run {
            scenario: Scenario {
                scope: SCOPE,
                sample_id: 1,
                input_sha256: [1; 32],
                profile_sha256: [2; 32],
                protocol,
                operation,
            },
            copy_id,
            build_id: copy_id,
        }
    }

    fn pair(protocol: Protocol, op: Operation, value: Value<'_>) -> [Record<'_>; 2] {
        [1, 2].map(|id| Record {
            run: run(protocol, op, id),
            result: Ok(value),
        })
    }

    #[test]
    fn separates_protocol_capabilities_and_switches() {
        for op in [
            Subscription,
            ReadFlags,
            WriteFlags,
            Folders,
            Append,
            Reconnect,
        ] {
            assert_eq!(POLICY.plan(SCOPE, Imap, op), Ok(()));
            assert_eq!(POLICY.plan(SCOPE, Pop3, op), Err(Error::Unsupported));
            assert_eq!(
                POLICY.plan(SCOPE, SmtpSubmission, op),
                Err(Error::Unsupported)
            );
        }
        for op in [Receive, DownloadAttachment, Status, Delete, ReadBounce] {
            assert_eq!(POLICY.plan(SCOPE, Imap, op), Ok(()));
            assert_eq!(POLICY.plan(SCOPE, Pop3, op), Ok(()));
            assert_eq!(
                POLICY.plan(SCOPE, SmtpSubmission, op),
                Err(Error::Unsupported)
            );
        }
        for protocol in [Imap, Pop3] {
            assert_eq!(
                POLICY.plan(SCOPE, protocol, Submit),
                Err(Error::Unsupported)
            );
        }
        let pop_only = Policy {
            imap: false,
            smtp_submission: false,
            pop: PopAccess::ReadOnly,
            ..POLICY
        };
        assert_eq!(pop_only.plan(SCOPE, Imap, Receive), Err(Error::Disabled));
        assert_eq!(
            pop_only.plan(SCOPE, SmtpSubmission, Submit),
            Err(Error::Disabled)
        );
        assert_eq!(pop_only.plan(SCOPE, Pop3, Receive), Ok(()));
        assert_eq!(
            pop_only.plan(SCOPE, Pop3, Delete),
            Err(Error::DeleteForbidden)
        );

        let no_pop = Policy {
            pop: PopAccess::Disabled,
            ..POLICY
        };
        assert_eq!(no_pop.plan(SCOPE, Imap, Delete), Ok(()));
        assert_eq!(no_pop.plan(SCOPE, SmtpSubmission, Submit), Ok(()));
        let [reference, actual] = pair(Pop3, Receive, Value::Message([5; 32]));
        assert_eq!(compare(&no_pop, &reference, &actual), Err(Error::Disabled));
    }

    #[test]
    fn binds_evidence_to_scope_profile_sample_step_and_independent_copy() {
        let [reference, actual] = pair(Imap, ReadFlags, Value::Flags(VIEW.flags));
        assert_eq!(
            compare(&POLICY, &reference, &reference),
            Err(Error::ReusedCopy)
        );
        for scope in [
            Scope {
                tenant: 10,
                ..SCOPE
            },
            Scope { user: 21, ..SCOPE },
            Scope {
                mailbox: 32,
                ..SCOPE
            },
            Scope {
                generation: 43,
                ..SCOPE
            },
        ] {
            let mut other = actual;
            other.run.scenario.scope = scope;
            assert_eq!(
                compare(&POLICY, &reference, &other),
                Err(Error::ScopeMismatch)
            );
        }
        let case = actual.run.scenario;
        for scenario in [
            Scenario {
                operation: WriteFlags,
                ..case
            },
            Scenario {
                sample_id: 2,
                ..case
            },
            Scenario {
                input_sha256: [6; 32],
                ..case
            },
            Scenario {
                profile_sha256: [6; 32],
                ..case
            },
        ] {
            let mut other = actual;
            other.run.scenario = scenario;
            assert_eq!(
                compare(&POLICY, &reference, &other),
                Err(Error::DifferentScenario)
            );
        }
        let mut invalid = actual;
        invalid.run.build_id = 0;
        assert_eq!(
            compare(&POLICY, &reference, &invalid),
            Err(Error::InvalidEvidence)
        );
        invalid = actual;
        invalid.run.scenario.scope.tenant = -1;
        assert_eq!(
            compare(&POLICY, &reference, &invalid),
            Err(Error::InvalidScope)
        );
        invalid = actual;
        invalid.run.scenario.input_sha256 = [0; 32];
        assert_eq!(
            compare(&POLICY, &reference, &invalid),
            Err(Error::InvalidEvidence)
        );
    }

    #[test]
    fn checks_values_and_rejects_impossible_results_even_when_identical() {
        for (protocol, op, expected, changed) in [
            (
                Imap,
                Subscription,
                Value::Subscribed(true),
                Value::Subscribed(false),
            ),
            (
                Imap,
                Folders,
                Value::Folders([2; 32]),
                Value::Folders([3; 32]),
            ),
            (
                Imap,
                WriteFlags,
                Value::Flags(VIEW.flags),
                Value::Flags(Flags {
                    seen: false,
                    ..VIEW.flags
                }),
            ),
            (
                Imap,
                Delete,
                Value::Expunged { remaining: 0 },
                Value::Expunged { remaining: 1 },
            ),
            (
                Pop3,
                Delete,
                Value::PopUpdate { remaining: 0 },
                Value::PopUpdate { remaining: 1 },
            ),
            (
                Pop3,
                Status,
                Value::Status {
                    messages: 2,
                    unseen: None,
                },
                Value::Status {
                    messages: 3,
                    unseen: None,
                },
            ),
            (
                Pop3,
                Receive,
                Value::Message([2; 32]),
                Value::Message([3; 32]),
            ),
            (
                Imap,
                DownloadAttachment,
                Value::Attachment([2; 32]),
                Value::Attachment([3; 32]),
            ),
            (
                Pop3,
                ReadBounce,
                Value::Bounce([2; 32]),
                Value::Bounce([3; 32]),
            ),
            (
                SmtpSubmission,
                Submit,
                Value::Message([2; 32]),
                Value::Message([3; 32]),
            ),
        ] {
            let [reference, mut actual] = pair(protocol, op, expected);
            assert_eq!(compare(&POLICY, &reference, &actual), Ok(()));
            actual.result = Ok(changed);
            assert_eq!(
                compare(&POLICY, &reference, &actual),
                Err(Error::Difference(op))
            );
        }
        for (protocol, op, value) in [
            (
                Imap,
                Status,
                Value::Status {
                    messages: 1,
                    unseen: Some(2),
                },
            ),
            (
                Pop3,
                Status,
                Value::Status {
                    messages: 1,
                    unseen: Some(0),
                },
            ),
            (Pop3, Delete, Value::Expunged { remaining: 0 }),
            (Imap, Delete, Value::PopUpdate { remaining: 0 }),
            (Imap, Receive, Value::Message([0; 32])),
            (SmtpSubmission, Submit, Value::Bounce([3; 32])),
        ] {
            let [reference, actual] = pair(protocol, op, value);
            assert_eq!(
                compare(&POLICY, &reference, &actual),
                Err(Error::InvalidEvidence)
            );
        }
    }

    #[test]
    fn malformed_reference_cannot_mask_an_uncertain_submission() {
        let [mut reference, mut actual] = pair(SmtpSubmission, Submit, Value::Message([3; 32]));
        reference.result = Ok(Value::Message([0; 32]));
        assert_eq!(
            compare(&POLICY, &reference, &actual),
            Err(Error::InvalidEvidence)
        );
        actual.result = Err(Failure::UnknownCommit);
        assert_eq!(
            compare(&POLICY, &reference, &actual),
            Err(Error::RecoveryRequired(Recovery::ReconcileBeforeRetry))
        );
    }

    #[test]
    fn missing_reference_ids_cannot_mask_an_uncertain_submission() {
        let [reference, actual] = pair(SmtpSubmission, Submit, Value::Message([3; 32]));
        for (copy_id, build_id) in [(0, 1), (1, 0)] {
            let mut incomplete = reference;
            incomplete.run.copy_id = copy_id;
            incomplete.run.build_id = build_id;
            assert_eq!(
                compare(&POLICY, &incomplete, &actual),
                Err(Error::InvalidEvidence)
            );
            let mut uncertain = actual;
            uncertain.result = Err(Failure::UnknownCommit);
            assert_eq!(
                compare(&POLICY, &incomplete, &uncertain),
                Err(Error::RecoveryRequired(Recovery::ReconcileBeforeRetry))
            );
            uncertain.run.scenario.scope.tenant += 1;
            assert_eq!(
                compare(&POLICY, &incomplete, &uncertain),
                Err(Error::ScopeMismatch)
            );
        }
    }

    #[test]
    fn reused_copy_cannot_mask_an_uncertain_submission() {
        let [mut reference, mut actual] = pair(SmtpSubmission, Submit, Value::Message([3; 32]));
        reference.run.copy_id = actual.run.copy_id;
        actual.result = Err(Failure::UnknownCommit);
        assert_eq!(
            compare(&POLICY, &reference, &actual),
            Err(Error::RecoveryRequired(Recovery::ReconcileBeforeRetry))
        );
        for result in [reference.result, Err(Failure::MissingEvidence)] {
            actual.result = result;
            assert_eq!(
                compare(&POLICY, &reference, &actual),
                Err(Error::ReusedCopy)
            );
        }
    }

    #[test]
    fn failed_reference_cannot_mask_an_uncertain_submission() {
        let [mut reference, mut actual] = pair(SmtpSubmission, Submit, Value::Message([3; 32]));
        actual.result = Err(Failure::UnknownCommit);
        for failure in [Failure::UnknownCommit, Failure::MissingEvidence] {
            reference.result = Err(failure);
            assert_eq!(
                compare(&POLICY, &reference, &actual),
                Err(Error::RecoveryRequired(Recovery::ReconcileBeforeRetry))
            );
        }
        actual.result = Err(Failure::MissingEvidence);
        assert_eq!(compare(&POLICY, &reference, &actual), Err(Error::Pending));
    }

    #[test]
    fn failure_requires_recovery_and_fresh_success_evidence() {
        let [reference, mut actual] = pair(SmtpSubmission, Submit, Value::Message([3; 32]));
        for (failure, action) in [
            (Failure::AuthenticationDenied, Recovery::Reauthenticate),
            (Failure::QuotaExceeded, Recovery::FreeSpaceAndRecheckQuota),
            (Failure::UnknownCommit, Recovery::ReconcileBeforeRetry),
        ] {
            actual.result = Err(failure);
            assert_eq!(
                compare(&POLICY, &reference, &actual),
                Err(Error::RecoveryRequired(action))
            );
            assert_eq!(compare(&POLICY, &actual, &reference), Err(Error::Pending));
        }
        actual.result = Err(Failure::MissingEvidence);
        assert_eq!(compare(&POLICY, &reference, &actual), Err(Error::Pending));
        actual.result = Ok(Value::Message([3; 32]));
        assert_eq!(compare(&POLICY, &reference, &actual), Ok(()));
    }

    fn clients(copy: u64) -> [Client; 2] {
        [(1, 10, 20), (2, 30, 40)].map(|(id, previous_session, current_session)| Client {
            run: run(Imap, Reconnect, copy),
            id,
            previous_session,
            current_session,
            view: VIEW,
        })
    }

    fn reconnect(reference: &[Client], actual: &[Client]) -> Result<(), Error> {
        let record = |copy, result| Record {
            run: run(Imap, Reconnect, copy),
            result: Ok(result),
        };
        compare(
            &POLICY,
            &record(1, Value::Reconnected(reference)),
            &record(2, Value::Reconnected(actual)),
        )
    }

    #[test]
    fn reconnect_compares_each_client_to_reference_even_if_both_are_stale() {
        let [first, second] = clients(2);
        assert_eq!(reconnect(&clients(1), &[second, first]), Ok(()));
        for (view, field) in [
            (
                View {
                    flags: Flags {
                        flagged: true,
                        ..VIEW.flags
                    },
                    ..VIEW
                },
                Field::Flags,
            ),
            (
                View {
                    folders_sha256: [8; 32],
                    ..VIEW
                },
                Field::Folders,
            ),
            (View { unseen: 0, ..VIEW }, Field::Counts),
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
                    sent_message_sha256: [8; 32],
                    ..VIEW
                },
                Field::SentCopies,
            ),
        ] {
            let stale = Client { view, ..second };
            assert_eq!(
                reconnect(&clients(1), &[first, stale]),
                Err(Error::ClientDrift {
                    copy: 2,
                    client: 2,
                    field
                })
            );
            assert_eq!(
                reconnect(&clients(1), &[Client { view, ..first }, stale]),
                Err(Error::ClientDrift {
                    copy: 2,
                    client: 1,
                    field
                })
            );
        }
    }

    #[test]
    fn reconnect_requires_bounded_distinct_scoped_clients_and_new_sessions() {
        let [first, second] = clients(2);
        let reference = clients(1);
        for invalid in [
            first,
            Client {
                current_session: second.previous_session,
                ..second
            },
            Client {
                previous_session: first.current_session,
                ..second
            },
            Client {
                run: run(Imap, Reconnect, 1),
                ..second
            },
        ] {
            assert_eq!(
                reconnect(&reference, &[first, invalid]),
                Err(Error::InvalidEvidence)
            );
        }
        assert_eq!(reconnect(&reference, &[first]), Err(Error::InvalidEvidence));
        assert_eq!(
            reconnect(&reference, &[first, Client { id: 3, ..second }]),
            Err(Error::Difference(Reconnect))
        );
        let mut other = second;
        other.run.scenario.scope.tenant = 7;
        assert_eq!(
            reconnect(&reference, &[first, other]),
            Err(Error::ScopeMismatch)
        );
    }

    #[test]
    fn reconnect_enforces_the_limit_even_when_all_clients_agree() {
        fn roster<const N: usize>(copy: u64) -> [Client; N] {
            std::array::from_fn(|index| Client {
                run: run(Imap, Reconnect, copy),
                id: index as u64 + 1,
                previous_session: index as u64 + 10,
                current_session: index as u64 + 20,
                view: VIEW,
            })
        }
        let reference = roster::<{ MAX_CLIENTS + 1 }>(1);
        let actual = roster::<{ MAX_CLIENTS + 1 }>(2);
        let allowed_reference = roster::<MAX_CLIENTS>(1);
        let allowed_actual = roster::<MAX_CLIENTS>(2);
        assert_eq!(reconnect(&allowed_reference, &allowed_actual), Ok(()));
        assert_eq!(reconnect(&reference, &actual), Err(Error::InvalidEvidence));
        assert_eq!(
            reconnect(&allowed_reference, &actual),
            Err(Error::InvalidEvidence)
        );
    }
}
