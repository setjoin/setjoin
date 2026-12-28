//! I14 (#1157) exercises synthetic extension handoffs and exit evidence in memory.
//! No host is launched, no save is issued and no native parity is inferred.

use setjoin_contracts::ids::{ActorId, Digest, Generation, NodeId, OperationId, SpaceId};
use setjoin_office::{
    com_vsto_boundary as windows, native_macro_replay as replay, office_js_caps as caps,
    office_js_sample::{
        Action, Calls, Comparison, Error, Event, Host, Live, LocalResult, Receipt, Run, Sample,
        Snapshot, Source, State, Target, Trace,
    },
    version_relay::File,
};
use sha2::{Digest as _, Sha256};

const PACKAGE: caps::Original<'static> = caps::Original {
    id: "example.review",
    source: "https://extensions.example.org/review",
    version: "1.2",
    sha256: Digest([1; 32]),
};
const REVIEW: caps::Entry<'static> = caps::Entry::Command("Review");
const EVENT: caps::Entry<'static> = caps::Entry::LifecycleHook("SelectionChanged");

fn scope(host: caps::Host) -> caps::Scope<'static> {
    caps::Scope {
        tenant_id: 7,
        account: ActorId::new(11).expect("reviewer"),
        generation: Generation(3),
        original: PACKAGE,
        target: caps::Target {
            host,
            build: "16.1",
        },
    }
}

fn grant(scope: caps::Scope<'static>) -> caps::Access<'static> {
    caps::Access::Granted {
        scope,
        permissions: &["EditSelection"],
    }
}

fn open(scope: caps::Scope<'static>) -> caps::Session<'static> {
    let manifest = caps::Manifest {
        kind: "office-js",
        original: PACKAGE,
        host: scope.target.host,
        min_host_version: "16.0",
        required: caps::Capabilities {
            commands: &["Review"],
            lifecycle_hooks: &["SelectionChanged"],
            permissions: &["EditSelection"],
            ..Default::default()
        },
    };
    let profile = caps::Profile {
        target: scope.target,
        verified: caps::Capabilities {
            commands: &["Review", "Export"],
            lifecycle_hooks: &["SelectionChanged"],
            permissions: &["EditSelection"],
            ..Default::default()
        },
    };
    caps::inspect(scope, manifest, Some(profile))
        .expect("decoded original")
        .approve(grant(scope))
        .expect("independent host approval")
}

#[test]
fn a_handoff_requires_new_handles_even_for_the_same_package_and_build() {
    let word = scope(caps::Host::Word);
    for host in [
        caps::Host::Excel,
        caps::Host::PowerPoint,
        caps::Host::Outlook,
    ] {
        let destination = scope(host);
        let mut source = open(word);
        let mut next = open(destination);
        let queued = source.begin(grant(word), EVENT).expect("Word event");
        let local = next.begin(grant(destination), EVENT).expect("local event");

        assert_eq!(
            next.recheck(grant(destination), &queued),
            Err(caps::Error::Closed)
        );
        assert_eq!(source.recheck(grant(word), &queued), Ok(()));
        assert_eq!(
            source.refresh(grant(destination)),
            Err(caps::Error::WrongScope)
        );
        assert!(queued.is_closed());
        assert_eq!(source.refresh(grant(word)), Err(caps::Error::Closed));
        assert_eq!(next.recheck(grant(destination), &local), Ok(()));
        drop(next);
        assert!(local.is_closed());
    }
}

#[test]
fn exit_cancels_commands_and_queued_events_across_every_open_host() {
    for (exit, reason) in [
        (caps::Access::Revoked, caps::Error::Revoked),
        (caps::Access::Disabled, caps::Error::Disabled),
        (caps::Access::Uninstalled, caps::Error::Uninstalled),
    ] {
        let sessions = [
            caps::Host::Word,
            caps::Host::Excel,
            caps::Host::PowerPoint,
            caps::Host::Outlook,
        ]
        .map(|host| {
            let pin = scope(host);
            let mut session = open(pin);
            let command = session.begin(grant(pin), REVIEW).expect("command");
            let event = session.begin(grant(pin), EVENT).expect("queued event");
            (pin, session, command, event)
        });

        // The shell must deliver the policy change to each independent session.
        for (pin, mut session, command, event) in sessions {
            assert_eq!(session.recheck(exit, &event), Err(reason));
            assert!(command.is_closed() && event.is_closed());
            assert_eq!(session.refresh(grant(pin)), Err(caps::Error::Closed));

            let renewed = caps::Scope {
                generation: Generation(4),
                ..pin
            };
            let mut replacement = open(renewed);
            assert_eq!(
                replacement.recheck(grant(renewed), &event),
                Err(caps::Error::Closed)
            );
            let fresh = replacement.begin(grant(renewed), EVENT).expect("new event");
            assert_eq!(replacement.recheck(grant(renewed), &fresh), Ok(()));
        }
    }
}

const CALLS: Calls = Calls {
    read: Digest([2; 32]),
    edited: Digest([3; 32]),
    callbacks: Digest([4; 32]),
};
const BASE: Snapshot = Snapshot {
    revision: 8,
    file_sha256: Digest([5; 32]),
};
const CHILD: Snapshot = Snapshot {
    revision: 9,
    file_sha256: Digest([6; 32]),
};

fn word_copies(pin: caps::Scope<'static>) -> (Run<'static>, Run<'static>) {
    let reference = Run {
        sample: Sample {
            source: Source::ApprovedIsolatedOriginal,
            add_in: pin.original.id,
            add_in_version: pin.original.version,
            package_sha256: pin.original.sha256,
            host: Host::Word,
            target: Target::WordRange { start: 2, end: 9 },
            sample_id: "review-selection",
            input_sha256: BASE.file_sha256,
            steps_sha256: Digest([7; 32]),
            role: "editor",
            language: "en",
            region: "US",
            settings_sha256: Digest([8; 32]),
        },
        build: "16.0",
        file: File {
            tenant_id: pin.tenant_id,
            space: SpaceId::new(12).expect("space"),
            node: NodeId::new(13).expect("reference copy"),
        },
        actor: pin.account,
        operation: OperationId([1; 16]),
        base_revision: BASE.revision,
        permission_epoch: 21,
    };
    let candidate = Run {
        build: pin.target.build,
        file: File {
            node: NodeId::new(14).expect("candidate copy"),
            ..reference.file
        },
        operation: OperationId([2; 16]),
        ..reference
    };
    (reference, candidate)
}

fn events(run: &Run<'_>) -> [Event; 4] {
    [
        Event::Selected(run.sample.target),
        Event::Read(CALLS.read),
        Event::Edited(CALLS.edited),
        Event::Triggered(run.sample.host, CALLS.callbacks),
    ]
}

fn live_base<'a>(run: &'a Run<'a>) -> Live<'a> {
    Live {
        run,
        permission_epoch: run.permission_epoch,
        can_read_write: true,
        head: BASE,
    }
}

fn committed(run: &Run<'_>, reopened: Snapshot) -> Receipt {
    Receipt::Committed {
        operation: run.operation,
        saved: CHILD,
        reopened,
        target: run.sample.target,
        value: CALLS.edited,
    }
}

#[test]
fn revocation_during_an_unknown_save_fences_retries_and_late_receipts() {
    let word = scope(caps::Host::Word);
    let mut session = open(word);
    let edit = session.begin(grant(word), REVIEW).expect("edit command");
    let (reference, run) = word_copies(word);
    let mut comparison = Comparison::new(reference, run).expect("isolated copies");
    let mut live = live_base(&run);
    let trace = Trace {
        run: &run,
        events: &events(&run),
    };
    assert_eq!(session.recheck(grant(word), &edit), Ok(()));
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::PlanOnce));
    assert_eq!(
        comparison.settle(&live, &trace, Receipt::Unknown),
        Ok(State::Reserved(CALLS))
    );
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::AwaitReceipt));

    assert_eq!(
        session.refresh(caps::Access::Revoked),
        Err(caps::Error::Revoked)
    );
    assert!(edit.is_closed());
    // File authority is resolved independently, including after a regrant.
    for (allowed, epoch) in [
        (false, run.permission_epoch),
        (true, run.permission_epoch + 1),
    ] {
        live.can_read_write = allowed;
        live.permission_epoch = epoch;
        live.head = BASE;
        assert_eq!(comparison.prepare(&live, &trace), Err(Error::Denied));
        live.head = CHILD;
        assert_eq!(
            comparison.settle(&live, &trace, committed(&run, CHILD)),
            Err(Error::Denied)
        );
        let review = comparison.review();
        assert_eq!(review.candidate.state, State::Reserved(CALLS));
        assert_eq!(review.reference.state, State::Fresh);
        assert_eq!(review.local, LocalResult::Pending);
    }
}

#[test]
fn a_pending_save_only_accepts_its_own_host_trace_operation_and_reopen() {
    let (reference, run) = word_copies(scope(caps::Host::Word));
    let mut comparison = Comparison::new(reference, run).expect("isolated copies");
    let mut live = live_base(&run);
    let trace = Trace {
        run: &run,
        events: &events(&run),
    };
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::PlanOnce));
    live.head = CHILD;
    let slides = Run {
        sample: Sample {
            host: Host::PowerPoint,
            target: Target::SlideObject { slide: 1, shape: 2 },
            ..run.sample
        },
        ..run
    };
    let foreign = Trace {
        run: &slides,
        events: &events(&slides),
    };
    assert_eq!(
        comparison.settle(&live, &foreign, committed(&slides, CHILD)),
        Err(Error::ScopeMismatch)
    );
    let mut changed = events(&run);
    changed[3] = Event::Triggered(Host::Word, Digest([9; 32]));
    let altered = Trace {
        run: &run,
        events: &changed,
    };
    assert_eq!(
        comparison.settle(&live, &altered, committed(&run, CHILD)),
        Err(Error::ReplayMismatch)
    );
    for receipt in [committed(&reference, CHILD), committed(&run, BASE)] {
        assert_eq!(
            comparison.settle(&live, &trace, receipt),
            Err(Error::InvalidReceipt)
        );
    }
    assert_eq!(comparison.review().candidate.state, State::Reserved(CALLS));
    assert_eq!(
        comparison.settle(&live, &trace, committed(&run, CHILD)),
        Ok(State::Saved(CALLS, CHILD))
    );
    assert_eq!(comparison.prepare(&live, &trace), Ok(Action::Replay(CHILD)));
    assert_eq!(comparison.review().local, LocalResult::Pending);

    // A failed receipt for the other copy closes only its own reservation.
    let original = live_base(&reference);
    let original_trace = Trace {
        run: &reference,
        events: &events(&reference),
    };
    assert_eq!(
        comparison.prepare(&original, &original_trace),
        Ok(Action::PlanOnce)
    );
    assert_eq!(
        comparison.settle(
            &original,
            &original_trace,
            Receipt::Failed(reference.operation)
        ),
        Ok(State::Failed(CALLS))
    );
    assert_eq!(
        comparison.prepare(&original, &original_trace),
        Err(Error::Failed)
    );
    assert_eq!(comparison.review().local, LocalResult::Failed);
    assert_eq!(
        comparison.review().candidate.state,
        State::Saved(CALLS, CHILD)
    );
}

#[test]
fn rollback_must_discard_the_staged_write_and_never_earns_a_success_claim() {
    use replay::{Action as StepAction, Error as ReplayError, Outcome, Step};

    let workflow = replay::Scope {
        tenant_id: 7,
        actor: ActorId::new(11).expect("reviewer"),
        workflow_id: 16,
        revision: 2,
    };
    let write = StepAction::WriteDrive(replay::Target {
        tenant_id: 7,
        id: 14,
    });
    let approval = replay::EffectApproval {
        displayed: Some(replay::EffectScope {
            workflow,
            step: 1,
            action: write,
            payload_sha256: CHILD.file_sha256,
        }),
        approved_by: Some(replay::Approver {
            tenant_id: 7,
            actor: workflow.actor,
            name: "Reviewer",
        }),
    };
    let recovery = replay::Rollback {
        error_code: 42,
        restored_state_sha256: BASE.file_sha256,
        discarded_effects: 1,
    };
    let reference = replay::Trace {
        scope: workflow,
        initial_state_sha256: BASE.file_sha256,
        steps: &[
            Step {
                action: write,
                input_sha256: CHILD.file_sha256,
                outcome: Outcome::Staged,
            },
            Step {
                action: StepAction::Calculate,
                input_sha256: CALLS.edited,
                outcome: Outcome::RolledBack(recovery),
            },
        ],
    };
    let revoked = replay::EffectApproval {
        approved_by: None,
        ..approval
    };
    assert_eq!(
        replay::preflight(workflow, Some(reference), &[revoked]),
        Err(ReplayError::MissingApproval(1))
    );
    let plan = replay::preflight(workflow, Some(reference), &[approval]).expect("staged write");
    let compare = |observed| {
        plan.compare(replay::Trace {
            scope: workflow,
            initial_state_sha256: BASE.file_sha256,
            steps: &[
                Step {
                    action: write,
                    input_sha256: CHILD.file_sha256,
                    outcome: Outcome::Staged,
                },
                Step {
                    action: StepAction::Calculate,
                    input_sha256: CALLS.edited,
                    outcome: Outcome::RolledBack(observed),
                },
            ],
        })
    };
    for incomplete in [
        replay::Rollback {
            error_code: 0,
            ..recovery
        },
        replay::Rollback {
            discarded_effects: 0,
            ..recovery
        },
        replay::Rollback {
            restored_state_sha256: CHILD.file_sha256,
            ..recovery
        },
    ] {
        let mut steps = reference.steps.to_vec();
        steps[1].outcome = Outcome::RolledBack(incomplete);
        let invalid = replay::Trace {
            steps: &steps,
            ..reference
        };
        assert_eq!(
            replay::preflight(workflow, Some(invalid), &[approval]),
            Err(ReplayError::InvalidRollback(2))
        );
        assert_eq!(compare(incomplete), Err(ReplayError::OutcomeMismatch(2)));
    }
    let receipt = compare(recovery).expect("matching recovery evidence");
    assert_eq!(receipt.rollback(), Some(recovery));
    assert_eq!(receipt.claim(), None);
}

#[test]
fn exit_requires_the_original_host_run_and_complete_profile_restoration() {
    use windows::{Architecture, Environment, ExitEvidence, OfficeApp, Refusal};

    let package = b"synthetic review add-in";
    let baseline = Digest([10; 32]);
    let publisher = Digest([11; 32]);
    let sample = windows::Sample {
        scope: windows::Scope {
            tenant_id: 7,
            user_id: 11,
            run_id: 23,
        },
        sample_id: 31,
        package_sha256: Digest(Sha256::digest(package).into()),
        package_version: [1, 2, 0, 0],
        add_in: windows::AddIn::NativeCom {
            min_vc_runtime: None,
        },
        app: OfficeApp::Word,
        office_build: [16, 1, 0, 0],
        process: Architecture::X64,
    };
    let host = windows::Host {
        scope: sample.scope,
        environment: Environment::IsolatedWindowsSynthetic,
        app: sample.app,
        office_build: sample.office_build,
        process: sample.process,
        vc_runtime: None,
        dotnet_framework: None,
        vsto_runtime: None,
        restore_point_sha256: Some(baseline),
    };
    let inventory = windows::Inventory {
        sample,
        signature: windows::Signature::TrustedAuthenticode(publisher),
        registration: windows::Registration::UserComClass(sample.process),
        access: windows::Access::EditSyntheticCopy,
    };
    let approval = windows::Approval {
        original: sample,
        publisher_sha256: publisher,
        allow_copy_edits: true,
    };
    let plan = windows::plan_trial(&host, &inventory, Some(&approval), package)
        .expect("isolated preflight");
    // Losing approval prevents another trial. The retained plan still checks cleanup.
    assert_eq!(
        windows::plan_trial(&host, &inventory, None, package).unwrap_err(),
        Refusal::ApprovalRequired
    );
    let exit = ExitEvidence {
        sample,
        environment: host.environment,
        production_untouched: true,
        process_stopped: true,
        scratch_discarded: true,
        restored_profile_sha256: Some(baseline),
    };
    let mut foreign = exit;
    foreign.sample.app = OfficeApp::Excel;
    assert_eq!(plan.verify_exit(&foreign), Err(Refusal::SampleMismatch));
    let mut other_run = exit;
    other_run.sample.scope.run_id += 1;
    assert_eq!(plan.verify_exit(&other_run), Err(Refusal::ScopeMismatch));
    for restored_profile_sha256 in [None, Some(sample.package_sha256)] {
        assert_eq!(
            plan.verify_exit(&ExitEvidence {
                restored_profile_sha256,
                ..exit
            }),
            Err(Refusal::RestoreMismatch)
        );
    }
    for (process_stopped, scratch_discarded) in [(false, true), (true, false)] {
        assert_eq!(
            plan.verify_exit(&ExitEvidence {
                process_stopped,
                scratch_discarded,
                ..exit
            }),
            Err(Refusal::CleanupIncomplete)
        );
    }
    assert_eq!(
        plan.verify_exit(&ExitEvidence {
            production_untouched: false,
            ..exit
        }),
        Err(Refusal::ProductionChange)
    );
    assert_eq!(plan.verify_exit(&exit), Ok(()));
}
