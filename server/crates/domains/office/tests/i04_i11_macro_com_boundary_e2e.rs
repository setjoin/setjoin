//! Synthetic Office evidence only. No macro, add-in or external action runs here.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use setjoin_office::{
    com_vsto_boundary::{
        plan_trial, Access, AddIn, Approval, Architecture, Environment, ExitEvidence, Host,
        Inventory, OfficeApp, Refusal, Registration, Sample, Scope, Signature,
    },
    native_macro_replay as replay, office_addon_inventory as addons, office_js_caps as web,
    vba_macro_audit as audit,
};
use sha2::{Digest as _, Sha256};

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn rebuild_candidate() -> addons::Binding {
    let scope = addons::Scope {
        tenant_id: 7,
        inventory_id: 13,
        revision: 2,
    };
    let binding = addons::Binding {
        scope,
        extension_id: 21,
        sample_sha256: digest(b"summary workbook").0,
    };
    let profile = addons::Profile {
        kind: Some(addons::ExtensionKind::Vba),
        version: Some("2"),
        host: Some("Excel"),
        host_version: Some("16.0"),
        host_requirements: Some(&["Windows"]),
        invocation: Some("ExportSummary"),
        events: Some(&[]),
        inputs: Some(&["rows"]),
        results: Some(&["summary"]),
        side_effects: Some(&["mail", "archive"]),
        permissions: Some(&["send", "write"]),
        external_dependencies: Some(&[]),
    };
    let manifest = [addons::Requirement {
        binding,
        synthetic_approval_id: Some(31),
        expected: &profile,
        replacement_operations: &["render", "send", "archive"],
    }];
    let observations = [addons::Observation {
        binding,
        evidence: addons::Evidence::StaticInventory {
            record_id: 41,
            actual: &profile,
            unknown_capabilities: &[],
        },
    }];
    let reviews = addons::inventory(scope, &manifest, &observations).expect("static review");
    let review = &reviews[0];
    assert_eq!(review.status, addons::Status::StaticMatch);
    assert_eq!(review.native_rebuild, addons::NativeRebuild::Candidate);
    assert_eq!(
        review.original_retention,
        addons::OriginalRetention::RecommendPreservingUnchanged
    );

    review.requirement.binding
}

#[test]
fn static_rebuild_candidate_still_requires_consent_for_each_staged_effect() {
    use replay::{preflight, Action, Error, Outcome, Step, Target, Trace};

    fn staged<A>(action: Action, input_sha256: Digest) -> Step<A> {
        Step {
            action,
            input_sha256,
            outcome: Outcome::Staged,
        }
    }

    let pinned = rebuild_candidate();
    let workflow = replay::Scope {
        tenant_id: pinned.scope.tenant_id,
        actor: ActorId::new(5).expect("actor"),
        workflow_id: pinned.extension_id,
        revision: pinned.scope.revision,
    };
    let send = Action::SendMail(Target {
        tenant_id: 7,
        id: 8,
    });
    let archive = Action::WriteDrive(Target {
        tenant_id: 7,
        id: 9,
    });
    let initial = Digest(pinned.sample_sha256);
    let payload = digest(b"total=12");
    let expected = [
        Step {
            action: Action::RenderArtifact,
            input_sha256: initial,
            outcome: Outcome::Artifact(payload),
        },
        staged(send, payload),
        staged(archive, payload),
    ];
    let reference = Trace {
        scope: workflow,
        initial_state_sha256: initial,
        steps: &expected,
    };
    let grants = [(2, send), (3, archive)].map(|(step, action)| replay::EffectApproval {
        displayed: Some(replay::EffectScope {
            workflow,
            step,
            action,
            payload_sha256: payload,
        }),
        approved_by: Some(replay::Approver {
            tenant_id: 7,
            actor: ActorId::new(6).expect("reviewer"),
            name: "Lee",
        }),
    });
    assert_eq!(
        preflight(workflow, None, &grants),
        Err(Error::UnapprovedWorkflow)
    );
    let plan = |decisions: &[replay::EffectApproval<'static>]| {
        preflight(workflow, Some(reference), decisions)
    };
    assert_eq!(plan(&grants[..1]), Err(Error::MissingApproval(3)));
    assert_eq!(plan(&[grants[0]; 2]), Err(Error::DisplayMismatch(3)));
    let mut stale = grants;
    stale[1]
        .displayed
        .as_mut()
        .expect("display")
        .workflow
        .revision -= 1;
    assert_eq!(plan(&stale), Err(Error::DisplayMismatch(3)));
    let approved = plan(&grants).expect("two scoped approvals");
    let captured: [Step<&[u8]>; 3] = [
        Step {
            action: Action::RenderArtifact,
            input_sha256: initial,
            outcome: Outcome::Artifact(b"total=12"),
        },
        staged(send, payload),
        staged(archive, payload),
    ];
    let native = Trace {
        scope: workflow,
        initial_state_sha256: initial,
        steps: &captured,
    };
    let receipt = approved.compare(native).expect("exact rehearsal");
    assert_eq!(receipt.claim(), Some("native_action_equivalent"));
    assert_eq!(receipt.comparisons()[2].approved_by, grants[1].approved_by);
    let mut altered = captured;
    altered[0].outcome = Outcome::Artifact(b"total=13");
    assert_eq!(
        approved.compare(Trace {
            steps: &altered,
            ..native
        }),
        Err(Error::OutcomeMismatch(1))
    );

    // A failed archive must discard the staged mail, even with both approvals.
    let rollback = replay::Rollback {
        error_code: 4,
        restored_state_sha256: initial,
        discarded_effects: 1,
    };
    let mut failed_steps = expected;
    failed_steps[2].outcome = Outcome::RolledBack(replay::Rollback {
        discarded_effects: 0,
        ..rollback
    });
    let incomplete = Trace {
        steps: &failed_steps,
        ..reference
    };
    assert_eq!(
        preflight(workflow, Some(incomplete), &grants),
        Err(Error::InvalidRollback(3))
    );
    failed_steps[2].outcome = Outcome::RolledBack(rollback);
    let mut restored = captured;
    restored[2].outcome = Outcome::RolledBack(rollback);
    let failed = Trace {
        steps: &failed_steps,
        ..reference
    };
    let recovery = preflight(workflow, Some(failed), &grants).expect("complete rollback");
    assert_eq!(recovery.compare(native), Err(Error::OutcomeMismatch(3)));
    let receipt = recovery
        .compare(Trace {
            steps: &restored,
            ..native
        })
        .expect("restored");
    assert_eq!(receipt.rollback(), Some(rollback));
    assert_eq!(receipt.claim(), None);
}

fn macro_case(kind: audit::Kind) -> (audit::Case<'static>, audit::Approval<'static>) {
    let sample = audit::Sample {
        scope: audit::Scope {
            tenant_id: 7,
            review_id: 15,
        },
        id: "summary",
        input_sha256: digest(b"summary workbook"),
        host: audit::Host::Excel,
        kind,
        name: "Workbook_Open",
        origin: audit::Origin::Synthetic,
    };
    let plan = audit::Plan {
        sample,
        lab_id: "lab-1",
        role: "editor",
        language: "en",
        region: "GB",
        config_sha256: digest(b"excel profile"),
        steps: &["open", "refresh"],
    };
    let reference = audit::Capture {
        plan,
        environment: audit::Environment::IsolatedWindowsOffice,
        build: "office-16",
        copy_id: "original",
        trace: Some(audit::Trace {
            arguments: &[],
            returned: None,
            triggers: &["Workbook_Open", "Refresh"],
        }),
    };
    let candidate = audit::Capture {
        environment: audit::Environment::IsolatedCandidate,
        build: "candidate-1",
        copy_id: "replacement",
        ..reference
    };
    let case = audit::Case {
        sample,
        inventory: audit::Inventory {
            syntax: Some(&[]),
            object_model: Some(&["Workbook"]),
            user_defined_functions: Some(&[]),
            cross_process: Some(&[]),
            external: Some(&[]),
        },
        reference: Some(reference),
        candidate: Some(candidate),
    };
    let approval = audit::Approval {
        id: "review-15",
        plan,
        reference_build: reference.build,
        candidate_build: candidate.build,
        decision: None,
    };
    (case, approval)
}

#[test]
fn matching_macro_traces_cannot_clear_unknown_or_external_dependencies() {
    use audit::{LocalReview, Pending, Recommendation};
    for kind in [audit::Kind::VbaEvent, audit::Kind::LegacyMacroSheet] {
        let (case, approval) = macro_case(kind);
        let scope = case.sample.scope;
        let cases = [case];
        let approvals = [approval];

        let findings = audit::audit(scope, &cases, &approvals).expect("complete review");
        assert_eq!(
            findings[0].recommendation(),
            Recommendation::ReviewForMigration
        );
        let mut unknown = case;
        unknown.inventory.cross_process = None;
        let mut shared = case;
        shared.candidate.as_mut().expect("candidate").copy_id = "ORIGINAL";
        let mut simulated = case;
        simulated.candidate.as_mut().expect("candidate").environment =
            audit::Environment::Simulation;
        let mut submitted = case;
        submitted.sample.origin = audit::Origin::UserSubmitted;
        submitted.reference = None;
        submitted.candidate = None;
        for (entry, grants, reason) in [
            (unknown, &approvals[..], Pending::UnknownDependencies),
            (case, &[], Pending::NoApproval),
            (simulated, &approvals[..], Pending::WrongEnvironment),
            (shared, &approvals[..], Pending::SharedCopy),
            (submitted, &[], Pending::UncontrolledOrigin),
        ] {
            let entries = [entry];
            let findings = audit::audit(scope, &entries, grants).expect("inventory only");
            assert_eq!(findings[0].local, LocalReview::InventoryOnly(reason));
            assert_eq!(
                findings[0].recommendation(),
                Recommendation::KeepOriginalEnvironment
            );
        }

        let mut desktop = case;
        desktop.inventory.cross_process = Some(&["COM"]);
        let mut remote = case;
        remote.inventory.external = Some(&[audit::Requirement::Server]);
        for dependent in [desktop, remote] {
            let entries = [dependent];
            let findings = audit::audit(scope, &entries, &approvals).expect("local comparison");
            assert!(matches!(
                &findings[0].local,
                LocalReview::Compared { differences, .. }
                    if *differences == audit::Differences::default()
            ));
            assert_eq!(
                findings[0].recommendation(),
                Recommendation::KeepOriginalEnvironment
            );
        }
        let mut foreign = approval;
        foreign.plan.sample.scope.tenant_id += 1;
        assert_eq!(
            audit::audit(scope, &cases, &[foreign]),
            Err(audit::Error::ScopeMismatch)
        );
    }
}

const COM: &[u8] = b"synthetic native package";
const VSTO: &[u8] = b"synthetic managed package";
const PUBLISHER: Digest = Digest([3; 32]);
const BASELINE: Digest = Digest([4; 32]);

#[derive(Clone, Copy)]
struct Trial {
    host: Host,
    inventory: Inventory,
    approval: Approval,
    bytes: &'static [u8],
}

fn trials() -> [Trial; 2] {
    let process = Architecture::X64;
    let native = (
        1,
        COM,
        AddIn::NativeCom {
            min_vc_runtime: Some([14, 1, 0, 0]),
        },
        Registration::UserComClass(process),
        Signature::TrustedAuthenticode(PUBLISHER),
    );
    let managed = (
        2,
        VSTO,
        AddIn::Vsto {
            min_dotnet_framework: [4, 8, 0, 0],
            min_vsto_runtime: [10, 0, 1, 0],
        },
        Registration::UserVstoManifest(process),
        Signature::TrustedVstoManifests(PUBLISHER),
    );
    [native, managed].map(|(id, bytes, add_in, registration, signature)| {
        let sample = Sample {
            scope: Scope {
                tenant_id: 7,
                user_id: 5,
                run_id: 100 + id,
            },
            sample_id: id,
            package_sha256: digest(bytes),
            package_version: [1, 0, 0, 1],
            add_in,
            app: OfficeApp::Excel,
            office_build: [16, 0, 1, 0],
            process,
        };
        Trial {
            host: Host {
                scope: sample.scope,
                environment: Environment::IsolatedWindowsSynthetic,
                app: sample.app,
                office_build: sample.office_build,
                process,
                vc_runtime: Some([14, 1, 0, 0]),
                dotnet_framework: Some([4, 8, 0, 0]),
                vsto_runtime: Some([10, 0, 1, 0]),
                restore_point_sha256: Some(BASELINE),
            },
            inventory: Inventory {
                sample,
                signature,
                registration,
                access: Access::ReadSyntheticCopy,
            },
            approval: Approval {
                original: sample,
                publisher_sha256: PUBLISHER,
                allow_copy_edits: false,
            },
            bytes,
        }
    })
}

impl Trial {
    #[track_caller]
    fn assert_refused(mut self, reason: Refusal, change: impl FnOnce(&mut Self)) {
        change(&mut self);
        let result = plan_trial(
            &self.host,
            &self.inventory,
            Some(&self.approval),
            self.bytes,
        );
        assert_eq!(
            result.unwrap_err(),
            reason,
            "{:?}",
            self.inventory.sample.add_in
        );
    }
}

#[test]
fn native_and_managed_packages_cannot_borrow_each_others_trust_or_runtime() {
    use Refusal::*;

    let [com, vsto] = trials();
    for (trial, other) in [(com, vsto), (vsto, com)] {
        assert_eq!(
            plan_trial(&trial.host, &trial.inventory, None, trial.bytes).unwrap_err(),
            ApprovalRequired
        );
        trial.assert_refused(IsolationRequired, |t| {
            t.host.environment = Environment::Production
        });
        trial.assert_refused(ScopeMismatch, |t| t.approval.original.scope.user_id += 1);
        trial.assert_refused(PackageDigest, |t| t.bytes = other.bytes);
        trial.assert_refused(SignatureRequired, |t| {
            t.inventory.signature = other.inventory.signature
        });
        trial.assert_refused(UntrustedPublisher, |t| {
            t.approval.publisher_sha256 = Digest([5; 32])
        });
        trial.assert_refused(RegistrationMismatch, |t| {
            t.inventory.registration = other.inventory.registration
        });
        trial.assert_refused(RegistrationMismatch, |t| {
            t.inventory.registration = Registration::MachineWide
        });
        trial.assert_refused(ProcessMismatch, |t| t.host.process = Architecture::X86);
        trial.assert_refused(RestorePointRequired, |t| t.host.restore_point_sha256 = None);
        for access in [
            Access::EditSyntheticCopy,
            Access::OutsideSandbox,
            Access::Unknown,
        ] {
            trial.assert_refused(AccessDenied, |t| t.inventory.access = access);
        }
    }
    com.assert_refused(VcRuntime, |t| t.host.vc_runtime = None);
    vsto.assert_refused(DotNetFramework, |t| t.host.dotnet_framework = None);
    vsto.assert_refused(VstoRuntime, |t| t.host.vsto_runtime = None);
    for (kind, reason) in [
        (AddIn::WebAddIn, WebHostRequired),
        (AddIn::Rewrite, OriginalRequired),
        (AddIn::Unknown, UnknownAddIn),
    ] {
        com.assert_refused(reason, |t| {
            t.inventory.sample.add_in = kind;
            t.approval.original = t.inventory.sample;
        });
    }
}

#[test]
fn clean_exit_is_bound_to_the_admitted_run_and_original_restore_point() {
    for trial in trials() {
        let plan = plan_trial(
            &trial.host,
            &trial.inventory,
            Some(&trial.approval),
            trial.bytes,
        )
        .expect("approved isolated trial");
        assert_eq!(plan.inventory().sample, trial.approval.original);
        assert_eq!(plan.restore_point_sha256(), BASELINE);
        let clean = ExitEvidence {
            sample: trial.inventory.sample,
            environment: Environment::IsolatedWindowsSynthetic,
            production_untouched: true,
            process_stopped: true,
            scratch_discarded: true,
            restored_profile_sha256: Some(BASELINE),
        };
        let reject = |reason, change: fn(&mut ExitEvidence)| {
            let mut exit = clean;
            change(&mut exit);
            assert_eq!(plan.verify_exit(&exit), Err(reason));
        };
        reject(Refusal::ScopeMismatch, |e| e.sample.scope.run_id -= 1);
        reject(Refusal::SampleMismatch, |e| {
            e.sample.package_version[3] += 1
        });
        reject(Refusal::IsolationRequired, |e| {
            e.environment = Environment::Production
        });
        reject(Refusal::ProductionChange, |e| {
            e.production_untouched = false
        });
        reject(Refusal::CleanupIncomplete, |e| e.process_stopped = false);
        reject(Refusal::CleanupIncomplete, |e| e.scratch_discarded = false);
        reject(Refusal::RestoreMismatch, |e| {
            e.restored_profile_sha256 = None
        });
        reject(Refusal::RestoreMismatch, |e| {
            e.restored_profile_sha256 = Some(digest(b"other profile"))
        });
        assert_eq!(plan.verify_exit(&clean), Ok(()));
    }
}

#[test]
fn web_add_in_loses_all_pending_work_when_live_authority_changes() -> Result<(), web::Error> {
    let scope = web::Scope {
        tenant_id: 7,
        account: ActorId::new(5).expect("actor"),
        generation: Generation(2),
        original: web::Original {
            id: "summary",
            source: "https://addin.example.org/summary.html",
            version: "1.0",
            sha256: digest(b"synthetic web package"),
        },
        target: web::Target {
            host: web::Host::Excel,
            build: "16.0.1",
        },
    };
    let required = web::Capabilities {
        commands: &["Refresh"],
        lifecycle_hooks: &["SelectionChanged"],
        permissions: &["ReadDocument"],
        ..Default::default()
    };
    let manifest = web::Manifest {
        kind: "office-js",
        original: scope.original,
        host: web::Host::Excel,
        min_host_version: "16.0",
        required,
    };
    let access = web::Access::Granted {
        scope,
        permissions: required.permissions,
    };
    let inspect = |verified| {
        web::inspect(
            scope,
            manifest,
            Some(web::Profile {
                target: scope.target,
                verified,
            }),
        )
    };
    let partial = inspect(web::Capabilities {
        permissions: &[],
        ..required
    })?;
    assert_eq!(partial.status(), web::Status::Partial);
    assert_eq!(partial.approve(access).err(), Some(web::Error::Unsupported));

    let replaced = web::Access::Granted {
        scope: web::Scope {
            generation: Generation(3),
            ..scope
        },
        permissions: required.permissions,
    };
    let widened = web::Access::Granted {
        scope,
        permissions: &["ReadDocument", "WriteDocument"],
    };
    for (change, error) in [
        (web::Access::Revoked, web::Error::Revoked),
        (web::Access::Disabled, web::Error::Disabled),
        (web::Access::Uninstalled, web::Error::Uninstalled),
        (replaced, web::Error::WrongScope),
        (widened, web::Error::Permissions),
    ] {
        let mut session = inspect(required)?.approve(access)?;
        let command = session.begin(access, web::Entry::Command("Refresh"))?;
        let event = session.begin(access, web::Entry::LifecycleHook("SelectionChanged"))?;
        session.recheck(access, &command)?;
        assert_eq!(session.recheck(change, &event), Err(error));
        assert!(event.is_closed() && command.is_closed());
        assert_eq!(session.recheck(access, &command), Err(web::Error::Closed));
        let fresh_scope = web::Scope {
            generation: Generation(4),
            ..scope
        };
        let fresh_access = web::Access::Granted {
            scope: fresh_scope,
            permissions: required.permissions,
        };
        let profile = web::Profile {
            target: scope.target,
            verified: required,
        };
        let mut fresh =
            web::inspect(fresh_scope, manifest, Some(profile))?.approve(fresh_access)?;
        assert_eq!(fresh.recheck(fresh_access, &event), Err(web::Error::Closed));
    }
    Ok(())
}
