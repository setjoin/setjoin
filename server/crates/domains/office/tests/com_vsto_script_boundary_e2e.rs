//! Synthetic Excel evidence for the Windows add-in (#1051) and automation (#1052) boundaries.

use std::num::NonZeroU64;

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    com_vsto_boundary::{
        self as windows, plan_trial, Access, AddIn, Architecture, ExitEvidence, Host, Inventory,
        OfficeApp, Refusal, Registration, Signature,
    },
    xlsx_automation_review::{
        review, Approval, Behavior, Capture, Differences, Error, Finding, Kind, Output, Path,
        Pending, Probe, Requirement, Review, Run, Sample, Scope, Trigger,
    },
    xlsx_external_refresh::WorkbookOrigin,
    xlsx_m365_compat::Environment,
};
use sha2::{Digest as _, Sha256};

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

struct Trial {
    host: Host,
    inventory: Inventory,
    approval: windows::Approval,
    package: &'static [u8],
}

fn excel_trials() -> [Trial; 2] {
    let publisher = digest(b"test publisher");
    let native = (
        1,
        b"native totals".as_slice(),
        Architecture::X86,
        AddIn::NativeCom {
            min_vc_runtime: Some([14, 40, 1, 2]),
        },
        Signature::TrustedAuthenticode(publisher),
        Registration::UserComClass(Architecture::X86),
    );
    let managed = (
        2,
        b"managed totals".as_slice(),
        Architecture::X64,
        AddIn::Vsto {
            min_dotnet_framework: [4, 8, 1, 0],
            min_vsto_runtime: [10, 0, 60000, 2],
        },
        Signature::TrustedVstoManifests(publisher),
        Registration::UserVstoManifest(Architecture::X64),
    );
    [native, managed].map(|(id, package, process, add_in, signature, registration)| {
        let sample = windows::Sample {
            scope: windows::Scope {
                tenant_id: 11,
                user_id: 12,
                run_id: 20 + id,
            },
            sample_id: id,
            package_sha256: digest(package),
            package_version: [2, 3, 0, 1],
            add_in,
            app: OfficeApp::Excel,
            office_build: [16, 0, 18000, 1],
            process,
        };
        Trial {
            host: Host {
                scope: sample.scope,
                environment: windows::Environment::IsolatedWindowsSynthetic,
                app: OfficeApp::Excel,
                office_build: sample.office_build,
                process,
                vc_runtime: Some([14, 40, 1, 2]),
                dotnet_framework: Some([4, 8, 1, 0]),
                vsto_runtime: Some([10, 0, 60000, 2]),
                restore_point_sha256: Some(digest(b"initial profile")),
            },
            inventory: Inventory {
                sample,
                signature,
                registration,
                access: Access::EditSyntheticCopy,
            },
            approval: windows::Approval {
                original: sample,
                publisher_sha256: publisher,
                allow_copy_edits: true,
            },
            package,
        }
    })
}

#[test]
fn excel_binds_copy_edits_to_the_approved_package_and_isolated_profile() {
    let [com, vsto] = excel_trials();
    for (trial, other) in [(&com, &vsto), (&vsto, &com)] {
        let host = &trial.host;
        let inventory = &trial.inventory;
        let grant = Some(&trial.approval);
        let bytes = trial.package;
        let admitted = plan_trial(host, inventory, grant, bytes).expect("approved copy edits");
        assert_eq!(admitted.inventory().access, Access::EditSyntheticCopy);
        assert_eq!(admitted.inventory().sample, trial.approval.original);
        assert_eq!(
            plan_trial(host, inventory, None, bytes).unwrap_err(),
            Refusal::ApprovalRequired
        );
        let mut production = *host;
        production.environment = windows::Environment::Production;
        assert_eq!(
            plan_trial(&production, inventory, grant, bytes).unwrap_err(),
            Refusal::IsolationRequired
        );
        assert_eq!(
            plan_trial(host, inventory, grant, other.package).unwrap_err(),
            Refusal::PackageDigest
        );
        let mut changed = *inventory;
        changed.signature = other.inventory.signature;
        assert_eq!(
            plan_trial(host, &changed, grant, bytes).unwrap_err(),
            Refusal::SignatureRequired
        );
        let mut machine = *inventory;
        machine.registration = Registration::MachineWide;
        assert_eq!(
            plan_trial(host, &machine, grant, bytes).unwrap_err(),
            Refusal::RegistrationMismatch
        );
        let mut read_only = trial.approval;
        read_only.allow_copy_edits = false;
        assert_eq!(
            plan_trial(host, inventory, Some(&read_only), bytes).unwrap_err(),
            Refusal::AccessDenied
        );
        let mut copy = *inventory;
        copy.access = Access::ReadSyntheticCopy;
        let read = plan_trial(host, &copy, Some(&read_only), bytes).expect("read-only copy");
        assert_eq!(read.inventory().access, Access::ReadSyntheticCopy);
    }
}

#[test]
fn com_and_vsto_accept_their_minimum_runtimes_but_reject_older_revisions() {
    let [com, vsto] = excel_trials();
    let mut old_vc = com.host;
    old_vc.vc_runtime = Some([14, 40, 1, 1]);
    let mut old_framework = vsto.host;
    old_framework.dotnet_framework = Some([4, 8, 0, 999]);
    let mut old_vsto = vsto.host;
    old_vsto.vsto_runtime = Some([10, 0, 60000, 1]);
    for (trial, host, reason) in [
        (&com, old_vc, Refusal::VcRuntime),
        (&vsto, old_framework, Refusal::DotNetFramework),
        (&vsto, old_vsto, Refusal::VstoRuntime),
    ] {
        let plan =
            |host: &Host| plan_trial(host, &trial.inventory, Some(&trial.approval), trial.package);
        plan(&trial.host).expect("minimum versions");
        assert_eq!(plan(&host).unwrap_err(), reason);
    }
}

#[test]
fn repeating_the_same_package_requires_fresh_approval_and_restoration_evidence() {
    for mut trial in excel_trials() {
        let plan = |t: &Trial| plan_trial(&t.host, &t.inventory, Some(&t.approval), t.package);
        let first = plan(&trial).expect("first isolated run");
        let mut exit = ExitEvidence {
            sample: trial.inventory.sample,
            environment: trial.host.environment,
            production_untouched: true,
            process_stopped: true,
            scratch_discarded: true,
            restored_profile_sha256: trial.host.restore_point_sha256,
        };
        assert_eq!(first.verify_exit(&exit), Ok(()));

        trial.host.scope.run_id += 10;
        trial.inventory.sample.scope = trial.host.scope;
        trial.host.restore_point_sha256 = Some(digest(b"updated profile"));
        assert_eq!(plan(&trial).unwrap_err(), Refusal::ScopeMismatch);
        trial.approval.original = trial.inventory.sample;
        let second = plan(&trial).expect("new approval");
        assert_eq!(second.verify_exit(&exit), Err(Refusal::ScopeMismatch));
        exit.sample = trial.inventory.sample;
        assert_eq!(second.verify_exit(&exit), Err(Refusal::RestoreMismatch));
        exit.restored_profile_sha256 = trial.host.restore_point_sha256;
        exit.scratch_discarded = false;
        assert_eq!(second.verify_exit(&exit), Err(Refusal::CleanupIncomplete));
        exit.scratch_discarded = true;
        exit.production_untouched = false;
        assert_eq!(second.verify_exit(&exit), Err(Refusal::ProductionChange));
        exit.production_untouched = true;
        assert_eq!(second.verify_exit(&exit), Ok(()));
    }
}

fn id(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("positive fixture id")
}

fn comparison(
    kind: Kind,
    requirement: Requirement,
) -> (Approval<'static>, Capture<'static>, Capture<'static>) {
    let sample = Sample {
        scope: Scope {
            actor: ActorId::new(12).expect("actor"),
            origin: WorkbookOrigin {
                tenant_id: id(11),
                space: SpaceId::new(31).expect("space"),
                file: NodeId::new(32).expect("file"),
                version: VersionId::new(33).expect("version"),
            },
            item_id: id(34),
            kind,
            requirement,
        },
        sample_id: id(35),
        workbook_sha256: digest(b"quarterly totals"),
        steps_sha256: digest(b"open and sum A1:A3"),
        environment: Environment {
            role: "editor",
            language: "en",
            region: "GB",
            settings: "manual calculation",
        },
    };
    let approval = Approval {
        sample,
        reference: Run {
            copy_id: id(36),
            build: "reference-1",
        },
        candidate: Run {
            copy_id: id(37),
            build: "candidate-1",
        },
        service_available: false,
    };
    let capture = |run| Capture {
        sample,
        run,
        behavior: Behavior {
            trigger: Trigger::WorkbookOpen,
            inputs_sha256: digest(b"1,2,3"),
            output: Output::Number(6.0),
            retry_delays_ms: &[50, 100],
            offline: Probe::Cached(digest(b"last total")),
            replay: Probe::Denied,
            revoked: Probe::Denied,
            sent_data: false,
            acquired_system_access: false,
        },
    };
    let reference = capture(approval.reference);
    let candidate = capture(approval.candidate);
    (approval, reference, candidate)
}

#[test]
fn workbook_script_can_compute_offline_and_reports_only_changed_behavior() {
    let (a, mut reference, mut candidate) = comparison(Kind::Script, Requirement::WorkbookOnly);
    let scope = a.sample.scope;
    reference.behavior.offline = Probe::Computed(Output::Number(6.0));
    candidate.behavior.offline = reference.behavior.offline;
    let check = |c: &Capture<'_>| review(scope, Some(&a), Some((&reference, c)));
    assert_eq!(
        check(&candidate),
        Ok(Review {
            item_id: id(34),
            sample_id: Some(id(35)),
            kind: Kind::Script,
            path: Path::WorkbookOnly,
            finding: Finding::LocalEquivalent,
        })
    );
    candidate.behavior.output = Output::Text(digest(b"6"));
    candidate.behavior.retry_delays_ms = &[100, 50];
    candidate.behavior.revoked = Probe::Cancelled;
    assert_eq!(
        check(&candidate).expect("comparable captures").finding,
        Finding::Differences(Differences {
            output: true,
            retries: true,
            revoked: true,
            ..Differences::default()
        })
    );
    candidate.behavior = Behavior {
        trigger: Trigger::CellChange,
        inputs_sha256: digest(b"3,2,1"),
        offline: Probe::Denied,
        replay: Probe::Cached(digest(b"last total")),
        ..reference.behavior
    };
    assert_eq!(
        check(&candidate)
            .expect("same total, different execution")
            .finding,
        Finding::Differences(Differences {
            trigger: true,
            inputs: true,
            offline: true,
            replay: true,
            ..Differences::default()
        })
    );
}

#[test]
fn cloud_matches_require_live_service_and_independent_captures_for_each_item() {
    for kind in [Kind::CloudConnector, Kind::Script] {
        let service = id(41);
        let (mut a, reference, candidate) = comparison(kind, Requirement::CloudService(service));
        let scope = a.sample.scope;
        let pair = Some((&reference, &candidate));
        let expected = |sample_id, finding| -> Result<Review, Error> {
            Ok(Review {
                item_id: id(34),
                sample_id,
                kind,
                path: Path::CloudRequired(service),
                finding,
            })
        };
        assert_eq!(
            review(scope, None, pair),
            expected(None, Finding::KeepOriginal(Pending::NoApproval))
        );
        let sample = Some(id(35));
        assert_eq!(
            review(scope, Some(&a), pair),
            expected(sample, Finding::KeepOriginal(Pending::ServiceUnavailable))
        );
        a.service_available = true;
        assert_eq!(
            review(scope, Some(&a), None),
            expected(sample, Finding::KeepOriginal(Pending::MissingCapture))
        );
        assert_eq!(
            review(scope, Some(&a), pair),
            expected(sample, Finding::CloudSampleMatch)
        );
        let mut other = scope;
        other.requirement = Requirement::CloudService(id(42));
        assert_eq!(review(other, Some(&a), pair), Err(Error::ScopeMismatch));
        assert_eq!(
            review(scope, Some(&a), Some((&reference, &reference))),
            Err(Error::WrongCapture)
        );
        a.candidate.copy_id = a.reference.copy_id;
        assert_eq!(review(scope, Some(&a), pair), Err(Error::InvalidSample));
    }
}

#[test]
fn a_new_workbook_version_cannot_reuse_matching_script_captures() {
    let (mut a, mut reference, mut candidate) = comparison(Kind::Script, Requirement::WorkbookOnly);
    let mut scope = a.sample.scope;
    scope.origin.version = VersionId::new(44).expect("new version");
    let check =
        |a: &Approval<'_>, r: &Capture<'_>, c: &Capture<'_>| review(scope, Some(a), Some((r, c)));
    assert_eq!(check(&a, &reference, &candidate), Err(Error::ScopeMismatch));
    a.sample.scope = scope;
    a.sample.workbook_sha256 = digest(b"revised quarterly totals");
    reference.sample = a.sample;
    assert_eq!(check(&a, &reference, &candidate), Err(Error::ScopeMismatch));
    candidate.sample.scope = scope;
    assert_eq!(check(&a, &reference, &candidate), Err(Error::WrongCapture));
    candidate.sample = a.sample;
    assert_eq!(
        check(&a, &reference, &candidate)
            .expect("fresh pair")
            .finding,
        Finding::LocalEquivalent
    );
}

#[test]
fn matching_connector_traces_cannot_authorize_transfers_or_fresh_offline_computation() {
    let (mut a, mut reference, mut candidate) =
        comparison(Kind::CloudConnector, Requirement::CloudService(id(41)));
    a.service_available = true;
    let check = |r: &Capture<'_>, c: &Capture<'_>| review(a.sample.scope, Some(&a), Some((r, c)));
    assert_eq!(
        check(&reference, &candidate)
            .expect("cached offline result")
            .finding,
        Finding::CloudSampleMatch
    );
    let valid = reference.behavior;
    let computed = Probe::Computed(valid.output);
    for forbidden in [
        Behavior {
            sent_data: true,
            ..valid
        },
        Behavior {
            acquired_system_access: true,
            ..valid
        },
        Behavior {
            offline: computed,
            ..valid
        },
        Behavior {
            replay: computed,
            ..valid
        },
        Behavior {
            revoked: valid.offline,
            ..valid
        },
    ] {
        candidate.behavior = forbidden;
        let refusal = check(&reference, &candidate).expect_err("candidate effect");
        reference.behavior = forbidden;
        assert_eq!(check(&reference, &candidate), Err(refusal), "{forbidden:?}");
        candidate.behavior = valid;
        assert_eq!(check(&reference, &candidate), Err(refusal), "{forbidden:?}");
        reference.behavior = valid;
    }
}

#[test]
fn connector_cannot_claim_local_processing_or_request_privileged_access() {
    for requirement in [
        Requirement::WorkbookOnly,
        Requirement::WorkbookUpload,
        Requirement::SystemAccess,
        Requirement::Unknown,
    ] {
        let (mut a, reference, candidate) = comparison(Kind::CloudConnector, requirement);
        a.service_available = true;
        assert_eq!(
            review(a.sample.scope, Some(&a), Some((&reference, &candidate))),
            Ok(Review {
                item_id: id(34),
                sample_id: Some(id(35)),
                kind: Kind::CloudConnector,
                path: Path::Unsupported,
                finding: Finding::KeepOriginal(Pending::Unsupported),
            })
        );
    }
}
