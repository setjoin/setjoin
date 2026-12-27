#![forbid(unsafe_code)]

use super::*;

const PUBLISHER: Digest = Digest([7; 32]);
const BASELINE: Digest = Digest([9; 32]);
const COM: &[u8] = b"synthetic COM";
const VSTO: &[u8] = b"synthetic VSTO";

#[derive(Clone, Copy)]
struct Case {
    host: Host,
    inventory: Inventory,
    approval: Approval,
    bytes: &'static [u8],
}

impl Case {
    fn plan(&self) -> Result<TrialPlan, Refusal> {
        plan_trial(
            &self.host,
            &self.inventory,
            Some(&self.approval),
            self.bytes,
        )
    }

    fn refused(&self, reason: Refusal) {
        assert_eq!(self.plan().err(), Some(reason));
    }
}

fn com() -> Case {
    let sample = Sample {
        scope: Scope {
            tenant_id: 11,
            user_id: 22,
            run_id: 33,
        },
        sample_id: 44,
        package_sha256: Digest(Sha256::digest(COM).into()),
        package_version: [1, 2, 3, 4],
        add_in: AddIn::NativeCom {
            min_vc_runtime: Some([14, 9, 0, 0]),
        },
        app: OfficeApp::Excel,
        office_build: [16, 0, 18000, 1],
        process: Architecture::X86,
    };
    Case {
        host: Host {
            scope: sample.scope,
            environment: Environment::IsolatedWindowsSynthetic,
            app: sample.app,
            office_build: sample.office_build,
            process: sample.process,
            vc_runtime: Some([14, 10, 0, 0]),
            dotnet_framework: None,
            vsto_runtime: None,
            restore_point_sha256: Some(BASELINE),
        },
        inventory: Inventory {
            sample,
            signature: Signature::TrustedAuthenticode(PUBLISHER),
            registration: Registration::UserComClass(sample.process),
            access: Access::ReadSyntheticCopy,
        },
        approval: Approval {
            original: sample,
            publisher_sha256: PUBLISHER,
            allow_copy_edits: false,
        },
        bytes: COM,
    }
}

fn vsto() -> Case {
    let mut case = com();
    case.bytes = VSTO;
    let sample = Sample {
        sample_id: 45,
        package_sha256: Digest(Sha256::digest(VSTO).into()),
        add_in: AddIn::Vsto {
            min_dotnet_framework: [4, 8, 0, 0],
            min_vsto_runtime: [10, 0, 60000, 1],
        },
        process: Architecture::X64,
        ..case.inventory.sample
    };
    case.host.process = sample.process;
    case.host.vc_runtime = None;
    case.host.dotnet_framework = Some([4, 8, 0, 0]);
    case.host.vsto_runtime = Some([10, 0, 60000, 2]);
    case.inventory = Inventory {
        sample,
        signature: Signature::TrustedVstoManifests(PUBLISHER),
        registration: Registration::UserVstoManifest(sample.process),
        access: Access::EditSyntheticCopy,
    };
    case.approval.original = sample;
    case.approval.allow_copy_edits = true;
    case
}

#[test]
fn isolated_trials_pin_the_original_and_check_restoration() -> Result<(), Refusal> {
    for case in [com(), vsto()] {
        let plan = case.plan()?;
        assert_eq!(plan.inventory().sample, case.approval.original);
        assert_eq!(plan.inventory().access, case.inventory.access);
        assert_eq!(plan.restore_point_sha256(), BASELINE);
        plan.verify_exit(&clean_exit(case))?;
    }
    Ok(())
}

#[test]
fn unknown_web_and_rewritten_packages_cannot_be_approved_as_originals() {
    for (kind, reason) in [
        (AddIn::Unknown, Refusal::UnknownAddIn),
        (AddIn::WebAddIn, Refusal::WebHostRequired),
        (AddIn::Rewrite, Refusal::OriginalRequired),
    ] {
        let mut case = com();
        case.inventory.sample.add_in = kind;
        case.approval.original.add_in = kind;
        case.refused(reason);
    }
}

#[test]
fn approval_and_access_are_independent_of_signature_trust() {
    let mut case = com();
    assert_eq!(
        plan_trial(&case.host, &case.inventory, None, COM).err(),
        Some(Refusal::ApprovalRequired)
    );
    case.inventory.access = Access::EditSyntheticCopy;
    case.refused(Refusal::AccessDenied);
    for access in [Access::OutsideSandbox, Access::Unknown] {
        let mut case = vsto();
        case.inventory.access = access;
        case.refused(Refusal::AccessDenied);
    }
}

#[test]
fn scope_and_environment_must_agree_at_every_boundary() {
    let mut case = com();
    case.approval.original.scope.tenant_id = 12;
    case.refused(Refusal::ScopeMismatch);
    let mut case = com();
    case.inventory.sample.scope.user_id = 23;
    case.refused(Refusal::ScopeMismatch);
    let mut case = com();
    case.host.scope.run_id = 34;
    case.refused(Refusal::ScopeMismatch);
    case.host.scope.run_id = 0;
    case.inventory.sample.scope = case.host.scope;
    case.approval.original.scope = case.host.scope;
    case.refused(Refusal::ScopeMismatch);
    for environment in [Environment::Production, Environment::OtherOrUnknown] {
        let mut case = com();
        case.host.environment = environment;
        case.refused(Refusal::IsolationRequired);
    }
}

#[test]
fn matching_metadata_cannot_substitute_for_measured_bytes() {
    let mut case = com();
    case.bytes = VSTO;
    case.refused(Refusal::PackageDigest);
    case.bytes = b"";
    case.refused(Refusal::PackageSize);
    assert_eq!(check_package_size(MAX_PACKAGE_BYTES), Ok(()));
    assert_eq!(
        check_package_size(MAX_PACKAGE_BYTES + 1),
        Err(Refusal::PackageSize)
    );
    let mut case = com();
    case.approval.original.package_sha256 = Digest([1; 32]);
    case.refused(Refusal::PackageDigest);
}

#[test]
fn matching_placeholders_do_not_establish_identity_or_compatibility() {
    let mut case = com();
    case.inventory.sample.sample_id = 0;
    case.approval.original = case.inventory.sample;
    case.refused(Refusal::SampleMismatch);
    let mut case = com();
    case.inventory.sample.package_version = [0; 4];
    case.approval.original = case.inventory.sample;
    case.refused(Refusal::PackageVersion);
    let mut case = com();
    case.host.office_build = [0; 4];
    case.inventory.sample.office_build = case.host.office_build;
    case.approval.original = case.inventory.sample;
    case.refused(Refusal::OfficeBuild);
    let mut case = com();
    case.host.process = Architecture::Unsupported;
    case.inventory.sample.process = case.host.process;
    case.inventory.registration = Registration::UserComClass(case.host.process);
    case.approval.original = case.inventory.sample;
    case.refused(Refusal::ProcessMismatch);
}

#[test]
fn approval_pins_identity_version_dependencies_and_target() {
    let mut case = com();
    case.inventory.sample.sample_id = 45;
    case.refused(Refusal::SampleMismatch);
    let mut case = com();
    case.inventory.sample.package_version = [1, 2, 3, 5];
    case.refused(Refusal::PackageVersion);
    let mut case = com();
    case.inventory.sample.add_in = AddIn::NativeCom {
        min_vc_runtime: None,
    };
    case.refused(Refusal::SampleMismatch);
    let mut case = com();
    case.host.app = OfficeApp::Word;
    case.refused(Refusal::WrongHost);
    case.inventory.sample.app = OfficeApp::Word;
    case.refused(Refusal::SampleMismatch);
}

#[test]
fn signer_and_signature_kind_must_match() {
    for (signature, reason) in [
        (Signature::Missing, Refusal::SignatureRequired),
        (Signature::Untrusted, Refusal::UntrustedPublisher),
        (
            Signature::TrustedAuthenticode(PUBLISHER),
            Refusal::SignatureRequired,
        ),
        (
            Signature::TrustedVstoManifests(Digest([8; 32])),
            Refusal::UntrustedPublisher,
        ),
    ] {
        let mut case = vsto();
        case.inventory.signature = signature;
        case.refused(reason);
    }
    let mut case = com();
    case.approval.publisher_sha256 = EMPTY_DIGEST;
    case.inventory.signature = Signature::TrustedAuthenticode(EMPTY_DIGEST);
    case.refused(Refusal::UntrustedPublisher);
}

#[test]
fn office_process_build_and_per_user_registration_are_separate_checks() {
    let mut case = com();
    case.host.process = Architecture::X64;
    case.refused(Refusal::ProcessMismatch);
    let mut case = vsto();
    case.host.office_build = [16, 0, 18000, 2];
    case.refused(Refusal::OfficeBuild);
    for registration in [
        Registration::MachineWide,
        Registration::MissingOrUnknown,
        Registration::UserComClass(Architecture::X64),
        Registration::UserVstoManifest(Architecture::X86),
    ] {
        let mut case = vsto();
        case.inventory.registration = registration;
        case.refused(Refusal::RegistrationMismatch);
    }
    let mut case = com();
    case.inventory.registration = Registration::UserVstoManifest(Architecture::X86);
    case.refused(Refusal::RegistrationMismatch);
}

#[test]
fn each_dependency_must_be_present_and_meet_its_own_numeric_minimum() {
    let mut case = com();
    case.host.vc_runtime = None;
    case.refused(Refusal::VcRuntime);
    case.host.vc_runtime = Some([14, 8, 99, 99]);
    case.refused(Refusal::VcRuntime);
    let mut case = vsto();
    case.host.dotnet_framework = None;
    case.refused(Refusal::DotNetFramework);
    case.host.dotnet_framework = Some([4, 7, 2, 0]);
    case.refused(Refusal::DotNetFramework);
    let mut case = vsto();
    case.host.vsto_runtime = None;
    case.refused(Refusal::VstoRuntime);
    case.host.vsto_runtime = Some([10, 0, 60000, 0]);
    case.refused(Refusal::VstoRuntime);
    let mut case = com();
    case.inventory.sample.add_in = AddIn::NativeCom {
        min_vc_runtime: Some([0; 4]),
    };
    case.approval.original = case.inventory.sample;
    case.refused(Refusal::VcRuntime);
}

fn clean_exit(case: Case) -> ExitEvidence {
    ExitEvidence {
        sample: case.inventory.sample,
        environment: case.host.environment,
        production_untouched: true,
        process_stopped: true,
        scratch_discarded: true,
        restored_profile_sha256: Some(BASELINE),
    }
}

#[test]
fn restoration_is_required_before_and_after_the_trial() -> Result<(), Refusal> {
    let plan = com().plan()?;
    for missing in [None, Some(EMPTY_DIGEST)] {
        let mut case = com();
        case.host.restore_point_sha256 = missing;
        case.refused(Refusal::RestorePointRequired);
    }
    for restored_profile_sha256 in [None, Some(Digest([1; 32]))] {
        let exit = ExitEvidence {
            restored_profile_sha256,
            ..clean_exit(com())
        };
        assert_eq!(plan.verify_exit(&exit), Err(Refusal::RestoreMismatch));
    }
    Ok(())
}

#[test]
fn reject_foreign_exit_evidence_or_partial_cleanup() -> Result<(), Refusal> {
    let plan = com().plan()?;
    let clean = clean_exit(com());
    let mut foreign = clean;
    foreign.sample.scope.run_id = 34;
    assert_eq!(plan.verify_exit(&foreign), Err(Refusal::ScopeMismatch));
    assert_eq!(
        plan.verify_exit(&clean_exit(vsto())),
        Err(Refusal::SampleMismatch)
    );
    let production = ExitEvidence {
        environment: Environment::Production,
        ..clean
    };
    assert_eq!(
        plan.verify_exit(&production),
        Err(Refusal::IsolationRequired)
    );
    let changed = ExitEvidence {
        production_untouched: false,
        ..clean
    };
    assert_eq!(plan.verify_exit(&changed), Err(Refusal::ProductionChange));
    for exit in [
        ExitEvidence {
            process_stopped: false,
            ..clean
        },
        ExitEvidence {
            scratch_discarded: false,
            ..clean
        },
    ] {
        assert_eq!(plan.verify_exit(&exit), Err(Refusal::CleanupIncomplete));
    }
    Ok(())
}
