//! I11 (#1051) checks synthetic Windows add-in inventory through profile restoration.

use setjoin_contracts::ids::Digest;
use setjoin_office::com_vsto_boundary::{
    plan_trial, Access, AddIn, Approval, Architecture, Environment, ExitEvidence, Host, Inventory,
    OfficeApp, Refusal, Registration, Sample, Scope, Signature, TrialPlan, MAX_PACKAGE_BYTES,
};
use sha2::{Digest as _, Sha256};

const PUBLISHER: Digest = Digest([7; 32]);
const BASELINE: Digest = Digest([9; 32]);

#[derive(Clone, Copy)]
struct Trial {
    host: Host,
    inventory: Inventory,
    approval: Approval,
    package: &'static [u8],
}

impl Trial {
    fn plan_with(&self, package: &[u8]) -> Result<TrialPlan, Refusal> {
        plan_trial(&self.host, &self.inventory, Some(&self.approval), package)
    }

    fn plan(&self) -> Result<TrialPlan, Refusal> {
        self.plan_with(self.package)
    }

    #[track_caller]
    fn refuses(mut self, reason: Refusal, change: impl FnOnce(&mut Self)) {
        change(&mut self);
        assert_eq!(self.plan().unwrap_err(), reason, "{:?}", self.inventory);
    }
}

fn trials() -> [Trial; 2] {
    let native = (
        1,
        b"synthetic slide tools".as_slice(),
        OfficeApp::PowerPoint,
        Architecture::X64,
        AddIn::NativeCom {
            min_vc_runtime: None,
        },
        Signature::TrustedAuthenticode(PUBLISHER),
        Registration::UserComClass(Architecture::X64),
    );
    let managed = (
        2,
        b"synthetic message tools".as_slice(),
        OfficeApp::ClassicOutlook,
        Architecture::X86,
        AddIn::Vsto {
            min_dotnet_framework: [4, 8, 1, 0],
            min_vsto_runtime: [10, 0, 60000, 1],
        },
        Signature::TrustedVstoManifests(PUBLISHER),
        Registration::UserVstoManifest(Architecture::X86),
    );
    [native, managed].map(
        |(id, package, app, process, add_in, signature, registration)| {
            let sample = Sample {
                scope: Scope {
                    tenant_id: 31,
                    user_id: 41,
                    run_id: 50 + id,
                },
                sample_id: id,
                package_sha256: Digest(Sha256::digest(package).into()),
                package_version: [2, 0, 0, 1],
                add_in,
                app,
                office_build: [16, 0, 18000, 2],
                process,
            };
            Trial {
                host: Host {
                    scope: sample.scope,
                    environment: Environment::IsolatedWindowsSynthetic,
                    app,
                    office_build: sample.office_build,
                    process,
                    vc_runtime: None,
                    dotnet_framework: Some([4, 8, 1, 0]),
                    vsto_runtime: Some([10, 0, 60000, 1]),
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
                package,
            }
        },
    )
}

#[test]
fn native_com_only_requires_vc_when_the_original_declares_it() -> Result<(), Refusal> {
    let [mut com, _] = trials();
    com.host.dotnet_framework = None;
    com.host.vsto_runtime = None;
    com.plan()?;

    com.inventory.sample.add_in = AddIn::NativeCom {
        min_vc_runtime: Some([14, 9, 1, 0]),
    };
    com.approval.original = com.inventory.sample;
    assert_eq!(com.plan().unwrap_err(), Refusal::VcRuntime);
    com.host.vc_runtime = Some([14, 9, 0, u16::MAX]);
    assert_eq!(com.plan().unwrap_err(), Refusal::VcRuntime);
    com.host.vc_runtime = Some([14, 9, 1, 0]);
    com.plan()?;
    com.host.vc_runtime = Some([14, 10, 0, 0]);
    com.plan()?;
    com.refuses(Refusal::SampleMismatch, |t| {
        t.inventory.sample.add_in = AddIn::NativeCom {
            min_vc_runtime: None,
        };
    });
    Ok(())
}

#[test]
fn vsto_requires_two_known_minima_even_on_a_newer_host() -> Result<(), Refusal> {
    let [_, mut vsto] = trials();
    vsto.plan()?;
    vsto.refuses(Refusal::DotNetFramework, |t| {
        t.host.dotnet_framework = Some([4, 8, 0, u16::MAX]);
    });
    vsto.refuses(Refusal::VstoRuntime, |t| {
        t.host.vsto_runtime = Some([10, 0, 60000, 0]);
    });
    vsto.host.dotnet_framework = Some([4, 9, 0, 0]);
    vsto.host.vsto_runtime = Some([10, 0, 60001, 0]);
    vsto.plan()?;
    for (min_dotnet_framework, min_vsto_runtime, reason) in [
        ([0; 4], [10, 0, 60000, 1], Refusal::DotNetFramework),
        ([4, 8, 1, 0], [0; 4], Refusal::VstoRuntime),
    ] {
        vsto.refuses(reason, |t| {
            t.inventory.sample.add_in = AddIn::Vsto {
                min_dotnet_framework,
                min_vsto_runtime,
            };
            t.approval.original = t.inventory.sample;
        });
    }
    Ok(())
}

#[test]
fn original_package_must_be_between_one_byte_and_64_mib_inclusive() -> Result<(), Refusal> {
    assert_eq!(MAX_PACKAGE_BYTES, 64 * 1024 * 1024);
    let [mut com, _] = trials();
    let bytes = vec![0; MAX_PACKAGE_BYTES + 1];
    for (len, outside) in [(1, 0), (MAX_PACKAGE_BYTES, MAX_PACKAGE_BYTES + 1)] {
        let package = &bytes[..len];
        com.inventory.sample.package_sha256 = Digest(Sha256::digest(package).into());
        com.approval.original = com.inventory.sample;
        com.plan_with(package)?;
        assert_eq!(
            com.plan_with(&bytes[..outside]).unwrap_err(),
            Refusal::PackageSize
        );
    }
    Ok(())
}

#[test]
fn approval_pins_the_original_bytes_and_isolated_office_target() -> Result<(), Refusal> {
    for trial in trials() {
        trial.plan()?;
        assert_eq!(
            plan_trial(&trial.host, &trial.inventory, None, trial.package).unwrap_err(),
            Refusal::ApprovalRequired
        );
        let mut changed = trial.package.to_vec();
        changed[trial.package.len() - 1] ^= 1;
        assert_eq!(
            trial.plan_with(&changed).unwrap_err(),
            Refusal::PackageDigest
        );
        trial.refuses(Refusal::PackageVersion, |t| {
            t.inventory.sample.package_version[3] += 1
        });
        trial.refuses(Refusal::IsolationRequired, |t| {
            t.host.environment = Environment::Production
        });
        trial.refuses(Refusal::ScopeMismatch, |t| {
            t.approval.original.scope.tenant_id += 1
        });
        for (add_in, reason) in [
            (AddIn::WebAddIn, Refusal::WebHostRequired),
            (AddIn::Rewrite, Refusal::OriginalRequired),
            (AddIn::Unknown, Refusal::UnknownAddIn),
        ] {
            trial.refuses(reason, |t| {
                t.inventory.sample.add_in = add_in;
                t.approval.original = t.inventory.sample;
            });
        }
        trial.refuses(Refusal::WrongHost, |t| t.host.app = OfficeApp::Word);
        trial.refuses(Refusal::OfficeBuild, |t| t.host.office_build[3] += 1);
        trial.refuses(Refusal::SampleMismatch, |t| {
            t.host.office_build[3] += 1;
            t.inventory.sample.office_build = t.host.office_build;
        });
        trial.refuses(Refusal::RestorePointRequired, |t| {
            t.host.restore_point_sha256 = Some(Digest([0; 32]));
        });
    }
    Ok(())
}

#[test]
fn registration_signature_and_copy_access_are_independent() -> Result<(), Refusal> {
    let [com, vsto] = trials();
    for (mut trial, other, wrong_view) in [
        (com, vsto, Registration::UserComClass(Architecture::X86)),
        (vsto, com, Registration::UserVstoManifest(Architecture::X64)),
    ] {
        let read = trial.plan()?;
        assert_eq!(read.inventory().registration, trial.inventory.registration);
        assert_eq!(read.inventory().signature, trial.inventory.signature);
        assert_eq!(read.inventory().access, Access::ReadSyntheticCopy);
        trial.refuses(Refusal::ProcessMismatch, |t| {
            t.host.process = other.host.process
        });
        for registration in [
            wrong_view,
            Registration::MachineWide,
            Registration::MissingOrUnknown,
        ] {
            trial.refuses(Refusal::RegistrationMismatch, |t| {
                t.inventory.registration = registration
            });
        }
        trial.refuses(Refusal::SignatureRequired, |t| {
            t.inventory.signature = other.inventory.signature
        });
        trial.refuses(Refusal::UntrustedPublisher, |t| {
            t.approval.publisher_sha256 = Digest([8; 32])
        });
        trial.refuses(Refusal::AccessDenied, |t| {
            t.inventory.access = Access::EditSyntheticCopy
        });
        trial.inventory.access = Access::EditSyntheticCopy;
        trial.approval.allow_copy_edits = true;
        assert_eq!(trial.plan()?.inventory().access, Access::EditSyntheticCopy);
        trial.refuses(Refusal::AccessDenied, |t| {
            t.inventory.access = Access::OutsideSandbox
        });
    }
    Ok(())
}

#[test]
fn exit_must_restore_the_profile_for_the_exact_approved_office_target() -> Result<(), Refusal> {
    for trial in trials() {
        let plan = trial.plan()?;
        assert_eq!(plan.inventory().sample, trial.approval.original);
        assert_eq!(plan.restore_point_sha256(), BASELINE);
        let clean = ExitEvidence {
            sample: trial.approval.original,
            environment: Environment::IsolatedWindowsSynthetic,
            production_untouched: true,
            process_stopped: true,
            scratch_discarded: true,
            restored_profile_sha256: Some(BASELINE),
        };
        let reject = |reason, change: fn(&mut ExitEvidence)| {
            let mut exit = clean;
            change(&mut exit);
            assert_eq!(plan.verify_exit(&exit), Err(reason), "{exit:?}");
        };
        reject(Refusal::SampleMismatch, |e| e.sample.office_build[3] += 1);
        reject(Refusal::ScopeMismatch, |e| e.sample.scope.user_id += 1);
        reject(Refusal::IsolationRequired, |e| {
            e.environment = Environment::OtherOrUnknown
        });
        reject(Refusal::RestoreMismatch, |e| {
            e.restored_profile_sha256 = Some(e.sample.package_sha256);
        });
        reject(Refusal::CleanupIncomplete, |e| e.process_stopped = false);
        reject(Refusal::CleanupIncomplete, |e| e.scratch_discarded = false);
        reject(Refusal::ProductionChange, |e| {
            e.production_untouched = false
        });
        plan.verify_exit(&clean)?;
    }
    Ok(())
}
