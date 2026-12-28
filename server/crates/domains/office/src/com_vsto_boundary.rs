//! I11 Stage A (#1051). Check synthetic inventory and exit evidence in memory.
//! No Windows calls, package execution, signature validation or launch authority.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Digest;
use sha2::{Digest as ShaDigest, Sha256};

pub const MAX_PACKAGE_BYTES: usize = 67_108_864;
const EMPTY_DIGEST: Digest = Digest([0; 32]);

/// Windows major, minor, build and revision in numeric comparison order.
/// All zeros indicate a missing version and cannot satisfy a requirement.
pub type Version = [u16; 4];

/// One fresh run per isolated user profile and sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: u64,
    pub user_id: u64,
    pub run_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Environment {
    IsolatedWindowsSynthetic,
    Production,
    OtherOrUnknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfficeApp {
    Word,
    Excel,
    PowerPoint,
    ClassicOutlook,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    X86,
    X64,
    Unsupported,
}

/// Classify incomplete or unmodelled dependency sets as Unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddIn {
    NativeCom {
        /// None means the original has no dynamic VC runtime dependency.
        min_vc_runtime: Option<Version>,
    },
    Vsto {
        min_dotnet_framework: Version,
        min_vsto_runtime: Version,
    },
    WebAddIn,
    Rewrite,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub scope: Scope,
    pub sample_id: u64,
    pub package_sha256: Digest,
    pub package_version: Version,
    pub add_in: AddIn,
    pub app: OfficeApp,
    pub office_build: Version,
    pub process: Architecture,
}

/// Current independent authorization for one original package. Withhold on
/// expiry, revocation, uncertain provenance or missing approval.
#[derive(Clone, Copy, Debug)]
pub struct Approval {
    pub original: Sample,
    /// SHA-256 of the approved signing certificate in DER form.
    pub publisher_sha256: Digest,
    pub allow_copy_edits: bool,
}

/// Trusted host verdict and signing certificate digest for this package.
/// VSTO requires both deployment and application manifests to be verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signature {
    TrustedAuthenticode(Digest),
    TrustedVstoManifests(Digest),
    Missing,
    Untrusted,
}

/// The complete requested access, including any installer actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    ReadSyntheticCopy,
    EditSyntheticCopy,
    OutsideSandbox,
    Unknown,
}

/// Resolved per-user bindings must point to this sample in the isolated
/// profile, including the Office add-in entry and class or manifest target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Registration {
    UserComClass(Architecture),
    UserVstoManifest(Architecture),
    MachineWide,
    MissingOrUnknown,
}

#[derive(Clone, Copy, Debug)]
pub struct Inventory {
    pub sample: Sample,
    pub signature: Signature,
    pub registration: Registration,
    pub access: Access,
}

/// Supply the Office process architecture and the runtimes available to
/// that process. The OS architecture alone cannot establish compatibility.
#[derive(Clone, Copy, Debug)]
pub struct Host {
    pub scope: Scope,
    pub environment: Environment,
    pub app: OfficeApp,
    pub office_build: Version,
    pub process: Architecture,
    pub vc_runtime: Option<Version>,
    pub dotnet_framework: Option<Version>,
    pub vsto_runtime: Option<Version>,
    /// Only supply for a restorable pre-trial snapshot covering the isolated
    /// profile, Office configuration, registration and files.
    pub restore_point_sha256: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    ScopeMismatch,
    IsolationRequired,
    UnknownAddIn,
    WebHostRequired,
    OriginalRequired,
    ApprovalRequired,
    SampleMismatch,
    PackageSize,
    PackageDigest,
    PackageVersion,
    SignatureRequired,
    UntrustedPublisher,
    AccessDenied,
    WrongHost,
    OfficeBuild,
    ProcessMismatch,
    RegistrationMismatch,
    VcRuntime,
    DotNetFramework,
    VstoRuntime,
    RestorePointRequired,
    ProductionChange,
    CleanupIncomplete,
    RestoreMismatch,
}

fn meets(installed: Option<Version>, minimum: Version) -> bool {
    minimum != [0; 4] && installed.is_some_and(|version| version >= minimum)
}

fn check_package_size(len: usize) -> Result<(), Refusal> {
    if !(1..=MAX_PACKAGE_BYTES).contains(&len) {
        return Err(Refusal::PackageSize);
    }
    Ok(())
}

impl Inventory {
    fn check_package(&self, approval: &Approval, bytes: &[u8]) -> Result<(), Refusal> {
        let sample = self.sample;
        let pin = approval.original;
        if sample.package_version == [0; 4] || sample.package_version != pin.package_version {
            return Err(Refusal::PackageVersion);
        }
        if pin.package_sha256 == EMPTY_DIGEST || sample.package_sha256 != pin.package_sha256 {
            return Err(Refusal::PackageDigest);
        }
        if sample.sample_id == 0 || sample != pin {
            return Err(Refusal::SampleMismatch);
        }
        check_package_size(bytes.len())?;
        if Digest(Sha256::digest(bytes).into()) != pin.package_sha256 {
            return Err(Refusal::PackageDigest);
        }
        let publisher = match (sample.add_in, self.signature) {
            (AddIn::NativeCom { .. }, Signature::TrustedAuthenticode(sha))
            | (AddIn::Vsto { .. }, Signature::TrustedVstoManifests(sha)) => sha,
            (_, Signature::Untrusted) => return Err(Refusal::UntrustedPublisher),
            _ => return Err(Refusal::SignatureRequired),
        };
        if publisher == EMPTY_DIGEST || publisher != approval.publisher_sha256 {
            return Err(Refusal::UntrustedPublisher);
        }
        match self.access {
            Access::ReadSyntheticCopy => Ok(()),
            Access::EditSyntheticCopy if approval.allow_copy_edits => Ok(()),
            _ => Err(Refusal::AccessDenied),
        }
    }

    fn check_host(&self, host: &Host) -> Result<(), Refusal> {
        let sample = self.sample;
        if host.app == OfficeApp::Unsupported || host.app != sample.app {
            return Err(Refusal::WrongHost);
        }
        if host.office_build == [0; 4] || host.office_build != sample.office_build {
            return Err(Refusal::OfficeBuild);
        }
        if host.process == Architecture::Unsupported || host.process != sample.process {
            return Err(Refusal::ProcessMismatch);
        }
        match sample.add_in {
            AddIn::NativeCom { min_vc_runtime } => {
                if self.registration != Registration::UserComClass(host.process) {
                    return Err(Refusal::RegistrationMismatch);
                }
                if min_vc_runtime.is_some_and(|min| !meets(host.vc_runtime, min)) {
                    return Err(Refusal::VcRuntime);
                }
            }
            AddIn::Vsto {
                min_dotnet_framework,
                min_vsto_runtime,
            } => {
                if self.registration != Registration::UserVstoManifest(host.process) {
                    return Err(Refusal::RegistrationMismatch);
                }
                if !meets(host.dotnet_framework, min_dotnet_framework) {
                    return Err(Refusal::DotNetFramework);
                }
                if !meets(host.vsto_runtime, min_vsto_runtime) {
                    return Err(Refusal::VstoRuntime);
                }
            }
            AddIn::WebAddIn => return Err(Refusal::WebHostRequired),
            AddIn::Rewrite => return Err(Refusal::OriginalRequired),
            AddIn::Unknown => return Err(Refusal::UnknownAddIn),
        }
        Ok(())
    }
}

/// A refusal leaves the sample at inventory only. Supply independently
/// measured inventory and host facts, never assertions from the package.
pub fn plan_trial(
    host: &Host,
    inventory: &Inventory,
    approval: Option<&Approval>,
    bytes: &[u8],
) -> Result<TrialPlan, Refusal> {
    let scope = host.scope;
    if scope.tenant_id == 0
        || scope.user_id == 0
        || scope.run_id == 0
        || inventory.sample.scope != scope
    {
        return Err(Refusal::ScopeMismatch);
    }
    if host.environment != Environment::IsolatedWindowsSynthetic {
        return Err(Refusal::IsolationRequired);
    }
    let approval = approval.ok_or(Refusal::ApprovalRequired)?;
    if approval.original.scope != scope {
        return Err(Refusal::ScopeMismatch);
    }
    inventory.check_host(host)?;
    inventory.check_package(approval, bytes)?;
    let baseline = host
        .restore_point_sha256
        .filter(|sha| *sha != EMPTY_DIGEST)
        .ok_or(Refusal::RestorePointRequired)?;
    Ok(TrialPlan {
        inventory: *inventory,
        baseline,
    })
}

/// Retain the original plan through normal exit, cancellation or failure.
#[derive(Debug)]
pub struct TrialPlan {
    inventory: Inventory,
    baseline: Digest,
}

#[derive(Clone, Copy, Debug)]
pub struct ExitEvidence {
    pub sample: Sample,
    pub environment: Environment,
    pub production_untouched: bool,
    pub process_stopped: bool,
    pub scratch_discarded: bool,
    pub restored_profile_sha256: Option<Digest>,
}

impl TrialPlan {
    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    pub fn restore_point_sha256(&self) -> Digest {
        self.baseline
    }

    /// Only checks synthetic cleanup evidence. This cannot establish native parity.
    pub fn verify_exit(&self, exit: &ExitEvidence) -> Result<(), Refusal> {
        if exit.sample.scope != self.inventory.sample.scope {
            return Err(Refusal::ScopeMismatch);
        }
        if exit.sample != self.inventory.sample {
            return Err(Refusal::SampleMismatch);
        }
        if exit.environment != Environment::IsolatedWindowsSynthetic {
            return Err(Refusal::IsolationRequired);
        }
        if !exit.production_untouched {
            return Err(Refusal::ProductionChange);
        }
        if !exit.process_stopped || !exit.scratch_discarded {
            return Err(Refusal::CleanupIncomplete);
        }
        if exit.restored_profile_sha256 != Some(self.baseline) {
            return Err(Refusal::RestoreMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
