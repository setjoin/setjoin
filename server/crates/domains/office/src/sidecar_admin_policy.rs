//! ARCH-048 in-memory release assessment. No launch authority or runtime state.
#![forbid(unsafe_code)]

use crate::craft_sidecar_catalog::{
    CraftAppTier, CraftLicense, CraftSidecarAppEntry, CRAFT_SIDECAR_CATALOG,
};

const DUAL_LICENSE: &str = "MIT OR Apache-2.0";

/// Independently approved release metadata, supplied by the trusted host.
#[derive(Debug, Clone, Copy)]
pub struct ArtifactPin<'a> {
    pub app_id: &'a str,
    pub upstream_commit_sha: &'a str,
    pub source_archive_sha256: &'a str,
}

#[derive(Debug, Clone)]
pub struct ResolvedDependency<'a> {
    pub name: &'a str,
    pub spdx: &'a str,
    /// Include functional classes such as "cloud" even for differently named crates.
    pub classes: &'a [&'a str],
}

#[derive(Debug, Clone)]
pub struct BundledAsset<'a> {
    pub name: &'a str,
    pub provenance: &'a str,
    pub spdx: &'a str,
}

#[derive(Debug, Clone)]
pub struct ArtifactQualification<'a> {
    pub app_id: &'a str,
    pub repo_name: &'a str,
    pub upstream_commit_sha: &'a str,
    pub source_archive_sha256: &'a str,
    pub declared_spdx: &'a str,
    pub mit_license_sha256: &'a str,
    pub apache_license_sha256: &'a str,
    pub resolved_dependencies: Vec<ResolvedDependency<'a>>,
    pub bundled_assets: Vec<BundledAsset<'a>>,
    pub artifact_kind: CraftAppTier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    UnregisteredApp,
    DesktopOnly,
    MissingQualification,
    WrongArtifact,
    InvalidCommit,
    InvalidArchive,
    DisallowedLicense,
    InvalidLicenseDigest,
    ForbiddenDependency,
    InvalidAsset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarAdminEntry {
    pub app_id: &'static str,
    pub repo_name: &'static str,
    pub license: &'static str,
    pub tier: CraftAppTier,
    pub server_eligible: bool,
    pub enabled: bool,
    /// None until an inventory is supplied for this exact artifact.
    pub forbidden_dependencies: Option<bool>,
    pub qualification: Result<(), PolicyError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarAdminSnapshot {
    pub entries: Vec<SidecarAdminEntry>,
}

pub struct SidecarAdminPolicy {
    snapshot: SidecarAdminSnapshot,
}

impl SidecarAdminPolicy {
    pub fn default_off() -> Self {
        let entries = CRAFT_SIDECAR_CATALOG
            .iter()
            .map(|app| SidecarAdminEntry {
                app_id: app.id,
                repo_name: app.repo,
                license: match app.license {
                    CraftLicense::MitOrApache2 => DUAL_LICENSE,
                    CraftLicense::Apache2Only => "Apache-2.0",
                    CraftLicense::Agpl3Only => "AGPL-3.0-only",
                },
                tier: app.tier,
                server_eligible: app.tier != CraftAppTier::OperatorDesktopOnly
                    && app.sidecar_allowed_in_server,
                enabled: false,
                forbidden_dependencies: None,
                qualification: Err(PolicyError::MissingQualification),
            })
            .collect();
        Self {
            snapshot: SidecarAdminSnapshot { entries },
        }
    }

    pub fn snapshot(&self) -> &SidecarAdminSnapshot {
        &self.snapshot
    }

    /// Assess a server activation. Only diagnostic status changes, even on success.
    pub fn evaluate_activation_request(
        &mut self,
        pin: ArtifactPin<'_>,
        evidence: Option<&ArtifactQualification<'_>>,
    ) -> Result<(), PolicyError> {
        let (app, entry) = CRAFT_SIDECAR_CATALOG
            .iter()
            .zip(&mut self.snapshot.entries)
            .find(|(app, _)| app.id == pin.app_id)
            .ok_or(PolicyError::UnregisteredApp)?;

        entry.forbidden_dependencies = None;
        entry.qualification = match evidence {
            None => Err(PolicyError::MissingQualification),
            Some(record) => record.validate(app, pin, &mut entry.forbidden_dependencies),
        };
        if !entry.server_eligible {
            return Err(PolicyError::DesktopOnly);
        }
        entry.qualification
    }
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// Exact expressions only. An MIT substring cannot excuse an unreviewed branch.
fn allowed_spdx(spdx: &str) -> bool {
    matches!(spdx, "MIT" | DUAL_LICENSE | "Apache-2.0 OR MIT")
}

impl ResolvedDependency<'_> {
    fn forbidden(&self, app: &CraftSidecarAppEntry) -> bool {
        if !allowed_spdx(self.spdx) {
            return true;
        }
        std::iter::once(self.name)
            .chain(self.classes.iter().copied())
            .any(|label| {
                let normalized = label.to_ascii_lowercase().replace('_', "-");
                label.trim().is_empty()
                    || label.trim() != label
                    || app.forbidden_dep_classes.contains(&normalized.as_str())
            })
    }
}

impl ArtifactQualification<'_> {
    fn validate(
        &self,
        app: &CraftSidecarAppEntry,
        pin: ArtifactPin<'_>,
        forbidden_dependencies: &mut Option<bool>,
    ) -> Result<(), PolicyError> {
        use PolicyError::*;

        if self.app_id != app.id || self.repo_name != app.repo || self.artifact_kind != app.tier {
            return Err(WrongArtifact);
        }
        if !lower_hex(self.upstream_commit_sha, 40)
            || self.upstream_commit_sha != pin.upstream_commit_sha
        {
            return Err(InvalidCommit);
        }
        if !lower_hex(self.source_archive_sha256, 64)
            || self.source_archive_sha256 != pin.source_archive_sha256
        {
            return Err(InvalidArchive);
        }
        let forbidden = self
            .resolved_dependencies
            .iter()
            .any(|dep| dep.forbidden(app));
        *forbidden_dependencies = Some(forbidden);
        if app.license != CraftLicense::MitOrApache2 || self.declared_spdx != DUAL_LICENSE {
            return Err(DisallowedLicense);
        }
        if !lower_hex(self.mit_license_sha256, 64) || !lower_hex(self.apache_license_sha256, 64) {
            return Err(InvalidLicenseDigest);
        }
        if forbidden {
            return Err(ForbiddenDependency);
        }
        if self.bundled_assets.iter().any(|asset| {
            asset.name.trim().is_empty()
                || asset.provenance.trim().is_empty()
                || !allowed_spdx(asset.spdx)
        }) {
            return Err(InvalidAsset);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::craft_sidecar_catalog::{EXCLUDED_NON_APP_REPOS, FORBIDDEN_DEP_CLASSES};
    use CraftAppTier::*;
    use PolicyError::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const ARCHIVE: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const PIN: ArtifactPin<'static> = ArtifactPin {
        app_id: "pdfcraft",
        upstream_commit_sha: COMMIT,
        source_archive_sha256: ARCHIVE,
    };

    fn valid<'a>() -> ArtifactQualification<'a> {
        ArtifactQualification {
            app_id: PIN.app_id,
            repo_name: "storytold/pdfcraft",
            upstream_commit_sha: COMMIT,
            source_archive_sha256: ARCHIVE,
            declared_spdx: "MIT OR Apache-2.0",
            mit_license_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            apache_license_sha256:
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            resolved_dependencies: vec![ResolvedDependency {
                name: "codec",
                spdx: "MIT",
                classes: &[],
            }],
            bundled_assets: vec![BundledAsset {
                name: "icon.svg",
                provenance: "upstream/assets/icon.svg",
                spdx: DUAL_LICENSE,
            }],
            artifact_kind: CoreOfficeEngine,
        }
    }

    fn check(record: &ArtifactQualification<'_>) -> Result<(), PolicyError> {
        SidecarAdminPolicy::default_off().evaluate_activation_request(PIN, Some(record))
    }

    #[test]
    fn catalog_defaults_and_pinned_decisions() {
        let mut policy = SidecarAdminPolicy::default_off();
        let snapshot = policy.snapshot();
        assert_eq!(snapshot.entries.len(), 20);
        let mut counts = [0; 3];
        for entry in &snapshot.entries {
            assert!(!entry.enabled);
            assert_eq!(entry.license, "MIT OR Apache-2.0");
            assert_eq!(entry.server_eligible, entry.tier != OperatorDesktopOnly);
            assert_eq!(entry.qualification, Err(MissingQualification));
            assert_eq!(entry.forbidden_dependencies, None);
            match entry.tier {
                CoreOfficeEngine => counts[0] += 1,
                ThirdPartySidecar => counts[1] += 1,
                OperatorDesktopOnly => {
                    assert_eq!(entry.app_id, "boxcraft");
                    counts[2] += 1;
                }
            }
        }
        assert_eq!(counts, [4, 15, 1]);

        for (index, app) in CRAFT_SIDECAR_CATALOG.iter().enumerate() {
            let pin = ArtifactPin {
                app_id: app.id,
                ..PIN
            };
            let mut record = ArtifactQualification {
                app_id: app.id,
                repo_name: app.repo,
                artifact_kind: app.tier,
                ..valid()
            };
            let decision = policy.evaluate_activation_request(pin, Some(&record));
            let entry = &policy.snapshot().entries[index];
            assert_eq!(entry.app_id, app.id);
            assert_eq!(entry.repo_name, app.repo);
            assert_eq!(entry.tier, app.tier);
            assert_eq!(entry.qualification, Ok(()));
            assert_eq!(entry.forbidden_dependencies, Some(false));
            if app.id == "boxcraft" {
                assert_eq!(decision, Err(DesktopOnly));
                record.artifact_kind = ThirdPartySidecar;
                assert_eq!(
                    policy.evaluate_activation_request(pin, Some(&record)),
                    Err(DesktopOnly)
                );
                assert_eq!(
                    policy.snapshot().entries[index].qualification,
                    Err(WrongArtifact)
                );
            } else {
                assert_eq!(decision, Ok(()));
            }
        }
        assert!(policy.snapshot().entries.iter().all(|entry| !entry.enabled));
    }

    #[test]
    fn only_registered_apps_can_request_activation() {
        assert_eq!(EXCLUDED_NON_APP_REPOS.len(), 9);
        let mut policy = SidecarAdminPolicy::default_off();
        for id in EXCLUDED_NON_APP_REPOS
            .iter()
            .copied()
            .chain(["tokencraft", "unknown"])
        {
            let pin = ArtifactPin { app_id: id, ..PIN };
            let repo = format!("storytold/{id}");
            for spdx in [DUAL_LICENSE, "AGPL-3.0-only"] {
                let candidate = ArtifactQualification {
                    app_id: id,
                    repo_name: &repo,
                    declared_spdx: spdx,
                    ..valid()
                };
                assert_eq!(
                    policy.evaluate_activation_request(pin, Some(&candidate)),
                    Err(UnregisteredApp)
                );
            }
        }
    }

    #[test]
    fn failed_reassessment_replaces_previous_status() {
        let mut policy = SidecarAdminPolicy::default_off();
        let mut record = valid();
        assert_eq!(
            policy.evaluate_activation_request(PIN, Some(&record)),
            Ok(())
        );
        record.resolved_dependencies[0].classes = &["cloud"];
        assert_eq!(
            policy.evaluate_activation_request(PIN, Some(&record)),
            Err(ForbiddenDependency)
        );
        let pdf = policy
            .snapshot()
            .entries
            .iter()
            .find(|e| e.app_id == PIN.app_id);
        assert_eq!(pdf.and_then(|e| e.forbidden_dependencies), Some(true));
        assert_eq!(
            policy.evaluate_activation_request(PIN, None),
            Err(MissingQualification)
        );
        assert!(policy.snapshot().entries.iter().all(|e| {
            !e.enabled
                && e.qualification == Err(MissingQualification)
                && e.forbidden_dependencies.is_none()
        }));
    }

    #[test]
    fn rejects_identity_tier_and_license_substitutions() {
        assert_eq!(
            check(&ArtifactQualification {
                app_id: "wordcraft",
                ..valid()
            }),
            Err(WrongArtifact)
        );
        assert_eq!(
            check(&ArtifactQualification {
                repo_name: "other/pdfcraft",
                ..valid()
            }),
            Err(WrongArtifact)
        );
        assert_eq!(
            check(&ArtifactQualification {
                artifact_kind: ThirdPartySidecar,
                ..valid()
            }),
            Err(WrongArtifact)
        );
        for declared_spdx in [
            "MIT",
            "Apache-2.0",
            "AGPL-3.0-only",
            "Apache-2.0 OR MIT",
            "",
        ] {
            assert_eq!(
                check(&ArtifactQualification {
                    declared_spdx,
                    ..valid()
                }),
                Err(DisallowedLicense)
            );
        }
        for digest in ["", " ", "abcd", &"A".repeat(64)] {
            assert_eq!(
                check(&ArtifactQualification {
                    mit_license_sha256: digest,
                    ..valid()
                }),
                Err(InvalidLicenseDigest)
            );
            assert_eq!(
                check(&ArtifactQualification {
                    apache_license_sha256: digest,
                    ..valid()
                }),
                Err(InvalidLicenseDigest)
            );
        }
    }

    #[test]
    fn malformed_even_if_pinned_and_valid_but_different_hashes_fail() {
        let mut policy = SidecarAdminPolicy::default_off();
        for bad in ["", "abc", &"A".repeat(40), &"g".repeat(40), ARCHIVE] {
            let pin = ArtifactPin {
                upstream_commit_sha: bad,
                ..PIN
            };
            let record = ArtifactQualification {
                upstream_commit_sha: bad,
                ..valid()
            };
            assert_eq!(
                policy.evaluate_activation_request(pin, Some(&record)),
                Err(InvalidCommit)
            );
        }
        for bad in ["", COMMIT, &"F".repeat(64), &"z".repeat(64)] {
            let pin = ArtifactPin {
                source_archive_sha256: bad,
                ..PIN
            };
            let record = ArtifactQualification {
                source_archive_sha256: bad,
                ..valid()
            };
            assert_eq!(
                policy.evaluate_activation_request(pin, Some(&record)),
                Err(InvalidArchive)
            );
        }
        assert_eq!(
            check(&ArtifactQualification {
                upstream_commit_sha: &"a".repeat(40),
                ..valid()
            }),
            Err(InvalidCommit)
        );
        assert_eq!(
            check(&ArtifactQualification {
                source_archive_sha256: &"b".repeat(64),
                ..valid()
            }),
            Err(InvalidArchive)
        );
    }

    #[test]
    fn checks_every_package_and_asset() {
        for spdx in [
            "AGPL-3.0-only",
            "GPL-3.0-only",
            "SSPL-1.0",
            "BUSL-1.1",
            "LGPL-2.1-only",
            "Apache-2.0",
            "MIT OR GPL-3.0-only",
            "MIT AND unknown",
            "UNKNOWN",
            "",
            " ",
        ] {
            let mut record = valid();
            record.bundled_assets.push(BundledAsset {
                name: "logo",
                provenance: "artist",
                spdx,
            });
            assert_eq!(check(&record), Err(InvalidAsset));
            record.resolved_dependencies.push(ResolvedDependency {
                name: "extra",
                spdx,
                classes: &[],
            });
            assert_eq!(check(&record), Err(ForbiddenDependency));
        }
        for name in FORBIDDEN_DEP_CLASSES
            .iter()
            .copied()
            .chain(["HTTP_Server", " "])
        {
            let mut record = valid();
            record.resolved_dependencies[0].name = name;
            assert_eq!(check(&record), Err(ForbiddenDependency));
        }
        let mut record = valid();
        record.bundled_assets[0].provenance = " \t";
        assert_eq!(check(&record), Err(InvalidAsset));
        let mut record = valid();
        record.bundled_assets[0].name = "";
        assert_eq!(check(&record), Err(InvalidAsset));
    }
}
