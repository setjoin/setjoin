//! ARCH-048 catalog metadata only. Admission neither loads an engine nor enables it.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CraftAppTier {
    CoreOfficeEngine,
    ThirdPartySidecar,
    OperatorDesktopOnly,
}

impl CraftAppTier {
    const fn allows_server(self) -> bool {
        matches!(self, Self::CoreOfficeEngine | Self::ThirdPartySidecar)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CraftLicense {
    MitOrApache2,
    Apache2Only,
    Agpl3Only,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CraftSidecarAppEntry {
    pub id: &'static str,
    pub repo: &'static str,
    pub license: CraftLicense,
    pub tier: CraftAppTier,
    pub default_enabled: bool,
    pub sidecar_allowed_in_server: bool,
    pub forbidden_dep_classes: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CraftAdmissionError {
    DisallowedLicense,
    MustDefaultOff,
    ServerSidecarForbidden,
    NonAppInfraExcluded,
    UnknownApp,
    DuplicateApp,
}

pub const FORBIDDEN_DEP_CLASSES: &[&str] = &[
    "egui",
    "eframe",
    "winit",
    "artcraft-account",
    "suite-account",
    "cloud",
    "http-server",
];

pub const EXCLUDED_NON_APP_REPOS: &[&str] = &[
    "artcraft",
    "autocraft",
    "craft-launcher",
    "craft-repo-status-app",
    "artcraft-services",
    "craft-wiki",
    "craft-skills",
    "craft-pr-review-tool",
    "craft-libs",
];

pub const EXCLUDED_AGPL_APPS: &[&str] = &["tokencraft"];

macro_rules! app {
    ($id:literal, $tier:ident) => {
        CraftSidecarAppEntry {
            id: $id,
            repo: concat!("storytold/", $id),
            license: CraftLicense::MitOrApache2,
            tier: CraftAppTier::$tier,
            default_enabled: false,
            sidecar_allowed_in_server: CraftAppTier::$tier.allows_server(),
            forbidden_dep_classes: FORBIDDEN_DEP_CLASSES,
        }
    };
}

pub const CRAFT_SIDECAR_CATALOG: &[CraftSidecarAppEntry] = &[
    app!("pdfcraft", CoreOfficeEngine),
    app!("wordcraft", CoreOfficeEngine),
    app!("gridcraft", CoreOfficeEngine),
    app!("deckcraft", CoreOfficeEngine),
    app!("photocraft", ThirdPartySidecar),
    app!("filmcraft", ThirdPartySidecar),
    app!("lightcraft", ThirdPartySidecar),
    app!("vectorcraft", ThirdPartySidecar),
    app!("effectcraft", ThirdPartySidecar),
    app!("cadcraft", ThirdPartySidecar),
    app!("figcraft", ThirdPartySidecar),
    app!("designcraft", ThirdPartySidecar),
    app!("soundcraft", ThirdPartySidecar),
    app!("texturecraft", ThirdPartySidecar),
    app!("anicraft", ThirdPartySidecar),
    app!("materialcraft", ThirdPartySidecar),
    app!("loopcraft", ThirdPartySidecar),
    app!("stencilcraft", ThirdPartySidecar),
    app!("fontcraft", ThirdPartySidecar),
    app!("boxcraft", OperatorDesktopOnly),
];

pub fn lookup(id: &str) -> Option<&'static CraftSidecarAppEntry> {
    CRAFT_SIDECAR_CATALOG.iter().find(|entry| entry.id == id)
}

/// Require a registered ID and tier. A caller cannot promote a desktop app
/// by supplying a different tier or relabel an excluded app as MIT OR Apache-2.0.
pub fn validate_candidate(
    id: &str,
    license: CraftLicense,
    tier: CraftAppTier,
    default_enabled: bool,
    sidecar_allowed_in_server: bool,
) -> Result<(), CraftAdmissionError> {
    use CraftAdmissionError::*;

    if license != CraftLicense::MitOrApache2 || EXCLUDED_AGPL_APPS.contains(&id) {
        return Err(DisallowedLicense);
    }
    if EXCLUDED_NON_APP_REPOS.contains(&id) {
        return Err(NonAppInfraExcluded);
    }
    if default_enabled {
        return Err(MustDefaultOff);
    }
    let registered = lookup(id).ok_or(UnknownApp)?;
    let server_allowed = tier.allows_server() && registered.sidecar_allowed_in_server;
    if sidecar_allowed_in_server && !server_allowed {
        return Err(ServerSidecarForbidden);
    }
    if tier != registered.tier {
        return Err(UnknownApp);
    }
    Ok(())
}

/// Check each registration and reject duplicate IDs or repositories in the slice.
/// UnknownApp also covers substitutions of the repository or dependency policy.
pub fn validate_catalog(entries: &[CraftSidecarAppEntry]) -> Result<(), CraftAdmissionError> {
    for (index, entry) in entries.iter().enumerate() {
        validate_candidate(
            entry.id,
            entry.license,
            entry.tier,
            entry.default_enabled,
            entry.sidecar_allowed_in_server,
        )?;
        if entries[..index]
            .iter()
            .any(|other| other.id == entry.id || other.repo == entry.repo)
        {
            return Err(CraftAdmissionError::DuplicateApp);
        }
        if entry.repo.strip_prefix("storytold/") != Some(entry.id)
            || entry.forbidden_dep_classes != FORBIDDEN_DEP_CLASSES
        {
            return Err(CraftAdmissionError::UnknownApp);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use CraftAdmissionError::*;
    use CraftAppTier::*;
    use CraftLicense::*;

    #[test]
    fn catalog_has_exact_20_mit_or_apache2_default_off_entries() {
        assert_eq!(CRAFT_SIDECAR_CATALOG.len(), 20);
        assert_eq!(validate_catalog(CRAFT_SIDECAR_CATALOG), Ok(()));
        let mut ids = BTreeSet::new();
        let mut repos = BTreeSet::new();
        let mut counts = [0; 3];
        for entry in CRAFT_SIDECAR_CATALOG {
            assert!(ids.insert(entry.id));
            assert!(repos.insert(entry.repo));
            assert_eq!(entry.repo, format!("storytold/{}", entry.id));
            assert_eq!(lookup(entry.id), Some(entry));
            assert_eq!(entry.license, MitOrApache2);
            assert!(!entry.default_enabled);
            assert_eq!(
                entry.forbidden_dep_classes,
                &[
                    "egui",
                    "eframe",
                    "winit",
                    "artcraft-account",
                    "suite-account",
                    "cloud",
                    "http-server",
                ]
            );
            let server_allowed = entry.tier != OperatorDesktopOnly;
            assert_eq!(entry.sidecar_allowed_in_server, server_allowed);
            match entry.tier {
                CoreOfficeEngine => counts[0] += 1,
                ThirdPartySidecar => counts[1] += 1,
                OperatorDesktopOnly => counts[2] += 1,
            }
        }
        assert_eq!(counts, [4, 15, 1]);
        for id in ["pdfcraft", "wordcraft", "gridcraft", "deckcraft"] {
            assert_eq!(lookup(id).map(|app| app.tier), Some(CoreOfficeEngine));
        }
        for id in [
            "photocraft",
            "filmcraft",
            "lightcraft",
            "vectorcraft",
            "effectcraft",
            "cadcraft",
            "figcraft",
            "designcraft",
            "soundcraft",
            "texturecraft",
            "anicraft",
            "materialcraft",
            "loopcraft",
            "stencilcraft",
            "fontcraft",
        ] {
            assert_eq!(lookup(id).map(|app| app.tier), Some(ThirdPartySidecar));
        }
    }

    #[test]
    fn boxcraft_is_operator_desktop_only() {
        let policy = lookup("boxcraft").map(|app| (app.tier, app.sidecar_allowed_in_server));
        assert_eq!(policy, Some((OperatorDesktopOnly, false)));
        assert_eq!(
            validate_candidate("boxcraft", MitOrApache2, OperatorDesktopOnly, false, false),
            Ok(())
        );
    }

    #[test]
    fn rejects_non_mit_and_agpl3_licenses() {
        assert_eq!(lookup("tokencraft"), None);
        for (id, license) in [
            ("tokencraft", Agpl3Only),
            ("tokencraft", MitOrApache2),
            ("photocraft", Agpl3Only),
            ("photocraft", Apache2Only),
            ("pdfcraft", Apache2Only),
        ] {
            assert_eq!(
                validate_candidate(id, license, ThirdPartySidecar, false, true),
                Err(DisallowedLicense)
            );
        }
    }

    #[test]
    fn rejects_default_enabled_entry() {
        let mut entry = app!("pdfcraft", CoreOfficeEngine);
        entry.default_enabled = true;
        assert_eq!(validate_catalog(&[entry]), Err(MustDefaultOff));
    }

    #[test]
    fn rejects_operator_desktop_only_in_server() {
        for tier in [OperatorDesktopOnly, ThirdPartySidecar, CoreOfficeEngine] {
            assert_eq!(
                validate_candidate("boxcraft", MitOrApache2, tier, false, true),
                Err(ServerSidecarForbidden)
            );
        }
        assert_eq!(
            validate_candidate("pdfcraft", MitOrApache2, OperatorDesktopOnly, false, true),
            Err(ServerSidecarForbidden)
        );
    }

    #[test]
    fn rejects_non_app_infra_repos() {
        for id in [
            "artcraft",
            "autocraft",
            "craft-launcher",
            "craft-repo-status-app",
            "artcraft-services",
            "craft-wiki",
            "craft-skills",
            "craft-pr-review-tool",
            "craft-libs",
        ] {
            assert_eq!(lookup(id), None);
            assert_eq!(
                validate_candidate(id, MitOrApache2, ThirdPartySidecar, false, true),
                Err(NonAppInfraExcluded)
            );
        }
    }

    #[test]
    fn rejects_unknown_and_duplicate_entries() {
        assert_eq!(lookup("othercraft"), None);
        let unknown = app!("othercraft", ThirdPartySidecar);
        assert_eq!(validate_catalog(&[unknown]), Err(UnknownApp));
        let pdf = app!("pdfcraft", CoreOfficeEngine);
        assert_eq!(validate_catalog(&[pdf, pdf]), Err(DuplicateApp));
        let mut word = app!("wordcraft", CoreOfficeEngine);
        word.repo = pdf.repo;
        assert_eq!(validate_catalog(&[pdf, word]), Err(DuplicateApp));
    }

    #[test]
    fn rejects_substituted_registration_metadata() {
        let pdf = app!("pdfcraft", CoreOfficeEngine);
        let mut changed = pdf;
        changed.tier = ThirdPartySidecar;
        assert_eq!(validate_catalog(&[changed]), Err(UnknownApp));
        changed = pdf;
        changed.repo = "other/pdfcraft";
        assert_eq!(validate_catalog(&[changed]), Err(UnknownApp));
        changed = pdf;
        changed.forbidden_dep_classes = &[];
        assert_eq!(validate_catalog(&[changed]), Err(UnknownApp));
    }
}
