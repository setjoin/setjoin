//! Independent, default-off Edge checks for ERP navigation (#1967, ARCH-049)
//! and server sidecars (#1536, ARCH-048). The host supplies live policy and
//! verified identity, role and qualification evidence outside the request.
//! No route registration, CompanyTx authority or engine activation occurs here.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Disabled,
    InvalidSession,
    NoBinding,
    InvalidBinding,
    UnknownApp,
    DesktopOnly,
    WrongRepository,
    DisallowedLicense,
    Unqualified,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CompanyScope {
    pub tenant_id: i64,
    pub company_id: i64,
    pub subject_id: i64,
}

#[derive(Clone, Copy)]
pub struct ErpSession {
    pub scope: CompanyScope,
    pub guest: bool,
    pub issued_at_utc_ms: i64,
    pub expires_at_utc_ms: i64,
}

/// A verified presentation role from the host's current company snapshot.
/// The host owns the mapping from database permissions to shell roles.
#[derive(Clone, Copy)]
pub struct ShellBinding<'a> {
    pub scope: CompanyScope,
    pub role: &'a str,
    pub active: bool,
}

// Keep the preview vocabulary and order aligned with shellGate.ts.
const NAVIGATION: &[(&str, &[&str])] = &[
    ("accounting", &["accountant", "cfo"]),
    ("crm", &["sales"]),
    ("sales", &["sales"]),
    ("purchasing", &["buyer"]),
    ("inventory", &["warehouse"]),
    ("manufacturing", &["production"]),
    ("hr", &["hr"]),
    ("expenses", &["employee", "hr"]),
    ("reports", &["accountant", "cfo"]),
    ("consolidation", &["group-consolidation"]),
];

#[derive(Default)]
pub struct ErpShellGate {
    pub enabled: bool,
    pub session: Option<ErpSession>,
}

impl ErpShellGate {
    /// Return only visible module IDs in navigation order. UTC timestamps are
    /// Unix milliseconds. The session interval includes issuance and excludes expiry.
    pub fn visible_modules(
        &self,
        bindings: &[ShellBinding<'_>],
        now_utc_ms: i64,
    ) -> Result<Vec<&'static str>, Denial> {
        if !self.enabled {
            return Err(Denial::Disabled);
        }
        let session = self.session.ok_or(Denial::InvalidSession)?;
        let scope = session.scope;
        if session.guest
            || scope.tenant_id <= 0
            || scope.company_id <= 0
            || scope.subject_id <= 0
            || session.issued_at_utc_ms < 0
            || !(session.issued_at_utc_ms..session.expires_at_utc_ms).contains(&now_utc_ms)
        {
            return Err(Denial::InvalidSession);
        }

        // A conflicting revocation must deny in either input order. Only known
        // roles enter the map, bounding it independently of the binding count.
        let mut roles = BTreeMap::new();
        for binding in bindings.iter().filter(|binding| binding.scope == scope) {
            if !NAVIGATION
                .iter()
                .any(|(_, allowed)| allowed.contains(&binding.role))
                || roles
                    .insert(binding.role, binding.active)
                    .is_some_and(|prior| prior != binding.active)
            {
                return Err(Denial::InvalidBinding);
            }
        }
        let modules: Vec<_> = NAVIGATION
            .iter()
            .filter(|(_, allowed)| allowed.iter().any(|role| roles.get(*role) == Some(&true)))
            .map(|&(module, _)| module)
            .collect();
        if modules.is_empty() {
            return Err(Denial::NoBinding);
        }
        Ok(modules)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarTier {
    CoreOfficeEngine,
    ThirdPartySidecar,
    OperatorDesktopOnly,
}

/// Edge projection of the Office catalog in ARCH-048 order. The tier comes
/// exclusively from this list. Registration grants no rollout or qualification.
pub const SIDECAR_CATALOG: [(&str, SidecarTier); 20] = {
    use SidecarTier::*;
    [
        ("pdfcraft", CoreOfficeEngine),
        ("wordcraft", CoreOfficeEngine),
        ("gridcraft", CoreOfficeEngine),
        ("deckcraft", CoreOfficeEngine),
        ("photocraft", ThirdPartySidecar),
        ("filmcraft", ThirdPartySidecar),
        ("lightcraft", ThirdPartySidecar),
        ("vectorcraft", ThirdPartySidecar),
        ("effectcraft", ThirdPartySidecar),
        ("cadcraft", ThirdPartySidecar),
        ("figcraft", ThirdPartySidecar),
        ("designcraft", ThirdPartySidecar),
        ("soundcraft", ThirdPartySidecar),
        ("texturecraft", ThirdPartySidecar),
        ("anicraft", ThirdPartySidecar),
        ("materialcraft", ThirdPartySidecar),
        ("loopcraft", ThirdPartySidecar),
        ("stencilcraft", ThirdPartySidecar),
        ("fontcraft", ThirdPartySidecar),
        ("boxcraft", OperatorDesktopOnly),
    ]
};

/// Host rollout for one domain and app. Supply the digest only after verifying
/// the pinned bytes, licenses and isolated headless inventory through Stage A.
#[derive(Default)]
pub struct SidecarGate<'a> {
    pub enabled: bool,
    pub domain_id: i64,
    pub app_id: &'a str,
    pub qualified_digest: Option<&'a str>,
}

/// Metadata of the actual artifact under consideration.
#[derive(Clone, Copy)]
pub struct SidecarCandidate<'a> {
    pub app_id: &'a str,
    pub repo: &'a str,
    pub declared_spdx: &'a str,
    pub digest: &'a str,
}

impl SidecarGate<'_> {
    /// Check the authenticated domain and exact app pin. The sole admitted
    /// app license class is the canonical dual declaration. No substring,
    /// normalization or fallback to dependency licensing rules is allowed.
    pub fn admit(
        &self,
        domain_id: i64,
        candidate: SidecarCandidate<'_>,
    ) -> Result<SidecarTier, Denial> {
        if !self.enabled {
            return Err(Denial::Disabled);
        }
        let &(_, tier) = SIDECAR_CATALOG
            .iter()
            .find(|(id, _)| *id == candidate.app_id)
            .ok_or(Denial::UnknownApp)?;
        match tier {
            SidecarTier::OperatorDesktopOnly => return Err(Denial::DesktopOnly),
            SidecarTier::CoreOfficeEngine | SidecarTier::ThirdPartySidecar => {}
        }
        if candidate.repo.strip_prefix("storytold/") != Some(candidate.app_id) {
            return Err(Denial::WrongRepository);
        }
        if candidate.declared_spdx != "MIT OR Apache-2.0" {
            return Err(Denial::DisallowedLicense);
        }
        if domain_id <= 0
            || domain_id != self.domain_id
            || self.app_id != candidate.app_id
            || self.qualified_digest != Some(candidate.digest)
            || !candidate.digest.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        {
            return Err(Denial::Unqualified);
        }
        Ok(tier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: CompanyScope = CompanyScope {
        tenant_id: 1,
        company_id: 2,
        subject_id: 3,
    };
    const SESSION: ErpSession = ErpSession {
        scope: SCOPE,
        guest: false,
        issued_at_utc_ms: 100,
        expires_at_utc_ms: 200,
    };
    const SALES: ShellBinding<'static> = ShellBinding {
        scope: SCOPE,
        role: "sales",
        active: true,
    };
    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PDF: SidecarCandidate<'static> = SidecarCandidate {
        app_id: "pdfcraft",
        repo: "storytold/pdfcraft",
        declared_spdx: "MIT OR Apache-2.0",
        digest: DIGEST,
    };

    fn shell(session: ErpSession) -> ErpShellGate {
        ErpShellGate {
            enabled: true,
            session: Some(session),
        }
    }

    fn enabled(app_id: &str) -> SidecarGate<'_> {
        SidecarGate {
            enabled: true,
            domain_id: 1,
            app_id,
            qualified_digest: Some(DIGEST),
        }
    }

    #[test]
    fn evidence_alone_never_enables_either_gate() {
        let erp = ErpShellGate {
            session: Some(SESSION),
            ..ErpShellGate::default()
        };
        assert_eq!(erp.visible_modules(&[SALES], 100), Err(Denial::Disabled));
        assert_eq!(SidecarGate::default().admit(1, PDF), Err(Denial::Disabled));
        for (app_id, _) in SIDECAR_CATALOG {
            let gate = SidecarGate {
                enabled: false,
                ..enabled(app_id)
            };
            let repo = format!("storytold/{app_id}");
            let candidate = SidecarCandidate {
                app_id,
                repo: &repo,
                ..PDF
            };
            assert_eq!(gate.admit(1, candidate), Err(Denial::Disabled));
        }
    }

    #[test]
    fn session_window_is_half_open_and_never_wraps() {
        let gate = shell(SESSION);
        for now in [100, 199] {
            assert_eq!(
                gate.visible_modules(&[SALES], now),
                Ok(vec!["crm", "sales"])
            );
        }
        for now in [i64::MIN, 99, 200, i64::MAX] {
            assert_eq!(
                gate.visible_modules(&[SALES], now),
                Err(Denial::InvalidSession)
            );
        }
        for (issued_at_utc_ms, expires_at_utc_ms) in [(-1, 200), (100, 100), (200, 100)] {
            let invalid = shell(ErpSession {
                issued_at_utc_ms,
                expires_at_utc_ms,
                ..SESSION
            });
            assert_eq!(
                invalid.visible_modules(&[SALES], 100),
                Err(Denial::InvalidSession)
            );
        }
        let last = shell(ErpSession {
            expires_at_utc_ms: i64::MAX,
            ..SESSION
        });
        assert!(last.visible_modules(&[SALES], i64::MAX - 1).is_ok());
        assert_eq!(
            last.visible_modules(&[SALES], i64::MAX),
            Err(Denial::InvalidSession)
        );
    }

    #[test]
    fn requires_a_live_member_in_exactly_the_active_scope() {
        let missing = ErpShellGate {
            enabled: true,
            session: None,
        };
        let guest = shell(ErpSession {
            guest: true,
            ..SESSION
        });
        for gate in [missing, guest] {
            assert_eq!(
                gate.visible_modules(&[SALES], 100),
                Err(Denial::InvalidSession)
            );
        }
        for scope in [
            CompanyScope {
                tenant_id: 0,
                ..SCOPE
            },
            CompanyScope {
                company_id: -1,
                ..SCOPE
            },
            CompanyScope {
                subject_id: 0,
                ..SCOPE
            },
        ] {
            let gate = shell(ErpSession { scope, ..SESSION });
            let binding = ShellBinding { scope, ..SALES };
            assert_eq!(
                gate.visible_modules(&[binding], 100),
                Err(Denial::InvalidSession)
            );
        }
        let gate = shell(SESSION);
        assert_eq!(gate.visible_modules(&[], 100), Err(Denial::NoBinding));
        for scope in [
            CompanyScope {
                tenant_id: 9,
                ..SCOPE
            },
            CompanyScope {
                company_id: 9,
                ..SCOPE
            },
            CompanyScope {
                subject_id: 9,
                ..SCOPE
            },
        ] {
            let foreign = ShellBinding {
                scope,
                role: "cfo",
                ..SALES
            };
            assert_eq!(
                gate.visible_modules(&[foreign], 100),
                Err(Denial::NoBinding)
            );
            assert_eq!(
                gate.visible_modules(&[foreign, SALES], 100),
                Ok(vec!["crm", "sales"])
            );
        }
    }

    #[test]
    fn roles_cannot_override_revocation_or_smuggle_unknown_grants() {
        let gate = shell(SESSION);
        let revoked = ShellBinding {
            active: false,
            ..SALES
        };
        assert_eq!(
            gate.visible_modules(&[revoked], 100),
            Err(Denial::NoBinding)
        );
        for bindings in [[SALES, revoked], [revoked, SALES]] {
            assert_eq!(
                gate.visible_modules(&bindings, 100),
                Err(Denial::InvalidBinding)
            );
        }
        for role in ["", "sales ", "admin", "Sales", "*"] {
            let unknown = ShellBinding { role, ..SALES };
            assert_eq!(
                gate.visible_modules(&[SALES, unknown], 100),
                Err(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn each_presentation_role_is_limited_to_its_modules() {
        let gate = shell(SESSION);
        for (role, expected) in [
            ("accountant", vec!["accounting", "reports"]),
            ("cfo", vec!["accounting", "reports"]),
            ("sales", vec!["crm", "sales"]),
            ("buyer", vec!["purchasing"]),
            ("warehouse", vec!["inventory"]),
            ("production", vec!["manufacturing"]),
            ("hr", vec!["hr", "expenses"]),
            ("employee", vec!["expenses"]),
            ("group-consolidation", vec!["consolidation"]),
        ] {
            let binding = ShellBinding { role, ..SALES };
            assert_eq!(
                gate.visible_modules(&[binding], 100),
                Ok(expected),
                "{role}"
            );
        }
    }

    #[test]
    fn navigation_order_is_stable_across_permutations_and_duplicates() {
        let gate = shell(SESSION);
        let mut bindings = [
            "hr",
            "sales",
            "cfo",
            "accountant",
            "sales",
            "group-consolidation",
        ]
        .map(|role| ShellBinding { role, ..SALES });
        let expected = vec![
            "accounting",
            "crm",
            "sales",
            "hr",
            "expenses",
            "reports",
            "consolidation",
        ];
        assert_eq!(gate.visible_modules(&bindings, 100), Ok(expected.clone()));
        bindings.reverse();
        assert_eq!(gate.visible_modules(&bindings, 100), Ok(expected));
    }

    #[test]
    fn only_nineteen_catalog_apps_are_server_eligible() -> Result<(), &'static str> {
        let mut seen = std::collections::BTreeSet::new();
        for (app_id, tier) in SIDECAR_CATALOG {
            assert!(seen.insert(app_id));
            let repo = format!("storytold/{app_id}");
            let candidate = SidecarCandidate {
                app_id,
                repo: &repo,
                ..PDF
            };
            let gate = enabled(app_id);
            let expected = match app_id {
                "pdfcraft" | "wordcraft" | "gridcraft" | "deckcraft" => {
                    SidecarTier::CoreOfficeEngine
                }
                "boxcraft" => SidecarTier::OperatorDesktopOnly,
                "photocraft" | "filmcraft" | "lightcraft" | "vectorcraft" | "effectcraft"
                | "cadcraft" | "figcraft" | "designcraft" | "soundcraft" | "texturecraft"
                | "anicraft" | "materialcraft" | "loopcraft" | "stencilcraft" | "fontcraft" => {
                    SidecarTier::ThirdPartySidecar
                }
                _ => return Err("unexpected app in the Edge catalog"),
            };
            assert_eq!(tier, expected);
            let verdict = if app_id == "boxcraft" {
                Err(Denial::DesktopOnly)
            } else {
                Ok(expected)
            };
            assert_eq!(gate.admit(1, candidate), verdict);
            assert!(gate.admit(2, candidate).is_err());
            assert_eq!(gate.admit(1, candidate), verdict);
        }
        assert_eq!(seen.len(), 20);
        assert!(seen.contains("boxcraft"));
        Ok(())
    }

    #[test]
    fn rejects_unregistered_apps_and_repository_substitutions() {
        for app_id in [
            "",
            "*",
            "PDFcraft",
            "pdfcraft ",
            "pdfcraft\0",
            "tokencraft",
            "artcraft",
            "othercraft",
        ] {
            let repo = format!("storytold/{app_id}");
            let candidate = SidecarCandidate {
                app_id,
                repo: &repo,
                ..PDF
            };
            assert_eq!(enabled(app_id).admit(1, candidate), Err(Denial::UnknownApp));
        }
        for repo in [
            "",
            "other/pdfcraft",
            "storytold/wordcraft",
            "storytold/pdfcraft/",
        ] {
            assert_eq!(
                enabled("pdfcraft").admit(1, SidecarCandidate { repo, ..PDF }),
                Err(Denial::WrongRepository)
            );
        }
    }

    #[test]
    fn only_the_exact_dual_license_class_is_admissible() {
        let gate = enabled("pdfcraft");
        for declared_spdx in [
            "",
            "MIT",
            "Apache-2.0",
            concat!("LG", "PL-3.0-only"),
            "GPL-2.0-or-later",
            "AGPL-3.0-only",
            "MIT OR GPL-3.0-only",
            concat!("MIT OR Apache-2.0 AND LG", "PL-2.1-only"),
            "Apache-2.0 OR MIT",
            "MIT AND Apache-2.0",
            "MIT OR Apache-2.0 ",
            "unknown",
        ] {
            let candidate = SidecarCandidate {
                declared_spdx,
                ..PDF
            };
            assert_eq!(
                gate.admit(1, candidate),
                Err(Denial::DisallowedLicense),
                "{declared_spdx:?}"
            );
        }
    }

    #[test]
    fn qualification_is_pinned_to_domain_app_and_canonical_digest() {
        let mut gate = enabled("pdfcraft");
        assert_eq!(gate.admit(2, PDF), Err(Denial::Unqualified));
        assert_eq!(enabled("wordcraft").admit(1, PDF), Err(Denial::Unqualified));
        for domain_id in [0, -1] {
            let invalid = SidecarGate {
                domain_id,
                ..enabled("pdfcraft")
            };
            assert_eq!(invalid.admit(domain_id, PDF), Err(Denial::Unqualified));
        }
        let other = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            gate.admit(
                1,
                SidecarCandidate {
                    digest: &other,
                    ..PDF
                }
            ),
            Err(Denial::Unqualified)
        );
        gate.qualified_digest = None;
        assert_eq!(gate.admit(1, PDF), Err(Denial::Unqualified));
        for digest in [
            String::new(),
            "a".repeat(64),
            format!("sha256:{}", "a".repeat(63)),
            format!("{DIGEST}0"),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "g".repeat(64)),
        ] {
            let malformed = SidecarGate {
                qualified_digest: Some(&digest),
                ..enabled("pdfcraft")
            };
            let candidate = SidecarCandidate {
                digest: &digest,
                ..PDF
            };
            assert_eq!(malformed.admit(1, candidate), Err(Denial::Unqualified));
        }
    }
}
