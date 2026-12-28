//! #1536. Assess one server release in memory. Success neither enables an app
//! nor grants access to data. Recheck with fresh authority and evidence on every use.

use crate::APPS_MANAGE;
use setjoin_authz::principals::AdminPrincipal;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AdmissionGate {
    #[default]
    Off,
    Review,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Disabled,
    Unauthorized,
    IneligibleApp,
    InvalidRelease,
    DisallowedLicense,
    IncompleteInventory,
    ForbiddenDependency,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    CoreOfficeEngine,
    ThirdPartySidecar,
    OperatorDesktopOnly,
}

// ARCH-048 section 4. Keep the platform allowlist independent of Office runtime code.
pub const CATALOG: [(&str, Tier); 20] = {
    use Tier::*;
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub company_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Release<'a> {
    pub app_id: &'a str,
    pub commit_sha: &'a str,
    pub source_sha256: &'a str,
    /// The executable or image, in `sha256:<lowercase hex>` form.
    pub image_digest: &'a str,
}

/// Live approval from the host, independent of the candidate and request body.
pub struct Approval<'a> {
    pub scope: Scope,
    pub actor_id: i64,
    pub generation: u64,
    pub revoked: bool,
    pub pin: Release<'a>,
}

#[derive(Clone, Copy)]
pub enum ComponentKind<'a> {
    /// Include functional classes even for renamed or transitive dependencies.
    Dependency {
        classes: &'a [&'a str],
    },
    Asset {
        provenance: &'a str,
    },
}

#[derive(Clone, Copy)]
pub struct Component<'a> {
    pub name: &'a str,
    pub spdx: &'a str,
    pub kind: ComponentKind<'a>,
}

/// The host resolves the target scope and verifies artifact bytes. Supply
/// inventory only for a complete scan of all resolved packages and bundled assets.
pub struct Candidate<'a> {
    pub scope: Scope,
    pub release: Release<'a>,
    pub repo: &'a str,
    pub tier: Tier,
    pub default_enabled: bool,
    pub declared_spdx: &'a str,
    pub mit_license_sha256: &'a str,
    pub apache_license_sha256: &'a str,
    pub inventory: Option<&'a [Component<'a>]>,
}

struct Reviewer {
    actor_id: i64,
    generation: u64,
    domain: Option<i64>,
}

impl Reviewer {
    fn from_admin(admin: &AdminPrincipal) -> Option<Self> {
        let proof = admin.require_any_permission(&APPS_MANAGE).ok()?;
        let domain = proof.enforced_domain_scope();
        // As in SidecarAdmin, a union of scoped roles cannot prove domain-wide access.
        if !admin.is_unconfined()
            || !(admin.global_any(&APPS_MANAGE)
                || (domain.is_some() && admin.role_group_ids().len() == 1))
        {
            return None;
        }
        Some(Self {
            actor_id: proof.actor().get(),
            generation: proof.generation().0,
            domain,
        })
    }
}

impl AdmissionGate {
    /// Supply a freshly minted principal. A review result is never a launch token.
    pub fn check(
        self,
        admin: &AdminPrincipal,
        approval: &Approval<'_>,
        candidate: &Candidate<'_>,
    ) -> Result<(), Denial> {
        self.evaluate(Reviewer::from_admin(admin), approval, candidate)
    }

    fn evaluate(
        self,
        reviewer: Option<Reviewer>,
        approval: &Approval<'_>,
        candidate: &Candidate<'_>,
    ) -> Result<(), Denial> {
        if self == Self::Off {
            return Err(Denial::Disabled);
        }
        let reviewer = reviewer.ok_or(Denial::Unauthorized)?;
        let scope = approval.scope;
        if approval.revoked
            || approval.actor_id <= 0
            || approval.actor_id != reviewer.actor_id
            || approval.generation == 0
            || approval.generation != reviewer.generation
            || scope.tenant_id <= 0
            || scope.mailbox_id <= 0
            || scope.company_id <= 0
            || reviewer.domain.is_some_and(|id| id != scope.tenant_id)
            || scope != candidate.scope
        {
            return Err(Denial::Unauthorized);
        }

        let release = candidate.release;
        if candidate.default_enabled
            || candidate.tier == Tier::OperatorDesktopOnly
            || !CATALOG.contains(&(release.app_id, candidate.tier))
            || candidate.repo.strip_prefix("storytold/") != Some(release.app_id)
        {
            return Err(Denial::IneligibleApp);
        }
        if release != approval.pin
            || !valid_hex(release.commit_sha, 40)
            || !valid_hex(release.source_sha256, 64)
            || !release
                .image_digest
                .strip_prefix("sha256:")
                .is_some_and(|hex| valid_hex(hex, 64))
        {
            return Err(Denial::InvalidRelease);
        }
        if candidate.declared_spdx != DUAL_LICENSE
            || !valid_hex(candidate.mit_license_sha256, 64)
            || !valid_hex(candidate.apache_license_sha256, 64)
            || candidate.mit_license_sha256 == candidate.apache_license_sha256
        {
            return Err(Denial::DisallowedLicense);
        }
        for component in candidate.inventory.ok_or(Denial::IncompleteInventory)? {
            component.check()?;
        }
        Ok(())
    }
}

const DUAL_LICENSE: &str = "MIT OR Apache-2.0";

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.trim() == label && !label.chars().any(char::is_control)
}

// Check whole segments so wrappers such as "egui-wgpu" cannot hide a forbidden class.
fn forbidden(label: &str) -> bool {
    const BLOCKED: &[&str] = &[
        "egui",
        "eframe",
        "winit",
        "gui",
        "account",
        "cloud",
        "tokencraft",
    ];
    let mut after_http = false;
    for part in label.split(['-', '_']) {
        if part.is_empty()
            || !part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            || BLOCKED.iter().any(|class| part.eq_ignore_ascii_case(class))
            || (after_http && part.eq_ignore_ascii_case("server"))
        {
            return true;
        }
        after_http = part.eq_ignore_ascii_case("http");
    }
    false
}

impl Component<'_> {
    fn check(&self) -> Result<(), Denial> {
        // Match the entire expression. Even an optional copyleft branch fails.
        if !matches!(self.spdx, "MIT" | DUAL_LICENSE | "Apache-2.0 OR MIT") {
            return Err(Denial::DisallowedLicense);
        }
        match self.kind {
            ComponentKind::Dependency { classes } => {
                if forbidden(self.name) || classes.iter().any(|class| forbidden(class)) {
                    return Err(Denial::ForbiddenDependency);
                }
            }
            ComponentKind::Asset { provenance } => {
                if !valid_label(self.name) || !valid_label(provenance) {
                    return Err(Denial::IncompleteInventory);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use Denial::*;

    const SCOPE: Scope = Scope {
        tenant_id: 11,
        mailbox_id: 22,
        company_id: 33,
    };
    const REVIEWER: Reviewer = Reviewer {
        actor_id: 44,
        generation: 5,
        domain: Some(11),
    };
    const RELEASE: Release<'static> = Release {
        app_id: "pdfcraft",
        commit_sha: "0123456789abcdef0123456789abcdef01234567",
        source_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        image_digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    const APPROVAL: Approval<'static> = Approval {
        scope: SCOPE,
        actor_id: 44,
        generation: 5,
        revoked: false,
        pin: RELEASE,
    };
    const DEPENDENCY: Component<'static> = Component {
        name: "codec",
        spdx: "MIT",
        kind: ComponentKind::Dependency {
            classes: &["image"],
        },
    };
    const ASSET: Component<'static> = Component {
        name: "icon.svg",
        spdx: "Apache-2.0 OR MIT",
        kind: ComponentKind::Asset {
            provenance: "upstream",
        },
    };
    const CANDIDATE: Candidate<'static> = Candidate {
        scope: SCOPE,
        release: RELEASE,
        repo: "storytold/pdfcraft",
        tier: Tier::CoreOfficeEngine,
        default_enabled: false,
        declared_spdx: "MIT OR Apache-2.0",
        mit_license_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        apache_license_sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        inventory: Some(&[DEPENDENCY, ASSET]),
    };

    fn review(approval: &Approval<'_>, candidate: &Candidate<'_>) -> Result<(), Denial> {
        AdmissionGate::Review.evaluate(Some(REVIEWER), approval, candidate)
    }

    #[test]
    fn twenty_unique_apps_start_off_and_only_nineteen_can_qualify() {
        let mut ids = BTreeSet::new();
        let mut counts = [0; 3];
        for (app_id, tier) in CATALOG {
            assert!(ids.insert(app_id));
            let pin = Release { app_id, ..RELEASE };
            let approval = Approval { pin, ..APPROVAL };
            let repo = format!("storytold/{app_id}");
            let candidate = Candidate {
                release: pin,
                repo: &repo,
                tier,
                ..CANDIDATE
            };
            assert_eq!(
                AdmissionGate::default().evaluate(Some(REVIEWER), &approval, &candidate),
                Err(Disabled)
            );
            match tier {
                Tier::CoreOfficeEngine => counts[0] += 1,
                Tier::ThirdPartySidecar => counts[1] += 1,
                Tier::OperatorDesktopOnly => counts[2] += 1,
            }
            if app_id == "boxcraft" {
                assert_eq!(review(&approval, &candidate), Err(IneligibleApp));
                let promoted = Candidate {
                    tier: Tier::ThirdPartySidecar,
                    ..candidate
                };
                assert_eq!(review(&approval, &promoted), Err(IneligibleApp));
            } else {
                assert_eq!(review(&approval, &candidate), Ok(()));
            }
        }
        assert_eq!(counts, [4, 15, 1]);
    }

    #[test]
    fn rejects_unknown_apps_substitutions_and_default_on() {
        for app_id in [
            "",
            "PDFCRAFT",
            "pdfcraft ",
            "tokencraft",
            "craft-libs",
            "unknown",
        ] {
            let pin = Release { app_id, ..RELEASE };
            let repo = format!("storytold/{app_id}");
            let candidate = Candidate {
                release: pin,
                repo: &repo,
                ..CANDIDATE
            };
            assert_eq!(
                review(&Approval { pin, ..APPROVAL }, &candidate),
                Err(IneligibleApp)
            );
        }
        for candidate in [
            Candidate {
                repo: "other/pdfcraft",
                ..CANDIDATE
            },
            Candidate {
                repo: "storytold/wordcraft",
                ..CANDIDATE
            },
            Candidate {
                tier: Tier::ThirdPartySidecar,
                ..CANDIDATE
            },
            Candidate {
                default_enabled: true,
                ..CANDIDATE
            },
        ] {
            assert_eq!(review(&APPROVAL, &candidate), Err(IneligibleApp));
        }
    }

    #[test]
    fn scope_denials_are_opaque_and_precede_artifact_checks() {
        for scope in [
            Scope {
                tenant_id: 12,
                ..SCOPE
            },
            Scope {
                mailbox_id: 23,
                ..SCOPE
            },
            Scope {
                company_id: 34,
                ..SCOPE
            },
        ] {
            let candidate = Candidate {
                scope,
                declared_spdx: concat!("LG", "PL-3.0-only"),
                ..CANDIDATE
            };
            assert_eq!(review(&APPROVAL, &candidate), Err(Unauthorized));
            let global = Reviewer {
                domain: None,
                ..REVIEWER
            };
            assert_eq!(
                AdmissionGate::Review.evaluate(Some(global), &APPROVAL, &candidate),
                Err(Unauthorized)
            );
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                mailbox_id: -1,
                ..SCOPE
            },
            Scope {
                company_id: 0,
                ..SCOPE
            },
        ] {
            let global = Reviewer {
                domain: None,
                ..REVIEWER
            };
            let approval = Approval { scope, ..APPROVAL };
            let candidate = Candidate { scope, ..CANDIDATE };
            assert_eq!(
                AdmissionGate::Review.evaluate(Some(global), &approval, &candidate),
                Err(Unauthorized)
            );
        }
    }

    #[test]
    fn prior_success_cannot_survive_revocation_or_changed_authority() {
        assert_eq!(review(&APPROVAL, &CANDIDATE), Ok(()));
        let revoked = Approval {
            revoked: true,
            ..APPROVAL
        };
        assert_eq!(review(&revoked, &CANDIDATE), Err(Unauthorized));
        for reviewer in [
            None,
            Some(Reviewer {
                actor_id: 45,
                ..REVIEWER
            }),
            Some(Reviewer {
                domain: Some(12),
                ..REVIEWER
            }),
            Some(Reviewer {
                generation: 4,
                ..REVIEWER
            }),
            Some(Reviewer {
                generation: 6,
                ..REVIEWER
            }),
        ] {
            assert_eq!(
                AdmissionGate::Review.evaluate(reviewer, &APPROVAL, &CANDIDATE),
                Err(Unauthorized)
            );
        }
        let reviewer = Reviewer {
            generation: 0,
            ..REVIEWER
        };
        let approval = Approval {
            generation: 0,
            ..APPROVAL
        };
        assert_eq!(
            AdmissionGate::Review.evaluate(Some(reviewer), &approval, &CANDIDATE),
            Err(Unauthorized)
        );
    }

    #[test]
    fn binds_all_release_pins_and_rejects_matching_but_malformed_evidence() {
        for pin in [
            Release {
                app_id: "wordcraft",
                ..RELEASE
            },
            Release {
                commit_sha: "1123456789abcdef0123456789abcdef01234567",
                ..RELEASE
            },
            Release {
                source_sha256: CANDIDATE.mit_license_sha256,
                ..RELEASE
            },
            Release {
                image_digest:
                    "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ..RELEASE
            },
        ] {
            assert_eq!(
                review(&Approval { pin, ..APPROVAL }, &CANDIDATE),
                Err(InvalidRelease)
            );
        }
        for pin in [
            Release {
                commit_sha: "",
                ..RELEASE
            },
            Release {
                commit_sha: "0123456789ABCDEF0123456789abcdef01234567",
                ..RELEASE
            },
            Release {
                source_sha256: RELEASE.commit_sha,
                ..RELEASE
            },
            Release {
                image_digest: RELEASE.source_sha256,
                ..RELEASE
            },
            Release {
                image_digest: "sha256:1234",
                ..RELEASE
            },
        ] {
            let candidate = Candidate {
                release: pin,
                ..CANDIDATE
            };
            assert_eq!(
                review(&Approval { pin, ..APPROVAL }, &candidate),
                Err(InvalidRelease)
            );
        }
    }

    #[test]
    fn exact_app_declaration_and_both_license_files_are_required() {
        for declared_spdx in [
            "MIT",
            "Apache-2.0 OR MIT",
            "MIT OR Apache-2.0 ",
            "mit or apache-2.0",
        ] {
            let candidate = Candidate {
                declared_spdx,
                ..CANDIDATE
            };
            assert_eq!(review(&APPROVAL, &candidate), Err(DisallowedLicense));
        }
        for digest in [
            "",
            &"0".repeat(64),
            &"A".repeat(64),
            &"g".repeat(64),
            RELEASE.commit_sha,
        ] {
            let mit = Candidate {
                mit_license_sha256: digest,
                ..CANDIDATE
            };
            let apache = Candidate {
                apache_license_sha256: digest,
                ..CANDIDATE
            };
            assert_eq!(review(&APPROVAL, &mit), Err(DisallowedLicense));
            assert_eq!(review(&APPROVAL, &apache), Err(DisallowedLicense));
        }
        let same = Candidate {
            mit_license_sha256: CANDIDATE.apache_license_sha256,
            ..CANDIDATE
        };
        assert_eq!(review(&APPROVAL, &same), Err(DisallowedLicense));
    }

    fn with_extra(extra: Component<'_>) -> Result<(), Denial> {
        let inventory = [DEPENDENCY, ASSET, extra];
        review(
            &APPROVAL,
            &Candidate {
                inventory: Some(&inventory),
                ..CANDIDATE
            },
        )
    }

    #[test]
    fn rejects_unreviewed_expressions_anywhere_in_the_inventory() {
        for spdx in [
            "",
            "UNKNOWN",
            "Apache-2.0",
            "AGPL-3.0-only",
            "GPL-3.0-only",
            "LGPL-2.1-only",
            "LGPL-3.0-or-later",
            "MIT OR LGPL-2.1+",
            "MIT AND LGPL-3.0-only",
            "(MIT OR Apache-2.0) OR lgpl",
            "MIT\0",
            "MIT ",
        ] {
            let candidate = Candidate {
                declared_spdx: spdx,
                ..CANDIDATE
            };
            assert_eq!(review(&APPROVAL, &candidate), Err(DisallowedLicense));
            for component in [DEPENDENCY, ASSET] {
                assert_eq!(
                    with_extra(Component { spdx, ..component }),
                    Err(DisallowedLicense)
                );
            }
        }
        for spdx in ["MIT", "MIT OR Apache-2.0", "Apache-2.0 OR MIT"] {
            for component in [DEPENDENCY, ASSET] {
                assert_eq!(
                    with_extra(Component {
                        name: "extra",
                        spdx,
                        ..component
                    }),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn missing_inventory_or_asset_provenance_cannot_qualify() {
        let missing = Candidate {
            inventory: None,
            ..CANDIDATE
        };
        assert_eq!(review(&APPROVAL, &missing), Err(IncompleteInventory));
        for label in ["", " ", " padded", "control\nbyte"] {
            assert_eq!(
                with_extra(Component {
                    name: label,
                    ..ASSET
                }),
                Err(IncompleteInventory)
            );
            let kind = ComponentKind::Asset { provenance: label };
            assert_eq!(
                with_extra(Component { kind, ..ASSET }),
                Err(IncompleteInventory)
            );
        }
    }

    #[test]
    fn rejects_forbidden_packages_and_functional_classes_even_when_renamed() {
        for label in [
            "egui",
            "eframe",
            "winit",
            "artcraft-account",
            "suite-account",
            "cloud",
            "http-server",
            "HTTP_Server",
            "Suite_Account",
            "egui-wgpu",
            "ui-GUI",
            "account",
            "tokencraft",
            "custom_http-server-core",
            "cloud.client",
            "",
            " cloud",
        ] {
            let package = Component {
                name: label,
                ..DEPENDENCY
            };
            assert_eq!(with_extra(package), Err(ForbiddenDependency));
            let classes = ["image", label];
            let kind = ComponentKind::Dependency { classes: &classes };
            assert_eq!(
                with_extra(Component { kind, ..DEPENDENCY }),
                Err(ForbiddenDependency)
            );
        }
    }
}
