use crate::craft_sidecar_catalog::{
    EXCLUDED_AGPL_APPS, EXCLUDED_NON_APP_REPOS, FORBIDDEN_DEP_CLASSES,
};
use crate::sidecar_admin_policy::ResolvedDependency;

const MAX_DEPENDENCIES: usize = 512;
const MAX_LABEL_BYTES: usize = 128;
const MAX_CLASSES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DependencyError {
    InvalidInventory,
    Forbidden,
    Unlisted,
    License,
}

/// Issued only for a checked inventory. Keep this with its exact build.
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovedBuild(());

fn normalized(label: &str) -> Result<String, DependencyError> {
    if label.len() > MAX_LABEL_BYTES {
        return Err(DependencyError::InvalidInventory);
    }
    let label = label.trim();
    if label
        .split(['-', '_'])
        .any(|segment| segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(DependencyError::InvalidInventory);
    }
    let name = label.to_ascii_lowercase().replace('_', "-");
    if forbidden(&name) {
        return Err(DependencyError::Forbidden);
    }
    Ok(name)
}

fn forbidden(name: &str) -> bool {
    // Keep these exact non-app exceptions aligned with check-pdfset-wasm-deps.py.
    let non_app_exception = matches!(name, "artcraft-accounting" | "craft-libs-extra");
    let matches_any =
        |families: &[&str]| families.iter().any(|family| contains_family(name, family));
    matches_any(FORBIDDEN_DEP_CLASSES)
        || matches_any(EXCLUDED_AGPL_APPS)
        || (!non_app_exception && matches_any(EXCLUDED_NON_APP_REPOS))
}

// Try each segment start so a catalog family can span multiple segments.
fn contains_family(mut name: &str, family: &str) -> bool {
    loop {
        if name
            .strip_prefix(family)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
        {
            return true;
        }
        let Some((_, rest)) = name.split_once('-') else {
            return false;
        };
        name = rest;
    }
}

// Match complete expressions under the Office sidecar MIT policy. This
// rejects every AGPL-3.0 variant, including an alternative inside an OR.
fn allowed_license(spdx: &str) -> bool {
    if spdx.len() > 256 {
        return false;
    }
    let mut words = spdx.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    let Some(operator) = words.next() else {
        return first.eq_ignore_ascii_case("MIT");
    };
    let Some(last) = words.next() else {
        return false;
    };
    words.next().is_none()
        && operator.eq_ignore_ascii_case("OR")
        && ((first.eq_ignore_ascii_case("MIT") && last.eq_ignore_ascii_case("Apache-2.0"))
            || (first.eq_ignore_ascii_case("Apache-2.0") && last.eq_ignore_ascii_case("MIT")))
}

/// Supply the reviewed names separately from the complete, resolved build
/// graph, including transitive packages and their functional classes.
pub fn validate_dependencies(
    allowlist: &[&str],
    graph: &[ResolvedDependency<'_>],
) -> Result<ApprovedBuild, DependencyError> {
    if !(1..=MAX_DEPENDENCIES).contains(&graph.len())
        || !(1..=MAX_DEPENDENCIES).contains(&allowlist.len())
    {
        return Err(DependencyError::InvalidInventory);
    }
    let approved = allowlist
        .iter()
        .map(|name| normalized(name))
        .collect::<Result<Vec<_>, _>>()?;
    for dep in graph {
        if dep.classes.len() > MAX_CLASSES {
            return Err(DependencyError::InvalidInventory);
        }
        let name = normalized(dep.name)?;
        for class in dep.classes {
            normalized(class)?;
        }
        if !approved.contains(&name) {
            return Err(DependencyError::Unlisted);
        }
        if !allowed_license(dep.spdx) {
            return Err(DependencyError::License);
        }
    }
    Ok(ApprovedBuild(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_repositories_are_forbidden_in_packages_and_classes() {
        const DEP: ResolvedDependency<'static> = ResolvedDependency {
            name: "pdf-core",
            spdx: "MIT",
            classes: &[],
        };
        for name in [
            "pdf-tokencraft-core",
            "pdf-craft-libs-core",
            " PDF_CRAFT_PR_REVIEW_TOOL_core ",
            "autocraft-core",
            "pdf-craft-wiki",
            "pdf-artcraft-accounting",
            "craft-libs-extra-core",
        ] {
            let graph = [ResolvedDependency { name, ..DEP }];
            let classified = ResolvedDependency {
                classes: &[name],
                ..DEP
            };
            assert_eq!(
                validate_dependencies(&[name], &graph),
                Err(DependencyError::Forbidden),
                "allowlisted package {name}"
            );
            assert_eq!(
                validate_dependencies(&[DEP.name], &graph),
                Err(DependencyError::Forbidden),
                "graph name {name}"
            );
            assert_eq!(
                validate_dependencies(&[DEP.name], &[classified]),
                Err(DependencyError::Forbidden),
                "class {name}"
            );
        }
    }

    #[test]
    fn repository_fragments_inside_segments_are_allowed() {
        for name in ["pdf-tokencraft2-core", "pdf-mycraft-libs", "craft-libset"] {
            assert_eq!(normalized(name).as_deref(), Ok(name));
        }
    }
}
