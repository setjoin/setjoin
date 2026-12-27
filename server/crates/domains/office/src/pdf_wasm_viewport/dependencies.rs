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
    if FORBIDDEN_DEP_CLASSES.contains(&name)
        || EXCLUDED_AGPL_APPS.contains(&name)
        || EXCLUDED_NON_APP_REPOS.contains(&name)
    {
        return true;
    }
    let mut previous = "";
    for segment in name.split('-') {
        if matches!(segment, "egui" | "eframe" | "winit" | "cloud")
            || matches!(
                (previous, segment),
                ("artcraft", "account") | ("suite", "account") | ("http", "server")
            )
        {
            return true;
        }
        previous = segment;
    }
    false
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
